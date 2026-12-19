import { strict as assert } from "node:assert";
import { test } from "node:test";
import {
  createSigningClient,
  generateEd25519KeyPair,
  isSigningClientError,
  SIGNING_CLIENT_ERROR_CODES,
  SigningClientError,
  type SigningRetryOptions,
} from "../src/index.js";

// Pins the release-grade signing client (backlog #1825): transient
// key-resolver infrastructure failures retry with exponential
// backoff + jitter, while cryptographic/policy verdicts and
// definitive unknown-keyid answers return with zero retries.

const NOW = 1700000060;

function fixture() {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const req = {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ amount: 100 }),
  };
  return { publicKey, privateKey, req };
}

function recordingSleep() {
  const delays: number[] = [];
  return {
    delays,
    sleepImpl: async (ms: number) => {
      delays.push(ms);
    },
  };
}

function signedFixture() {
  const { publicKey, privateKey, req } = fixture();
  const signer = createSigningClient({
    signingKey: privateKey,
    signDefaults: { alg: "ed25519", keyId: "client-key-1", created: 1700000000 },
  });
  const signed = signer.sign(req);
  return { publicKey, privateKey, req, signed };
}

test("client sign and verify round trip through the resolver", async () => {
  const { publicKey, signed } = signedFixture();
  assert.ok(signed.headers["signature-input"]!.includes('keyid="client-key-1"'));
  const client = createSigningClient({
    keyResolver: (keyId) => (keyId === "client-key-1" ? publicKey : undefined),
    verifyDefaults: { now: NOW },
  });
  const result = await client.verify(signed);
  assert.equal(result.ok, true);
  assert.equal(result.keyId, "client-key-1");
  const thrown = await client.verifyOrThrow(signed);
  assert.equal(thrown.ok, true);
});

test("transient resolver throws retry with backoff and then succeed", async () => {
  const { publicKey, signed } = signedFixture();
  const { delays, sleepImpl } = recordingSleep();
  let calls = 0;
  const client = createSigningClient({
    keyResolver: async () => {
      calls++;
      if (calls < 3) throw new Error("jwks fetch failed: ECONNRESET");
      return publicKey;
    },
    verifyDefaults: { now: NOW },
    retry: { maxAttempts: 3, baseDelayMs: 100, maxDelayMs: 2000, jitterMs: 0, sleepImpl },
  });
  const result = await client.verify(signed);
  assert.equal(result.ok, true);
  assert.equal(calls, 3);
  assert.deepEqual(delays, [100, 200]);
});

test("backoff sequence caps the exponential term and adds jitter", async () => {
  const { signed } = signedFixture();
  const { delays, sleepImpl } = recordingSleep();
  const boom = new Error("kms unavailable");
  let calls = 0;
  const client = createSigningClient({
    keyResolver: () => {
      calls++;
      throw boom;
    },
    verifyDefaults: { now: NOW },
    retry: {
      maxAttempts: 5,
      baseDelayMs: 100,
      maxDelayMs: 250,
      jitterMs: 100,
      randomImpl: () => 0.5,
      sleepImpl,
    },
  });
  await assert.rejects(client.verify(signed), (e: unknown) => {
    assert.ok(isSigningClientError(e));
    assert.equal(e.code, "KEY_RESOLVER_UNAVAILABLE");
    assert.equal(e.attempts, 5);
    assert.equal(e.cause, boom);
    return true;
  });
  assert.equal(calls, 5);
  // 100+50, 200+50, capped 250+50, capped 250+50.
  assert.deepEqual(delays, [150, 250, 300, 300]);
});

test("a signature verdict is never retried", async () => {
  const { signed } = signedFixture();
  const other = generateEd25519KeyPair();
  const { delays, sleepImpl } = recordingSleep();
  let calls = 0;
  const client = createSigningClient({
    keyResolver: () => {
      calls++;
      return other.publicKey;
    },
    verifyDefaults: { now: NOW },
    retry: { maxAttempts: 5, sleepImpl },
  });
  const result = await client.verify(signed);
  assert.equal(result.ok, false);
  assert.equal(result.code, "SIGNATURE_MISMATCH");
  assert.equal(calls, 1);
  assert.deepEqual(delays, []);
});

test("an expired verdict is never retried", async () => {
  const { publicKey, privateKey, req } = fixture();
  const signer = createSigningClient({
    signingKey: privateKey,
    signDefaults: { alg: "ed25519", keyId: "k", created: 1700000000, expires: 1700000100 },
  });
  const signed = signer.sign(req);
  const { delays, sleepImpl } = recordingSleep();
  let calls = 0;
  const client = createSigningClient({
    keyResolver: () => {
      calls++;
      return publicKey;
    },
    retry: { maxAttempts: 4, sleepImpl },
  });
  const result = await client.verify(signed, { now: 1700000200 });
  assert.equal(result.ok, false);
  assert.equal(result.code, "EXPIRED");
  assert.equal(calls, 1);
  assert.deepEqual(delays, []);
});

test("a definitively unknown keyid returns KEY_RESOLUTION_FAILED with zero retries", async () => {
  const { signed } = signedFixture();
  const { delays, sleepImpl } = recordingSleep();
  let calls = 0;
  const client = createSigningClient({
    keyResolver: () => {
      calls++;
      return undefined;
    },
    verifyDefaults: { now: NOW },
    retry: { maxAttempts: 5, sleepImpl },
  });
  const result = await client.verify(signed);
  assert.equal(result.ok, false);
  assert.equal(result.code, "KEY_RESOLUTION_FAILED");
  assert.equal(calls, 1);
  assert.deepEqual(delays, []);
});

test("a non-KeyObject resolver return is a VERIFICATION_ERROR verdict with zero retries", async () => {
  const { signed } = signedFixture();
  const { delays, sleepImpl } = recordingSleep();
  let calls = 0;
  const client = createSigningClient({
    keyResolver: (() => {
      calls++;
      return "not-a-key";
    }) as never,
    verifyDefaults: { now: NOW },
    retry: { maxAttempts: 5, sleepImpl },
  });
  const result = await client.verify(signed);
  assert.equal(result.ok, false);
  assert.equal(result.code, "VERIFICATION_ERROR");
  assert.equal(calls, 1);
  assert.deepEqual(delays, []);
});

test("resolver timeouts retry and surface KEY_RESOLVER_TIMEOUT when exhausted", async () => {
  const { signed } = signedFixture();
  const { delays, sleepImpl } = recordingSleep();
  let calls = 0;
  const client = createSigningClient({
    keyResolver: () => {
      calls++;
      return new Promise<never>(() => {});
    },
    verifyDefaults: { now: NOW },
    retry: { maxAttempts: 2, baseDelayMs: 10, jitterMs: 0, resolverTimeoutMs: 20, sleepImpl },
  });
  await assert.rejects(client.verify(signed), (e: unknown) => {
    assert.ok(isSigningClientError(e));
    assert.equal(e.code, "KEY_RESOLVER_TIMEOUT");
    assert.equal(e.attempts, 2);
    return true;
  });
  assert.equal(calls, 2);
  assert.deepEqual(delays, [10]);
});

test("verifyOrThrow carries the stable verdict code and the full result", async () => {
  const { signed } = signedFixture();
  const other = generateEd25519KeyPair();
  const client = createSigningClient({
    keyResolver: () => other.publicKey,
    verifyDefaults: { now: NOW },
  });
  await assert.rejects(client.verifyOrThrow(signed), (e: unknown) => {
    assert.ok(e instanceof SigningClientError);
    assert.ok(e instanceof Error);
    assert.equal(e.name, "SigningClientError");
    assert.equal(e.code, "SIGNATURE_MISMATCH");
    assert.equal(e.attempts, 1);
    assert.equal(e.verifyResult?.ok, false);
    assert.equal(e.verifyResult?.code, "SIGNATURE_MISMATCH");
    assert.ok(SIGNING_CLIENT_ERROR_CODES.includes(e.code as never));
    return true;
  });
});

test("error codes are stable and cover verdict plus client codes", () => {
  assert.equal(SIGNING_CLIENT_ERROR_CODES.length, 36);
  for (const code of [
    "SIGNATURE_MISMATCH",
    "EXPIRED",
    "NONCE_REPLAY",
    "KEY_RESOLUTION_FAILED",
    "VERIFICATION_ERROR",
    "KEY_RESOLVER_UNAVAILABLE",
    "KEY_RESOLVER_TIMEOUT",
    "SIGNING_CONFIGURATION_ERROR",
    "CLIENT_CONFIGURATION_ERROR",
  ] as const)
    assert.ok(SIGNING_CLIENT_ERROR_CODES.includes(code), `missing ${code}`);
  assert.equal(new Set(SIGNING_CLIENT_ERROR_CODES).size, 36);
  assert.equal(isSigningClientError(new Error("x")), false);
  assert.equal(isSigningClientError(null), false);
});

test("sign without a key or alg is a client configuration error", () => {
  const { req } = fixture();
  const noKey = createSigningClient({ signDefaults: { alg: "ed25519" } });
  assert.throws(
    () => noKey.sign(req),
    (e: unknown) =>
      isSigningClientError(e) && e.code === "CLIENT_CONFIGURATION_ERROR" && e.attempts === 0,
  );
  const { privateKey } = fixture();
  const noAlg = createSigningClient({ signingKey: privateKey });
  assert.throws(
    () => noAlg.sign(req),
    (e: unknown) =>
      isSigningClientError(e) && e.code === "CLIENT_CONFIGURATION_ERROR",
  );
});

test("a signing failure surfaces as SIGNING_CONFIGURATION_ERROR with its cause", () => {
  const { publicKey, req } = fixture();
  const client = createSigningClient({
    signingKey: publicKey,
    signDefaults: { alg: "ed25519", keyId: "k", created: 1700000000 },
  });
  assert.throws(
    () => client.sign(req),
    (e: unknown) => {
      assert.ok(isSigningClientError(e));
      assert.equal(e.code, "SIGNING_CONFIGURATION_ERROR");
      assert.equal(e.attempts, 1);
      assert.ok(e.cause instanceof Error);
      return true;
    },
  );
});

test("construction validates the retry policy and freezes the resolved defaults", () => {
  const bad: SigningRetryOptions[] = [
    { maxAttempts: 0 },
    { maxAttempts: 11 },
    { maxAttempts: 1.5 },
    { baseDelayMs: -1 },
    { maxDelayMs: Number.NaN },
    { jitterMs: Number.POSITIVE_INFINITY },
    { resolverTimeoutMs: -5 },
  ];
  for (const retry of bad)
    assert.throws(
      () => createSigningClient({ retry }),
      (e: unknown) =>
        isSigningClientError(e) && e.code === "CLIENT_CONFIGURATION_ERROR",
    );
  assert.throws(
    () => createSigningClient({ keyResolver: "x" as never }),
    (e: unknown) =>
      isSigningClientError(e) && e.code === "CLIENT_CONFIGURATION_ERROR",
  );
  assert.throws(
    () => createSigningClient({ signingKey: "x" as never }),
    (e: unknown) =>
      isSigningClientError(e) && e.code === "CLIENT_CONFIGURATION_ERROR",
  );
  const client = createSigningClient({});
  assert.deepEqual(client.retryPolicy, {
    maxAttempts: 3,
    baseDelayMs: 100,
    maxDelayMs: 2000,
    jitterMs: 100,
    resolverTimeoutMs: 0,
  });
  assert.ok(Object.isFrozen(client.retryPolicy));
});

test("a sign-only client refuses verify without any lookup", async () => {
  const { signed } = signedFixture();
  const client = createSigningClient({});
  await assert.rejects(client.verify(signed), (e: unknown) => {
    assert.ok(isSigningClientError(e));
    assert.equal(e.code, "CLIENT_CONFIGURATION_ERROR");
    assert.equal(e.attempts, 0);
    return true;
  });
});

test("a throwing sleep stops retries as KEY_RESOLVER_UNAVAILABLE", async () => {
  const { signed } = signedFixture();
  const sleepBoom = new Error("sleep broke");
  let calls = 0;
  const client = createSigningClient({
    keyResolver: () => {
      calls++;
      throw new Error("resolver down");
    },
    verifyDefaults: { now: NOW },
    retry: {
      maxAttempts: 5,
      sleepImpl: async () => {
        throw sleepBoom;
      },
    },
  });
  await assert.rejects(client.verify(signed), (e: unknown) => {
    assert.ok(isSigningClientError(e));
    assert.equal(e.code, "KEY_RESOLVER_UNAVAILABLE");
    assert.equal(e.attempts, 1);
    assert.equal(e.cause, sleepBoom);
    return true;
  });
  assert.equal(calls, 1);
});

test("verify defaults merge under per-call options and explicit undefined does not clobber", async () => {
  const { publicKey, privateKey, req } = fixture();
  const signer = createSigningClient({
    signingKey: privateKey,
    signDefaults: { alg: "ed25519", keyId: "k", created: 1700000000, expires: 1700000100 },
  });
  const signed = signer.sign(req);
  const client = createSigningClient({
    keyResolver: () => publicKey,
    verifyDefaults: { now: 1700000050 },
  });
  assert.equal((await client.verify(signed)).ok, true);
  const expired = await client.verify(signed, { now: 1700000200 });
  assert.equal(expired.code, "EXPIRED");
  const stillOk = await client.verify(signed, { now: undefined });
  assert.equal(stillOk.ok, true);
});

test("per-call sign options override client defaults", () => {
  const { privateKey, req } = fixture();
  const client = createSigningClient({
    signingKey: privateKey,
    signDefaults: { alg: "ed25519", keyId: "default-key", created: 1700000000 },
  });
  const signed = client.sign(req, { keyId: "per-call-key" });
  assert.ok(signed.headers["signature-input"]!.includes('keyid="per-call-key"'));
});

test("an invalid merged verify option is a client configuration error, not a verdict", async () => {
  const { publicKey, signed } = signedFixture();
  const client = createSigningClient({
    keyResolver: () => publicKey,
  });
  await assert.rejects(
    client.verify(signed, { now: Number.NaN }),
    (e: unknown) => {
      assert.ok(isSigningClientError(e));
      assert.equal(e.code, "CLIENT_CONFIGURATION_ERROR");
      assert.ok(e.cause instanceof Error);
      return true;
    },
  );
});
