import test from "node:test";
import assert from "node:assert/strict";
import {
  addSignature,
  createVerifiedFetchHandler,
  createVerifiedFetchHandlerAsync,
  generateEd25519KeyPair,
  signRequest,
  type AsyncKeyResolver,
  type CreateVerifiedFetchHandlerOptionsAsync,
  type SignedHttpRequest,
  type VerifiedFetchHandler,
  type VerifyOptionsAsync,
  type VerifyResult,
} from "../src/index.js";

// Backlog #1466: `createVerifiedFetchHandler` only accepted a
// synchronous `VerifyOptions` — a WinterCG / edge webhook receiver
// whose keys live behind an async lookup (a JWKS endpoint fetched on
// demand, a Vault, a KMS) could not reuse the handler and had to
// hand-roll `verifyRequestAsync` + body cap + freshness, one missed
// step away from letting an unverified request in. Its Node twin
// `createVerifiedHandlerAsync` (#1451) already had the async shape,
// and `verifyRequestAsync` / `verifyAllLabelsAsync` already existed —
// only the fetch-style handler lacked the async variant.
// `createVerifiedFetchHandlerAsync` is the same buffer→adapt→verify→
// 401 loop with the lookup awaited. This file pins the async twin
// and its parity with the sync one.

const CREATED = 1700000000;
const NOW = CREATED + 60;
const BODY = JSON.stringify({ settled: true, amount: 100 });
const TAMPERED_BODY = JSON.stringify({ settled: true, amount: 999 });
const URL = "http://127.0.0.1/webhook";

const gateway = generateEd25519KeyPair();
const merchant = generateEd25519KeyPair();
const wrongKey = generateEd25519KeyPair();

/** Sign a POST to the exact URL the fetch `Request` will carry. */
function signedPost(
  body: string = BODY,
  overrides: {
    key?: typeof gateway.privateKey;
    created?: number;
    expires?: number;
    label?: string;
  } = {},
): SignedHttpRequest {
  return signRequest(
    {
      method: "POST",
      url: URL,
      headers: { "content-type": "application/json" },
      body,
    },
    {
      keyId: "gateway-key",
      alg: "ed25519",
      key: overrides.key ?? gateway.privateKey,
      created: overrides.created ?? CREATED,
      ...(overrides.expires !== undefined
        ? { expires: overrides.expires }
        : {}),
      ...(overrides.label !== undefined
        ? { label: overrides.label }
        : {}),
    },
  );
}

/** A dual-signed request: merchant first, gateway appended. */
function dualSignedPost(body: string = BODY): SignedHttpRequest {
  const merchantSigned = signRequest(
    {
      method: "POST",
      url: URL,
      headers: { "content-type": "application/json" },
      body,
    },
    {
      keyId: "merchant-key",
      alg: "ed25519",
      key: merchant.privateKey,
      created: CREATED,
      label: "merchant",
    },
  );
  return addSignature(merchantSigned, {
    keyId: "gateway-key",
    alg: "ed25519",
    key: gateway.privateKey,
    created: CREATED,
    label: "gateway",
  });
}

/** Flip the first base64 character of one label's signature value. */
function tamperLabelSignature(
  signed: SignedHttpRequest,
  label: string,
): SignedHttpRequest {
  const raw = signed.headers["signature"] as string;
  const entries = raw.split(", ");
  const tampered = entries.map((entry) => {
    if (!entry.startsWith(`${label}=:`)) return entry;
    const inner = entry.slice(label.length + 2, -1);
    const flipped = (inner[0] === "A" ? "B" : "A") + inner.slice(1);
    return `${label}=:${flipped}:`;
  });
  return {
    ...signed,
    headers: { ...signed.headers, signature: tampered.join(", ") },
  };
}

/** Build a real fetch `Request` from a signed request. */
function fetchRequest(signed: SignedHttpRequest, body: string = BODY): Request {
  return new Request(URL, {
    method: "POST",
    headers: signed.headers as Record<string, string>,
    body,
  });
}

interface Harness {
  /** VerifyResults the business handler received, in arrival order. */
  calls: VerifyResult[];
  /** Raw request lines the business handler saw, in arrival order. */
  seen: { method: string | undefined; url: string | undefined }[];
  fetchHandler: (req: Request) => Promise<Response>;
}

function makeHandler(
  opts: VerifyOptionsAsync,
  handlerOpts?: CreateVerifiedFetchHandlerOptionsAsync,
  business?: VerifiedFetchHandler,
): Harness {
  const calls: VerifyResult[] = [];
  const seen: { method: string | undefined; url: string | undefined }[] = [];
  const fetchHandler = createVerifiedFetchHandlerAsync(
    opts,
    business ??
      ((req, result) => {
        calls.push(result);
        seen.push({ method: req.method, url: req.url });
        return new Response(
          JSON.stringify({ ok: true, keyId: result.keyId ?? null }),
          {
            status: 200,
            headers: { "content-type": "application/json" },
          },
        );
      }),
    handlerOpts,
  );
  return { calls, seen, fetchHandler };
}

/** An async resolver with a real await in the path: one tick, then the key. */
function tickingResolver(
  calls: { count: number },
  keyFor: (keyId: string) => typeof gateway.publicKey | undefined,
): AsyncKeyResolver {
  return async (keyId: string) => {
    calls.count++;
    await new Promise<void>((resolve) => setImmediate(resolve));
    return keyFor(keyId);
  };
}

test("an async resolver hit verifies and the handler receives the VerifyResult", async () => {
  const resolverCalls = { count: 0 };
  const h = makeHandler({
    keyResolver: tickingResolver(resolverCalls, (keyId) =>
      keyId === "gateway-key" ? gateway.publicKey : undefined,
    ),
    now: NOW,
  });
  const res = await h.fetchHandler(fetchRequest(signedPost()));
  assert.equal(res.status, 200);
  assert.deepEqual(JSON.parse(await res.text()), {
    ok: true,
    keyId: "gateway-key",
  });
  assert.equal(resolverCalls.count, 1);
  assert.equal(h.calls.length, 1);
  assert.equal(h.calls[0]?.ok, true);
  assert.equal(h.calls[0]?.keyId, "gateway-key");
  assert.deepEqual(h.seen, [{ method: "POST", url: URL }]);
});

test("a synchronous resolver keeps working through the async handler", async () => {
  const h = makeHandler({
    keyResolver: (keyId: string) =>
      keyId === "gateway-key" ? gateway.publicKey : undefined,
    now: NOW,
  });
  const res = await h.fetchHandler(fetchRequest(signedPost()));
  assert.equal(res.status, 200);
  assert.equal(h.calls.length, 1);
});

test("a throwing async resolver is answered 401 VERIFICATION_ERROR with no leak", async () => {
  const h = makeHandler({
    keyResolver: async () => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      throw new Error("vault exploded: secret-token-123");
    },
    now: NOW,
  });
  const res = await h.fetchHandler(fetchRequest(signedPost()));
  assert.equal(res.status, 401);
  const body = await res.text();
  assert.deepEqual(JSON.parse(body), {
    error: "signature verification failed",
    code: "VERIFICATION_ERROR",
  });
  assert.equal(body.includes("vault exploded"), false);
  assert.equal(body.includes("secret-token-123"), false);
  assert.equal(h.calls.length, 0);
});

test("an unknown keyid through the async resolver is answered 401 KEY_RESOLUTION_FAILED", async () => {
  const h = makeHandler({
    keyResolver: tickingResolver({ count: 0 }, () => undefined),
    now: NOW,
  });
  const res = await h.fetchHandler(fetchRequest(signedPost()));
  assert.equal(res.status, 401);
  assert.deepEqual(JSON.parse(await res.text()), {
    error: "signature verification failed",
    code: "KEY_RESOLUTION_FAILED",
  });
  assert.equal(h.calls.length, 0);
});

test("an async resolver that returns the wrong key is answered 401 SIGNATURE_MISMATCH", async () => {
  // The awaited value is actually used: resolving to a different key
  // must fail the crypto check, not pass on the keyid claim alone.
  const h = makeHandler({
    keyResolver: tickingResolver({ count: 0 }, () => wrongKey.publicKey),
    now: NOW,
  });
  const res = await h.fetchHandler(fetchRequest(signedPost()));
  assert.equal(res.status, 401);
  assert.deepEqual(JSON.parse(await res.text()), {
    error: "signature verification failed",
    code: "SIGNATURE_MISMATCH",
  });
  assert.equal(h.calls.length, 0);
});

test("a tampered body is answered 401 BODY_DIGEST_MISMATCH", async () => {
  // signRequest covers content-digest by default, so a body swap is
  // caught by the digest check before the signature bytes are even
  // compared — still a 401, still fail-closed.
  const h = makeHandler({
    keyResolver: tickingResolver({ count: 0 }, (keyId) =>
      keyId === "gateway-key" ? gateway.publicKey : undefined,
    ),
    now: NOW,
  });
  const res = await h.fetchHandler(
    fetchRequest(signedPost(), TAMPERED_BODY),
  );
  assert.equal(res.status, 401);
  assert.deepEqual(JSON.parse(await res.text()), {
    error: "signature verification failed",
    code: "BODY_DIGEST_MISMATCH",
  });
  assert.equal(h.calls.length, 0);
});

test("an oversized body is answered 413 and the async resolver is never called", async () => {
  const resolverCalls = { count: 0 };
  const h = makeHandler(
    {
      keyResolver: tickingResolver(resolverCalls, (keyId) =>
        keyId === "gateway-key" ? gateway.publicKey : undefined,
      ),
      now: NOW,
    },
    { maxBodyBytes: 32 },
  );
  const bigBody = JSON.stringify({
    settled: true,
    amount: 100,
    pad: "x".repeat(32),
  });
  assert.ok(Buffer.byteLength(bigBody) > 32);
  const res = await h.fetchHandler(
    fetchRequest(signedPost(bigBody), bigBody),
  );
  assert.equal(res.status, 413);
  assert.deepEqual(JSON.parse(await res.text()), {
    error: "request body too large",
    code: "BODY_TOO_LARGE",
  });
  assert.equal(resolverCalls.count, 0);
  assert.equal(h.calls.length, 0);
});

test("an expired signature through the async handler is answered 401 EXPIRED", async () => {
  const h = makeHandler({
    keyResolver: tickingResolver({ count: 0 }, (keyId) =>
      keyId === "gateway-key" ? gateway.publicKey : undefined,
    ),
    now: NOW,
  });
  const res = await h.fetchHandler(
    fetchRequest(signedPost(BODY, { expires: NOW - 10 })),
  );
  assert.equal(res.status, 401);
  assert.deepEqual(JSON.parse(await res.text()), {
    error: "signature verification failed",
    code: "EXPIRED",
  });
  assert.equal(h.calls.length, 0);
});

test("sync and async fetch handlers agree on the same inputs, good and tampered", async () => {
  const syncCalls: VerifyResult[] = [];
  const syncHandler = createVerifiedFetchHandler(
    { key: gateway.publicKey, now: NOW },
    (_req, result) => {
      syncCalls.push(result);
      return new Response(
        JSON.stringify({ ok: true, keyId: result.keyId ?? null }),
        {
          status: 200,
          headers: { "content-type": "application/json" },
        },
      );
    },
  );
  const asyncH = makeHandler({
    keyResolver: tickingResolver({ count: 0 }, (keyId) =>
      keyId === "gateway-key" ? gateway.publicKey : undefined,
    ),
    now: NOW,
  });
  for (const body of [BODY, TAMPERED_BODY]) {
    const signed = signedPost();
    const syncRes = await syncHandler(fetchRequest(signed, body));
    const asyncRes = await asyncH.fetchHandler(fetchRequest(signed, body));
    assert.equal(asyncRes.status, syncRes.status);
    assert.equal(await asyncRes.text(), await syncRes.text());
  }
  assert.equal(syncCalls.length, 1);
  assert.equal(asyncH.calls.length, 1);
});

test("a verifier with no key source throws at creation time, naming the async factory", () => {
  assert.throws(
    () =>
      createVerifiedFetchHandlerAsync({} as VerifyOptionsAsync, () =>
        new Response("ok"),
      ),
    /createVerifiedFetchHandlerAsync: invalid verifyOpts: verifyRequest: one of `key`, `keyResolver`, or `candidateKeys` must be provided/,
  );
});

test("a non-positive maxBodyBytes throws at creation time, naming the async factory", () => {
  for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(
      () =>
        createVerifiedFetchHandlerAsync(
          { key: gateway.publicKey },
          () => new Response("ok"),
          { maxBodyBytes: bad },
        ),
      /createVerifiedFetchHandlerAsync: maxBodyBytes must be a positive integer/,
    );
  }
});

test("an unknown handler option throws at creation time, naming the async factory", () => {
  assert.throws(
    () =>
      createVerifiedFetchHandlerAsync(
        { key: gateway.publicKey },
        () => new Response("ok"),
        { bogus: true } as unknown as CreateVerifiedFetchHandlerOptionsAsync,
      ),
    /invalid createVerifiedFetchHandlerAsync options: unknown option "bogus"/,
  );
});

test("dual-signed requests verify through per-label async resolvers, one bad label fails closed", async () => {
  const resolverCalls = { count: 0 };
  const h = makeHandler(
    {
      key: gateway.publicKey,
      now: NOW,
    },
    {
      verifyAllLabels: {
        keyResolvers: {
          merchant: tickingResolver(resolverCalls, (keyId) =>
            keyId === "merchant-key" ? merchant.publicKey : undefined,
          ),
          gateway: tickingResolver(resolverCalls, (keyId) =>
            keyId === "gateway-key" ? gateway.publicKey : undefined,
          ),
        },
        requiredLabels: ["merchant", "gateway"],
      },
    },
  );
  const good = await h.fetchHandler(fetchRequest(dualSignedPost()));
  assert.equal(good.status, 200);
  assert.equal(h.calls.length, 1);
  const aggregate = h.calls[0] as VerifyResult;
  assert.equal(aggregate.ok, true);
  assert.equal(aggregate.label, "");
  assert.equal(aggregate.perLabelResults?.length, 2);
  assert.deepEqual(
    aggregate.perLabelResults?.map((r) => r.keyId).sort(),
    ["gateway-key", "merchant-key"],
  );
  assert.equal(resolverCalls.count, 2);

  const tampered = await h.fetchHandler(
    fetchRequest(tamperLabelSignature(dualSignedPost(), "gateway")),
  );
  assert.equal(tampered.status, 401);
  assert.deepEqual(JSON.parse(await tampered.text()), {
    error: "signature verification failed",
    code: "SIGNATURE_MISMATCH",
  });
  assert.equal(h.calls.length, 1);
});
