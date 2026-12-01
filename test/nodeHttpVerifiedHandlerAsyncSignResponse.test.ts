import test from "node:test";
import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import type { AddressInfo } from "node:net";
import {
  addSignature,
  createVerifiedFetchHandlerAsync,
  createVerifiedHandlerAsync,
  generateEd25519KeyPair,
  generateRsaPssKeyPair,
  secretKey,
  signRequest,
  verifyAllResponseLabels,
  verifyResponse,
  type AsyncKeyResolver,
  type CreateVerifiedFetchHandlerOptionsAsync,
  type CreateVerifiedHandlerOptionsAsync,
  type SignedHttpRequest,
  type VerifiedFetchHandler,
  type VerifiedRequestHandler,
  type VerifyOptionsAsync,
  type VerifyResult,
} from "../src/index.js";

// Backlog #1510: `createVerifiedHandlerAsync` (#1451) and
// `createVerifiedFetchHandlerAsync` (#1466) both accept opt-in
// `signResponse` / `signResponses` — the async factories take the
// options, run the creation-time dry-run, and (for the Node one) hand
// the response to the same `wrapResponseForSigning` flush — but no
// test ever exercised the async signing path: the two async test
// files (13 + 12 cases) cover verification, 413, expiry, and
// creation-time checks only. The sync twins have 25 cases across
// `nodeHttpVerifiedHandlerSignResponse.test.ts` and
// `nodeHttpVerifiedHandlerSignResponses.test.ts`. The async signing
// path is independent code — e.g. a throwing business handler used
// to crash the process with an uncaught exception instead of the
// fetch handler's 500, because the Node dispatch had no try/catch
// (fixed alongside these tests) — so this file pins it.

const CREATED = 1700000000;
const NOW = CREATED + 60;
const BODY = JSON.stringify({ settled: true, amount: 100 });

const gateway = generateEd25519KeyPair();
const merchant = generateEd25519KeyPair();
const wrongKey = generateEd25519KeyPair();
const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

/** Wire-style headers carrying a signature, as a client would send them. */
function wireHeaders(
  signed: SignedHttpRequest,
): Record<string, string | undefined> {
  return {
    "Content-Type": "application/json",
    "Signature-Input": signed.headers["signature-input"] as string,
    Signature: signed.headers["signature"] as string,
    "Content-Digest": signed.headers["content-digest"] as string,
  };
}

/** Sign a POST to the exact loopback URL the server rebuilds. */
function signedPost(
  port: number,
  body: string = BODY,
  overrides: {
    key?: typeof gateway.privateKey;
    created?: number;
    expires?: number;
  } = {},
): SignedHttpRequest {
  return signRequest(
    {
      method: "POST",
      url: `http://127.0.0.1:${port}/webhook`,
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
    },
  );
}

/** A dual-signed POST: merchant first, gateway appended. */
function dualSignedPost(port: number, body: string = BODY): SignedHttpRequest {
  const merchantSigned = signRequest(
    {
      method: "POST",
      url: `http://127.0.0.1:${port}/webhook`,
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

/** The triggering request, as the response verifier sees it. */
function triggeringRequest(
  port: number,
  overrides: { method?: string; path?: string } = {},
): {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string;
} {
  return {
    method: overrides.method ?? "POST",
    url: `http://127.0.0.1:${port}${overrides.path ?? "/webhook"}`,
    headers: { "content-type": "application/json" },
    body: BODY,
  };
}

interface FullResponse {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

/** Minimal POST client: returns the status, headers and raw body. */
function post(
  port: number,
  headers: Record<string, string | undefined>,
  body: string,
): Promise<FullResponse> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: "127.0.0.1",
        port,
        path: "/webhook",
        method: "POST",
        headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        );
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

interface NodeHarness {
  port: number;
  /** VerifyResults the business handler received, in arrival order. */
  calls: VerifyResult[];
  close: () => Promise<void>;
}

async function startAsyncServer(
  verifyOpts: VerifyOptionsAsync,
  handlerOpts?: CreateVerifiedHandlerOptionsAsync,
  business?: VerifiedRequestHandler,
): Promise<NodeHarness> {
  const calls: VerifyResult[] = [];
  const server = createServer(
    createVerifiedHandlerAsync(
      verifyOpts,
      business ??
        ((_req, res, result) => {
          calls.push(result);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ ok: true, keyId: result.keyId ?? null }));
        }),
      handlerOpts,
    ),
  );
  await new Promise<void>((resolve) =>
    server.listen(0, "127.0.0.1", resolve),
  );
  const port = (server.address() as AddressInfo).port;
  return {
    port,
    calls,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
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

function verifyOptsAsync(
  overrides: Partial<VerifyOptionsAsync> = {},
): VerifyOptionsAsync {
  return {
    keyResolver: tickingResolver({ count: 0 }, (keyId) =>
      keyId === "gateway-key" ? gateway.publicKey : undefined,
    ),
    now: NOW,
    ...overrides,
  };
}

/** Default response-signing options: ed25519, pinned creation time. */
function signOpts(
  overrides: Partial<
    CreateVerifiedHandlerOptionsAsync["signResponse"]
  > = {},
): CreateVerifiedHandlerOptionsAsync {
  return {
    signResponse: {
      key: merchant.privateKey,
      alg: "ed25519",
      keyId: "merchant-key",
      created: CREATED,
      ...overrides,
    },
  };
}

/** Default dual-label response-signing options: merchant ed25519, then gateway hmac. */
function signResponsesOpts(
  overrides: Partial<CreateVerifiedHandlerOptionsAsync> = {},
): CreateVerifiedHandlerOptionsAsync {
  return {
    signResponses: [
      {
        key: merchant.privateKey,
        alg: "ed25519",
        keyId: "merchant-key",
        label: "merchant",
        created: CREATED,
      },
      {
        key: gatewaySecret,
        alg: "hmac-sha256",
        keyId: "gateway-key",
        label: "gateway",
        created: CREATED,
      },
    ],
    ...overrides,
  };
}

// --- async Node handler ---

test("loopback: an async handler response signed with signResponse verifies via verifyResponse (label/keyid/alg pinned)", async () => {
  const h = await startAsyncServer(verifyOptsAsync(), signOpts());
  try {
    const res = await post(h.port, wireHeaders(signedPost(h.port)), BODY);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.body), {
      ok: true,
      keyId: "gateway-key",
    });
    assert.equal(h.calls.length, 1);
    // The response carries a full signature: label sig1, the
    // merchant keyid, and a content-digest over the body.
    const sigInput = res.headers["signature-input"];
    assert.equal(typeof sigInput, "string");
    assert.ok((sigInput as string).startsWith("sig1="));
    assert.ok((sigInput as string).includes('keyid="merchant-key"'));
    assert.ok((sigInput as string).includes('"@status"'));
    assert.ok((sigInput as string).includes('"content-digest"'));
    assert.equal(typeof res.headers["signature"], "string");
    assert.equal(typeof res.headers["content-digest"], "string");
    const result = verifyResponse(
      { status: res.status, headers: res.headers, body: res.body },
      {
        key: merchant.publicKey,
        request: triggeringRequest(h.port),
        now: NOW,
      },
    );
    assert.equal(result.ok, true);
    assert.equal(result.keyId, "merchant-key");
    assert.equal(result.alg, "ed25519");
    assert.equal(result.created, CREATED);
  } finally {
    await h.close();
  }
});

test("loopback: a dual-label async handler response verifies via verifyAllResponseLabels (both labels, wire order)", async () => {
  const h = await startAsyncServer(verifyOptsAsync(), signResponsesOpts());
  try {
    const res = await post(h.port, wireHeaders(signedPost(h.port)), BODY);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.body), {
      ok: true,
      keyId: "gateway-key",
    });
    assert.equal(h.calls.length, 1);
    // Both labels are on the wire, merchant first (array order).
    const sigInput = res.headers["signature-input"];
    assert.equal(typeof sigInput, "string");
    assert.ok((sigInput as string).startsWith("merchant="));
    assert.ok((sigInput as string).includes(", gateway="));
    assert.ok((sigInput as string).includes('keyid="merchant-key"'));
    assert.ok((sigInput as string).includes('keyid="gateway-key"'));
    assert.equal(typeof res.headers["signature"], "string");
    assert.equal(typeof res.headers["content-digest"], "string");
    const results = verifyAllResponseLabels(
      { status: res.status, headers: res.headers, body: res.body },
      {
        keys: { merchant: merchant.publicKey, gateway: gatewaySecret },
        request: triggeringRequest(h.port),
        requiredLabels: ["merchant", "gateway"],
        now: NOW,
      },
    );
    assert.equal(results.length, 2);
    assert.equal(results[0]?.ok, true);
    assert.equal(results[0]?.label, "merchant");
    assert.equal(results[0]?.keyId, "merchant-key");
    assert.equal(results[0]?.alg, "ed25519");
    assert.equal(results[1]?.ok, true);
    assert.equal(results[1]?.label, "gateway");
    assert.equal(results[1]?.keyId, "gateway-key");
    assert.equal(results[1]?.alg, "hmac-sha256");
  } finally {
    await h.close();
  }
});

test("a business handler that throws is answered 500 with no signature on the wire", async () => {
  const h = await startAsyncServer(
    verifyOptsAsync(),
    signOpts(),
    () => {
      throw new Error("business boom");
    },
  );
  try {
    const res = await post(h.port, wireHeaders(signedPost(h.port)), BODY);
    // A server bug, never a client verdict — and the unsigned 500
    // must not carry the signature the wrapper would have minted.
    assert.equal(res.status, 500);
    assert.deepEqual(JSON.parse(res.body), {
      error: "internal error",
      code: "INTERNAL_ERROR",
    });
    assert.equal(res.headers["signature-input"], undefined);
    assert.equal(res.headers["signature"], undefined);
    assert.equal(res.headers["content-digest"], undefined);
    assert.equal(h.calls.length, 0);
  } finally {
    await h.close();
  }
});

test("a public key, or an RSA key with ed25519, as signResponse throws at creation, naming the async factory", () => {
  const handler = () => {};
  // A public key cannot sign: the shape check passes (a public
  // ed25519 key has the same asymmetricKeyType), but the dry-run
  // sign fails in node:crypto — still at creation time, never on a
  // live request.
  assert.throws(
    () =>
      createVerifiedHandlerAsync(
        { key: gateway.publicKey },
        handler,
        {
          signResponse: {
            key: merchant.publicKey,
            alg: "ed25519",
          },
        } as CreateVerifiedHandlerOptionsAsync,
      ),
    /createVerifiedHandlerAsync: invalid signResponse options: Invalid key object type public, expected private\./,
  );
  // An RSA key paired with ed25519 is the same swapped-pair failure.
  assert.throws(
    () =>
      createVerifiedHandlerAsync(
        { key: gateway.publicKey },
        handler,
        {
          signResponse: {
            key: generateRsaPssKeyPair().privateKey,
            alg: "ed25519",
          },
        },
      ),
    /createVerifiedHandlerAsync: invalid signResponse options: signRequest: alg "ed25519" is incompatible/,
  );
});

test("signResponse and signResponses together throw at creation, naming the async factory", () => {
  assert.throws(
    () =>
      createVerifiedHandlerAsync({ key: gateway.publicKey }, () => {}, {
        signResponse: {
          key: merchant.privateKey,
          alg: "ed25519",
          keyId: "merchant-key",
        },
        signResponses: [
          {
            key: merchant.privateKey,
            alg: "ed25519",
            keyId: "merchant-key",
            label: "merchant",
          },
        ],
      }),
    /createVerifiedHandlerAsync: signResponse and signResponses are mutually exclusive — pass one of them/,
  );
});

test("verifyAllLabels (async resolvers) + signResponse: a dual-signed request verifies and the response is signed", async () => {
  const resolverCalls = { count: 0 };
  const h = await startAsyncServer(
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
      ...signOpts(),
    },
  );
  try {
    const res = await post(h.port, wireHeaders(dualSignedPost(h.port)), BODY);
    assert.equal(res.status, 200);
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
    // And the response the handler produced is signed, as configured.
    const result = verifyResponse(
      { status: res.status, headers: res.headers, body: res.body },
      {
        key: merchant.publicKey,
        request: triggeringRequest(h.port),
        now: NOW,
      },
    );
    assert.equal(result.ok, true);
    assert.equal(result.keyId, "merchant-key");
    assert.equal(result.alg, "ed25519");
  } finally {
    await h.close();
  }
});

// --- async fetch handler ---

const FETCH_URL = "http://127.0.0.1/webhook";

/** Sign a POST to the exact URL the fetch `Request` will carry. */
function signedFetchPost(body: string = BODY): SignedHttpRequest {
  return signRequest(
    {
      method: "POST",
      url: FETCH_URL,
      headers: { "content-type": "application/json" },
      body,
    },
    {
      keyId: "gateway-key",
      alg: "ed25519",
      key: gateway.privateKey,
      created: CREATED,
    },
  );
}

/** Build a real fetch `Request` from a signed request. */
function fetchRequest(signed: SignedHttpRequest, body: string = BODY): Request {
  return new Request(FETCH_URL, {
    method: "POST",
    headers: signed.headers as Record<string, string>,
    body,
  });
}

/** The triggering request, as the response verifier sees it. */
function triggeringFetchRequest(): {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string;
} {
  return {
    method: "POST",
    url: FETCH_URL,
    headers: { "content-type": "application/json" },
    body: BODY,
  };
}

interface FetchHarness {
  /** VerifyResults the business handler received, in arrival order. */
  calls: VerifyResult[];
  fetchHandler: (req: Request) => Promise<Response>;
}

function makeFetchHandler(
  opts: VerifyOptionsAsync,
  handlerOpts?: CreateVerifiedFetchHandlerOptionsAsync,
  business?: VerifiedFetchHandler,
): FetchHarness {
  const calls: VerifyResult[] = [];
  const fetchHandler = createVerifiedFetchHandlerAsync(
    opts,
    business ??
      ((_req, result) => {
        calls.push(result);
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
  return { calls, fetchHandler };
}

/** Read a fetch `Response` into the shape `verifyResponse` takes. */
async function readResponse(res: Response): Promise<{
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}> {
  return {
    status: res.status,
    headers: Object.fromEntries(res.headers.entries()),
    body: await res.text(),
  };
}

test("fetch: an async fetch handler response signed with signResponse verifies via verifyResponse", async () => {
  const h = makeFetchHandler(verifyOptsAsync(), signOpts());
  const raw = await h.fetchHandler(fetchRequest(signedFetchPost()));
  assert.equal(raw.status, 200);
  assert.equal(h.calls.length, 1);
  const res = await readResponse(raw);
  assert.deepEqual(JSON.parse(res.body), {
    ok: true,
    keyId: "gateway-key",
  });
  const sigInput = res.headers["signature-input"];
  assert.equal(typeof sigInput, "string");
  assert.ok((sigInput as string).startsWith("sig1="));
  assert.ok((sigInput as string).includes('keyid="merchant-key"'));
  assert.ok((sigInput as string).includes('"@status"'));
  assert.ok((sigInput as string).includes('"content-digest"'));
  assert.equal(typeof res.headers["signature"], "string");
  assert.equal(typeof res.headers["content-digest"], "string");
  const result = verifyResponse(res, {
    key: merchant.publicKey,
    request: triggeringFetchRequest(),
    now: NOW,
  });
  assert.equal(result.ok, true);
  assert.equal(result.keyId, "merchant-key");
  assert.equal(result.alg, "ed25519");
  assert.equal(result.created, CREATED);
});

test("fetch: a covered header the handler never sets answers 500, not an unsigned response", async () => {
  const h = makeFetchHandler(
    verifyOptsAsync(),
    signOpts({ coveredComponents: ["@status", "x-request-id"] }),
  );
  const raw = await h.fetchHandler(fetchRequest(signedFetchPost()));
  // The handler never sets x-request-id, so the response cannot be
  // signed as configured — fail closed with 500, nothing unsigned
  // on the wire.
  assert.equal(raw.status, 500);
  assert.equal(raw.headers.get("signature-input"), null);
  assert.equal(raw.headers.get("signature"), null);
  assert.deepEqual(JSON.parse(await raw.text()), {
    error: "internal error",
    code: "INTERNAL_ERROR",
  });
});

test("fetch: a business handler that throws is answered 500 with no signature on the wire", async () => {
  const h = makeFetchHandler(
    verifyOptsAsync(),
    signOpts(),
    () => {
      throw new Error("business boom");
    },
  );
  const raw = await h.fetchHandler(fetchRequest(signedFetchPost()));
  assert.equal(raw.status, 500);
  assert.equal(raw.headers.get("signature-input"), null);
  assert.equal(raw.headers.get("signature"), null);
  assert.deepEqual(JSON.parse(await raw.text()), {
    error: "internal error",
    code: "INTERNAL_ERROR",
  });
  assert.equal(h.calls.length, 0);
});
