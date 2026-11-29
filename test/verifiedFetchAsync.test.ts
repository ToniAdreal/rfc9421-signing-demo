import test from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import {
  addResponseSignature,
  generateEd25519KeyPair,
  isVerifyError,
  secretKey,
  signResponse,
  verifiedFetch,
  type SignedHttpResponse,
  type VerifiedFetchFn,
  type VerifiedFetchSignOptions,
  type VerifiedFetchVerifyOptions,
} from "../src/index.js";

// Backlog #1475: `verifiedFetch` only verified through the synchronous
// `verifyResponse` / `verifyAllResponseLabels` — its `keyResolver` was
// the sync signature, so an async keystore (JWKS fetched on demand,
// Vault, KMS) could not be handed to the outbound client at all, even
// though `verifyRequestAsync` / `verifyResponseAsync` /
// `createVerifiedFetchHandlerAsync` (#1439 / #1447 / #1466) already
// support async resolvers. `verify.verifyAsync` closes that gap: the
// async form of the verify options, verified with
// `verifyResponseAsync` (or `verifyAllResponseLabelsAsync` when
// `verifyAllLabels` is set inside it). These cases pin the async path
// end to end: the round-trip with a real async hop, a sync resolver
// still assignable, unknown keyid and throwing-resolver containment,
// a tampered response still failing, the pre-flight dry run never
// calling the resolver, missing-key-source and stray-option
// configuration errors failing before any network, and the multi-label
// async path (dual-signed merchant/gateway settlement flow).

const CREATED = 1700000000;
const NOW = CREATED + 60;
const REQ_BODY = JSON.stringify({ amount: 100, currency: "USD" });
const RES_BODY = JSON.stringify({ status: "settled", amount: 100 });

const clientKeys = generateEd25519KeyPair();
const gatewayKeys = generateEd25519KeyPair();
const wrongGatewayKeys = generateEd25519KeyPair();
const merchantKeys = generateEd25519KeyPair();
const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

async function listen(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<{ baseUrl: string; close: () => Promise<void> }> {
  const server = createServer(handler);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const { port } = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

function signGatewayResponse(
  body?: string,
  key: ReturnType<typeof generateEd25519KeyPair> = gatewayKeys,
): SignedHttpResponse {
  return signResponse(
    {
      status: 200,
      headers: { "content-type": "application/json" },
      ...(body !== undefined ? { body } : {}),
    },
    {
      keyId: "gateway-key",
      alg: "ed25519",
      key: key.privateKey,
      created: CREATED,
    },
  );
}

function signDualResponse(body: string): SignedHttpResponse {
  const merchantSigned = signResponse(
    {
      status: 200,
      headers: { "content-type": "application/json" },
      body,
    },
    {
      keyId: "merchant-key-1",
      alg: "ed25519",
      key: merchantKeys.privateKey,
      created: CREATED,
      label: "merchant",
    },
  );
  return addResponseSignature(merchantSigned, {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: CREATED,
    label: "gateway",
  });
}

function signOpts(): VerifiedFetchSignOptions {
  return {
    keyId: "client-key",
    alg: "ed25519",
    key: clientKeys.privateKey,
    created: CREATED,
  };
}

/** The async verify options object, without the `| undefined` the
 * optional property carries (`exactOptionalPropertyTypes` is on, so
 * the indexed-access type is not itself assignable to the property). */
type AsyncVerify = NonNullable<VerifiedFetchVerifyOptions["verifyAsync"]>;

/** One `setImmediate` tick: the async hop is real, not a sync return. */
function tick(): Promise<void> {
  return new Promise<void>((resolve) => setImmediate(resolve));
}

function responseInitFrom(
  signed: SignedHttpResponse,
  body: string,
): {
  status: number;
  headers: Headers;
  arrayBuffer: () => Promise<ArrayBuffer>;
  body: ReadableStream<Uint8Array<ArrayBuffer>>;
} {
  return {
    status: 200,
    headers: new Headers(signed.headers),
    arrayBuffer: async () => new ArrayBuffer(0),
    body: new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(c) {
        c.enqueue(new TextEncoder().encode(body));
        c.close();
      },
    }),
  };
}

/**
 * Guard a call that must settle: if the async resolver were never
 * awaited, a hung resolver would hold the call forever, so the test
 * fails on a timeout instead of hanging the suite.
 */
async function withSettleGuard<T>(
  promise: Promise<T>,
  what: string,
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(
      () => reject(new Error(`timed out: ${what}`)),
      5000,
    );
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

test("verifiedFetch: verifyAsync round-trips with an async keyResolver", async () => {
  let calls = 0;
  const fetchImpl: VerifiedFetchFn = async () =>
    responseInitFrom(signGatewayResponse(RES_BODY), RES_BODY);
  const result = await withSettleGuard(
    verifiedFetch(
      "https://gateway.example/v1/settlement",
      { method: "POST", body: REQ_BODY },
      {
        sign: signOpts(),
        verify: {
          verifyAsync: {
            keyResolver: async (keyId) => {
              calls++;
              await tick();
              return keyId === "gateway-key"
                ? gatewayKeys.publicKey
                : undefined;
            },
            now: NOW,
          },
        } satisfies VerifiedFetchVerifyOptions,
        fetchImpl,
      },
    ),
    "the async-resolver round-trip",
  );
  assert.equal(result.body, RES_BODY);
  assert.equal(result.verifyResult.ok, true);
  assert.equal(result.verifyResult.keyId, "gateway-key");
  // The dry run runs over an unsigned response, so the resolver is
  // consulted exactly once — by the live verification, never by the
  // pre-flight.
  assert.equal(calls, 1);
});

test("verifiedFetch: a synchronous resolver is still assignable to verifyAsync.keyResolver", async () => {
  const fetchImpl: VerifiedFetchFn = async () =>
    responseInitFrom(signGatewayResponse(RES_BODY), RES_BODY);
  const result = await verifiedFetch(
    "https://gateway.example/v1/settlement",
    { method: "POST", body: REQ_BODY },
    {
      sign: signOpts(),
      verify: {
        verifyAsync: {
          // No `async` here: `AsyncKeyResolver` accepts a sync return.
          keyResolver: (keyId) =>
            keyId === "gateway-key" ? gatewayKeys.publicKey : undefined,
          now: NOW,
        },
      } satisfies VerifiedFetchVerifyOptions,
      fetchImpl,
    },
  );
  assert.equal(result.body, RES_BODY);
  assert.equal(result.verifyResult.ok, true);
  assert.equal(result.verifyResult.keyId, "gateway-key");
});

test("verifiedFetch: verifyAsync unknown keyid fails with KEY_RESOLUTION_FAILED", async () => {
  const fetchImpl: VerifiedFetchFn = async () =>
    responseInitFrom(signGatewayResponse(RES_BODY), RES_BODY);
  await assert.rejects(
    verifiedFetch(
      "https://gateway.example/v1/settlement",
      { method: "POST", body: REQ_BODY },
      {
        sign: signOpts(),
        verify: {
          verifyAsync: {
            keyResolver: async (keyId) => {
              await tick();
              return keyId === "some-other-key"
                ? gatewayKeys.publicKey
                : undefined;
            },
            now: NOW,
          },
        } satisfies VerifiedFetchVerifyOptions,
        fetchImpl,
      },
    ),
    (e: unknown) => {
      assert.ok(isVerifyError(e), "must throw a VerifyError");
      assert.equal(e.code, "KEY_RESOLUTION_FAILED");
      return true;
    },
  );
});

test("verifiedFetch: a throwing async resolver is contained to VERIFICATION_ERROR without leaking its error", async () => {
  const fetchImpl: VerifiedFetchFn = async () =>
    responseInitFrom(signGatewayResponse(RES_BODY), RES_BODY);
  await assert.rejects(
    verifiedFetch(
      "https://gateway.example/v1/settlement",
      { method: "POST", body: REQ_BODY },
      {
        sign: signOpts(),
        verify: {
          verifyAsync: {
            keyResolver: async () => {
              await tick();
              throw new Error("kms outage secret");
            },
            now: NOW,
          },
        } satisfies VerifiedFetchVerifyOptions,
        fetchImpl,
      },
    ),
    (e: unknown) => {
      assert.ok(isVerifyError(e), "must throw a VerifyError");
      assert.equal(e.code, "VERIFICATION_ERROR");
      assert.ok(
        !e.message.includes("kms outage secret"),
        "the resolver's error must not leak into the verdict",
      );
      return true;
    },
  );
});

test("verifiedFetch: verifyAsync still rejects a response signed with the wrong key", async () => {
  const fetchImpl: VerifiedFetchFn = async () =>
    responseInitFrom(
      signGatewayResponse(RES_BODY, wrongGatewayKeys),
      RES_BODY,
    );
  await assert.rejects(
    verifiedFetch(
      "https://gateway.example/v1/settlement",
      { method: "POST", body: REQ_BODY },
      {
        sign: signOpts(),
        verify: {
          verifyAsync: {
            keyResolver: async (keyId) => {
              await tick();
              return keyId === "gateway-key"
                ? gatewayKeys.publicKey
                : undefined;
            },
            now: NOW,
          },
        } satisfies VerifiedFetchVerifyOptions,
        fetchImpl,
      },
    ),
    (e: unknown) => {
      assert.ok(isVerifyError(e), "must throw a VerifyError");
      assert.equal(e.code, "SIGNATURE_MISMATCH");
      return true;
    },
  );
});

test("verifiedFetch: verifyAsync with no key source throws before any network", async () => {
  let calls = 0;
  const fetchImpl: VerifiedFetchFn = async () => {
    calls++;
    return responseInitFrom(signGatewayResponse(RES_BODY), RES_BODY);
  };
  await assert.rejects(
    verifiedFetch(
      "https://gateway.example/v1/settlement",
      { method: "POST", body: REQ_BODY },
      {
        sign: signOpts(),
        verify: { verifyAsync: { now: NOW } } satisfies VerifiedFetchVerifyOptions,
        fetchImpl,
      },
    ),
    /one of `key`, `keyResolver`, or `candidateKeys` must be provided/,
  );
  assert.equal(calls, 0, "no fetch must happen for a keyless verifier");
});

test("verifiedFetch: an unknown option inside verifyAsync throws before any network", async () => {
  let calls = 0;
  let resolverCalls = 0;
  const fetchImpl: VerifiedFetchFn = async () => {
    calls++;
    return responseInitFrom(signGatewayResponse(RES_BODY), RES_BODY);
  };
  await assert.rejects(
    verifiedFetch(
      "https://gateway.example/v1/settlement",
      { method: "POST", body: REQ_BODY },
      {
        sign: signOpts(),
        verify: {
          verifyAsync: {
            keyResolver: async (keyId) => {
              resolverCalls++;
              await tick();
              return keyId === "gateway-key"
                ? gatewayKeys.publicKey
                : undefined;
            },
            now: NOW,
            bogus: true,
          } as AsyncVerify,
        } satisfies VerifiedFetchVerifyOptions,
        fetchImpl,
      },
    ),
    (e: unknown) => {
      assert.ok(e instanceof Error, "must throw an Error");
      assert.match(e.message, /verifiedFetch: invalid verify options/);
      assert.match(e.message, /unknown option "bogus"/);
      assert.ok(!isVerifyError(e), "a config error is not a VerifyError");
      return true;
    },
  );
  assert.equal(calls, 0, "no fetch must happen for a misconfigured verifier");
  assert.equal(
    resolverCalls,
    0,
    "the dry run must not call the resolver for a misconfigured verifier",
  );
});

test("verifiedFetch: a sync verify field beside verifyAsync throws before any network", async () => {
  let calls = 0;
  const fetchImpl: VerifiedFetchFn = async () => {
    calls++;
    return responseInitFrom(signGatewayResponse(RES_BODY), RES_BODY);
  };
  await assert.rejects(
    verifiedFetch(
      "https://gateway.example/v1/settlement",
      { method: "POST", body: REQ_BODY },
      {
        sign: signOpts(),
        verify: {
          key: gatewayKeys.publicKey,
          verifyAsync: {
            keyResolver: async (keyId) => {
              await tick();
              return keyId === "gateway-key"
                ? gatewayKeys.publicKey
                : undefined;
            },
            now: NOW,
          },
        } satisfies VerifiedFetchVerifyOptions,
        fetchImpl,
      },
    ),
    (e: unknown) => {
      assert.ok(e instanceof Error, "must throw an Error");
      assert.match(e.message, /never read in async mode/);
      assert.match(e.message, /"key"/);
      return true;
    },
  );
  assert.equal(calls, 0, "no fetch must happen for a split verifier");
});

test("verifiedFetch: verifyAsync beside sync verifyAllLabels throws before any network", async () => {
  let calls = 0;
  const fetchImpl: VerifiedFetchFn = async () => {
    calls++;
    return responseInitFrom(signGatewayResponse(RES_BODY), RES_BODY);
  };
  await assert.rejects(
    verifiedFetch(
      "https://gateway.example/v1/settlement",
      { method: "POST", body: REQ_BODY },
      {
        sign: signOpts(),
        verify: {
          verifyAllLabels: {
            key: gatewayKeys.publicKey,
            now: NOW,
          },
          verifyAsync: {
            keyResolver: async (keyId) => {
              await tick();
              return keyId === "gateway-key"
                ? gatewayKeys.publicKey
                : undefined;
            },
            now: NOW,
          },
        } satisfies VerifiedFetchVerifyOptions,
        fetchImpl,
      },
    ),
    (e: unknown) => {
      assert.ok(e instanceof Error, "must throw an Error");
      assert.match(e.message, /never read in async mode/);
      assert.match(e.message, /"verifyAllLabels"/);
      return true;
    },
  );
  assert.equal(calls, 0, "no fetch must happen for two competing modes");
});

test("verifiedFetch: a caller-supplied verifyAsync.request throws before any network", async () => {
  let calls = 0;
  const fetchImpl: VerifiedFetchFn = async () => {
    calls++;
    return responseInitFrom(signGatewayResponse(RES_BODY), RES_BODY);
  };
  await assert.rejects(
    verifiedFetch(
      "https://gateway.example/v1/settlement",
      { method: "POST", body: REQ_BODY },
      {
        sign: signOpts(),
        verify: {
          verifyAsync: {
            keyResolver: async (keyId) => {
              await tick();
              return keyId === "gateway-key"
                ? gatewayKeys.publicKey
                : undefined;
            },
            now: NOW,
            request: { method: "GET", url: "https://elsewhere.example/", headers: {} },
          } as AsyncVerify,
        } satisfies VerifiedFetchVerifyOptions,
        fetchImpl,
      },
    ),
    /"verify\.verifyAsync\.request" is managed by verifiedFetch/,
  );
  assert.equal(calls, 0, "no fetch must happen for a caller-supplied request");
});

test("verifiedFetch: verifyAsync.verifyAllLabels round-trips a dual-signed response over loopback", async () => {
  let merchantCalls = 0;
  let gatewayCalls = 0;
  const { baseUrl, close } = await listen((_req, res) => {
    const signed = signDualResponse(RES_BODY);
    res.writeHead(signed.status, {
      "content-type": "application/json",
      ...(signed.headers["content-digest"] !== undefined
        ? { "content-digest": signed.headers["content-digest"] }
        : {}),
      ...(signed.headers["signature-input"] !== undefined
        ? { "signature-input": signed.headers["signature-input"] }
        : {}),
      ...(signed.headers["signature"] !== undefined
        ? { signature: signed.headers["signature"] }
        : {}),
    });
    res.end(RES_BODY);
  });
  try {
    const result = await withSettleGuard(
      verifiedFetch(
        `${baseUrl}/v1/settlement`,
        { method: "POST", body: REQ_BODY },
        {
          sign: signOpts(),
          verify: {
            verifyAsync: {
              verifyAllLabels: {
                keyResolvers: {
                  merchant: async (keyId) => {
                    merchantCalls++;
                    await tick();
                    return keyId === "merchant-key-1"
                      ? merchantKeys.publicKey
                      : undefined;
                  },
                  gateway: async (keyId) => {
                    gatewayCalls++;
                    await tick();
                    return keyId === "gateway-key-7" ? gatewaySecret : undefined;
                  },
                },
                now: NOW,
              },
            },
          } satisfies VerifiedFetchVerifyOptions,
        },
      ),
      "the multi-label async round-trip",
    );
    assert.equal(result.body, RES_BODY);
    assert.equal(result.verifyResult.ok, true);
    assert.equal(result.verifyResults?.length, 2);
    assert.deepEqual(
      result.verifyResults?.map((r) => r.label),
      ["merchant", "gateway"],
    );
    assert.ok(result.verifyResults?.every((r) => r.ok));
    // The dry run signs only the dry-run label ("merchant", the first
    // key in the map), so the gateway resolver is consulted exactly
    // once — by the live verification — while the merchant resolver
    // may additionally have served the dry run.
    assert.equal(gatewayCalls, 1);
    assert.ok(merchantCalls >= 1);
  } finally {
    await close();
  }
});

test("verifiedFetch: verifyAsync.verifyAllLabels reports the tampered label and keeps the good one visible", async () => {
  const wrongSecret = secretKey("wrong-gateway-secret-32-bytes-00");
  const merchantSigned = signResponse(
    {
      status: 200,
      headers: { "content-type": "application/json" },
      body: RES_BODY,
    },
    {
      keyId: "merchant-key-1",
      alg: "ed25519",
      key: merchantKeys.privateKey,
      created: CREATED,
      label: "merchant",
    },
  );
  const tampered = addResponseSignature(merchantSigned, {
    keyId: "gateway-key-7",
    alg: "hmac-sha256",
    key: wrongSecret,
    created: CREATED,
    label: "gateway",
  });
  const fetchImpl: VerifiedFetchFn = async () =>
    responseInitFrom(tampered, RES_BODY);
  await assert.rejects(
    verifiedFetch(
      "https://gateway.example/v1/settlement",
      { method: "POST", body: REQ_BODY },
      {
        sign: signOpts(),
        verify: {
          verifyAsync: {
            verifyAllLabels: {
              keyResolvers: {
                merchant: async (keyId) => {
                  await tick();
                  return keyId === "merchant-key-1"
                    ? merchantKeys.publicKey
                    : undefined;
                },
                gateway: async (keyId) => {
                  await tick();
                  return keyId === "gateway-key-7" ? gatewaySecret : undefined;
                },
              },
              now: NOW,
            },
          },
        } satisfies VerifiedFetchVerifyOptions,
        fetchImpl,
      },
    ),
    (e: unknown) => {
      assert.ok(isVerifyError(e), "must throw a VerifyError");
      assert.equal(e.code, "SIGNATURE_MISMATCH");
      assert.equal(e.label, "gateway");
      assert.equal(e.verifyResults?.length, 2);
      assert.equal(e.verifyResults?.[0]?.label, "merchant");
      assert.equal(e.verifyResults?.[0]?.ok, true);
      assert.equal(e.verifyResults?.[1]?.label, "gateway");
      assert.equal(e.verifyResults?.[1]?.ok, false);
      return true;
    },
  );
});

test("verifiedFetch: a field outside verifyAllLabels inside verifyAsync throws before any network", async () => {
  let calls = 0;
  const fetchImpl: VerifiedFetchFn = async () => {
    calls++;
    return responseInitFrom(signDualResponse(RES_BODY), RES_BODY);
  };
  await assert.rejects(
    verifiedFetch(
      "https://gateway.example/v1/settlement",
      { method: "POST", body: REQ_BODY },
      {
        sign: signOpts(),
        verify: {
          verifyAsync: {
            keyResolver: async (keyId) => {
              await tick();
              return keyId === "gateway-key"
                ? gatewayKeys.publicKey
                : undefined;
            },
            verifyAllLabels: {
              keyResolvers: {
                merchant: async (keyId) => {
                  await tick();
                  return keyId === "merchant-key-1"
                    ? merchantKeys.publicKey
                    : undefined;
                },
                gateway: async (keyId) => {
                  await tick();
                  return keyId === "gateway-key-7" ? gatewaySecret : undefined;
                },
              },
              now: NOW,
            },
          },
        } satisfies VerifiedFetchVerifyOptions,
        fetchImpl,
      },
    ),
    (e: unknown) => {
      assert.ok(e instanceof Error, "must throw an Error");
      assert.match(e.message, /never read in multi-label mode/);
      assert.match(e.message, /"keyResolver"/);
      return true;
    },
  );
  assert.equal(calls, 0, "no fetch must happen for a split async verifier");
});
