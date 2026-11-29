import test from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import {
  generateEd25519KeyPair,
  isVerifyError,
  signResponse,
  verifiedFetch,
  type SignedHttpResponse,
  type VerifiedFetchFn,
  type VerifiedFetchSignOptions,
  type VerifiedFetchVerifyOptions,
} from "../src/index.js";

// Backlog #1460: `verifiedFetch` had no timeout — cancellation only
// worked when the caller passed an `AbortSignal` (`init.signal`,
// #1112), so a caller that passed none had no way to bound the wait
// on a hung payment-gateway peer. `opts.timeoutMs` adds that bound:
// a deadline aborts the fetch and rejects with a pinned timeout
// message. These cases pin the deadline end to end: the timeout
// firing on a hung fetch (and the injected implementation seeing an
// aborted signal), a fast response verifying normally inside the
// deadline, illegal `timeoutMs` values failing fast before any
// network, the caller's own signal still winning over a long
// deadline, the timer being cleared once the fetch settles (no
// lingering handle, no late abort), the default global fetch being
// bounded against a hung loopback server, and the deadline bounding
// the fetch only — a slow body read after a fast first response is
// still governed by the caller's signal alone.

const CREATED = 1700000000;
const NOW = CREATED + 60;
const REQ_BODY = JSON.stringify({ amount: 100, currency: "USD" });
const RES_BODY = JSON.stringify({ status: "settled", amount: 100 });

const clientKeys = generateEd25519KeyPair();
const gatewayKeys = generateEd25519KeyPair();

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
        // A hung peer holds its socket open: destroy in-flight
        // connections so the test process can exit.
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

function signGatewayResponse(body?: string, status = 200): SignedHttpResponse {
  return signResponse(
    {
      status,
      headers: { "content-type": "application/json" },
      ...(body !== undefined ? { body } : {}),
    },
    {
      keyId: "gateway-key",
      alg: "ed25519",
      key: gatewayKeys.privateKey,
      created: CREATED,
    },
  );
}

function signOpts(): VerifiedFetchSignOptions {
  return {
    keyId: "client-key",
    alg: "ed25519",
    key: clientKeys.privateKey,
    created: CREATED,
  };
}

function verifyOpts(): VerifiedFetchVerifyOptions {
  return { key: gatewayKeys.publicKey, now: NOW };
}

/**
 * Guard a call that must settle via the timeout or the abort: if the
 * deadline never fired the call would hang forever, so the test
 * fails on a timeout instead of hanging the suite.
 */
async function withSettleGuard<T>(
  promise: Promise<T>,
  what: string,
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(
      () => reject(new Error(`timed out: deadline did not end ${what}`)),
      5000,
    );
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

function signedResponseInit(): {
  status: number;
  headers: Headers;
  arrayBuffer: () => Promise<ArrayBuffer>;
  body: ReadableStream<Uint8Array<ArrayBuffer>>;
} {
  const signed = signGatewayResponse(RES_BODY);
  return {
    status: 200,
    headers: new Headers(signed.headers),
    arrayBuffer: async () => new ArrayBuffer(0),
    body: new ReadableStream<Uint8Array<ArrayBuffer>>({
      start(c) {
        c.enqueue(new TextEncoder().encode(RES_BODY));
        c.close();
      },
    }),
  };
}

test("verifiedFetch: timeoutMs aborts a hung fetchImpl with the pinned timeout message", async () => {
  let seenSignal: AbortSignal | undefined;
  const fetchImpl: VerifiedFetchFn = async (_url, init) => {
    seenSignal = init.signal;
    // Hang until the signal fires, then reject with the signal's
    // own reason — what a real fetch does on abort.
    await new Promise<never>((_resolve, reject) => {
      init.signal?.addEventListener(
        "abort",
        () => reject(init.signal?.reason ?? new Error("aborted")),
        { once: true },
      );
    });
    throw new Error("unreachable");
  };
  const started = Date.now();
  await assert.rejects(
    withSettleGuard(
      verifiedFetch(
        "http://127.0.0.1:9/echo",
        { method: "POST", body: REQ_BODY },
        { sign: signOpts(), verify: verifyOpts(), fetchImpl, timeoutMs: 50 },
      ),
      "the hung fetchImpl",
    ),
    (e: unknown) => {
      assert.ok(e instanceof Error, "must throw an Error");
      assert.equal(
        e.message,
        "verifiedFetch: request timed out after 50ms",
      );
      assert.ok(!isVerifyError(e), "a timeout is not a verification failure");
      return true;
    },
  );
  // Fast: the call ended on the deadline (~50ms), it did not wait
  // out any fetch or verification timeout.
  assert.ok(Date.now() - started < 5000, "timeout must end the call quickly");
  // The implementation saw the abort: the deadline reached it
  // through the merged signal, so it could stop its own work.
  assert.ok(seenSignal !== undefined, "fetchImpl must receive a signal");
  assert.equal(seenSignal.aborted, true);
});

test("verifiedFetch: a fast response inside timeoutMs verifies normally", async () => {
  const fetchImpl: VerifiedFetchFn = async () => signedResponseInit();
  const result = await verifiedFetch(
    "https://gateway.example/v1/settlement",
    { method: "POST", body: REQ_BODY },
    { sign: signOpts(), verify: verifyOpts(), fetchImpl, timeoutMs: 5000 },
  );
  assert.equal(result.body, RES_BODY);
  assert.equal(result.verifyResult.ok, true);
  assert.equal(result.verifyResult.keyId, "gateway-key");
});

test("verifiedFetch: illegal timeoutMs values throw before any network, zero fetch calls", async () => {
  let calls = 0;
  const fetchImpl: VerifiedFetchFn = async () => {
    calls++;
    return signedResponseInit();
  };
  for (const bad of [0, -1, 1.5, NaN, Infinity, "100", null, {}]) {
    await assert.rejects(
      verifiedFetch(
        "http://127.0.0.1:9/echo",
        { method: "POST", body: REQ_BODY },
        {
          sign: signOpts(),
          verify: verifyOpts(),
          fetchImpl,
          timeoutMs: bad as unknown as number,
        },
      ),
      /timeoutMs must be a positive integer/,
    );
  }
  assert.equal(calls, 0);
});

test("verifiedFetch: the caller's signal abort still wins over a long timeoutMs", async () => {
  const controller = new AbortController();
  const fetchImpl: VerifiedFetchFn = async (_url, init) => {
    // Hang until the signal fires, then reject with the signal's
    // own reason — what a real fetch does on abort.
    await new Promise<never>((_resolve, reject) => {
      init.signal?.addEventListener(
        "abort",
        () => reject(init.signal?.reason ?? new Error("aborted")),
        { once: true },
      );
    });
    throw new Error("unreachable");
  };
  setTimeout(() => controller.abort(), 10);
  await assert.rejects(
    withSettleGuard(
      verifiedFetch(
        "http://127.0.0.1:9/echo",
        { method: "POST", body: REQ_BODY, signal: controller.signal },
        {
          sign: signOpts(),
          verify: verifyOpts(),
          fetchImpl,
          timeoutMs: 5000,
        },
      ),
      "the hung fetchImpl",
    ),
    (e: unknown) => {
      assert.ok(e instanceof Error, "must throw an Error");
      assert.equal(e.name, "AbortError");
      assert.ok(!isVerifyError(e), "an abort is not a verification failure");
      assert.doesNotMatch(e.message, /timed out after/);
      return true;
    },
  );
});

test("verifiedFetch: the timer is cleared once the fetch settles — no late abort", async () => {
  let seenSignal: AbortSignal | undefined;
  const fetchImpl: VerifiedFetchFn = async (_url, init) => {
    seenSignal = init.signal;
    return signedResponseInit();
  };
  const result = await verifiedFetch(
    "https://gateway.example/v1/settlement",
    { method: "POST", body: REQ_BODY },
    { sign: signOpts(), verify: verifyOpts(), fetchImpl, timeoutMs: 50 },
  );
  assert.equal(result.body, RES_BODY);
  assert.equal(result.verifyResult.ok, true);
  // Wait past the deadline: a timer left behind would have aborted
  // the merged signal by now.
  await new Promise((resolve) => setTimeout(resolve, 150));
  assert.ok(seenSignal !== undefined, "fetchImpl must receive a signal");
  assert.equal(
    seenSignal.aborted,
    false,
    "the deadline must not fire after the fetch settled",
  );
});

test("verifiedFetch: default global fetch is bounded against a hung loopback server", async () => {
  const { baseUrl, close } = await listen((_req, _res) => {
    // Never respond: the peer hangs, so only the deadline can end it.
  });
  try {
    const started = Date.now();
    await assert.rejects(
      withSettleGuard(
        verifiedFetch(
          `${baseUrl}/hang`,
          { method: "GET" },
          { sign: signOpts(), verify: verifyOpts(), timeoutMs: 50 },
        ),
        "the hung loopback fetch",
      ),
      (e: unknown) => {
        assert.ok(e instanceof Error, "must throw an Error");
        assert.equal(
          e.message,
          "verifiedFetch: request timed out after 50ms",
        );
        assert.ok(!isVerifyError(e), "a timeout is not a verification failure");
        return true;
      },
    );
    assert.ok(Date.now() - started < 5000, "timeout must end the default fetch quickly");
  } finally {
    await close();
  }
});

test("verifiedFetch: the deadline bounds the fetch only — a slow body read is still the caller's signal", async () => {
  const controller = new AbortController();
  const stream = new ReadableStream<Uint8Array<ArrayBuffer>>({
    start(c) {
      c.enqueue(new TextEncoder().encode(RES_BODY));
    },
    pull() {
      // The rest of the body never arrives: the read waits until
      // the caller's signal aborts.
      return new Promise<void>(() => {});
    },
  });
  const fetchImpl: VerifiedFetchFn = async () => ({
    status: 200,
    headers: new Headers(signGatewayResponse(RES_BODY).headers),
    arrayBuffer: async () => new ArrayBuffer(0),
    body: stream,
  });
  // The fetch resolves at once, so the 50ms deadline is cleared
  // before it could fire; the abort below lands on the body read.
  const promise = verifiedFetch(
    "http://127.0.0.1:9/echo",
    { method: "POST", body: REQ_BODY, signal: controller.signal },
    { sign: signOpts(), verify: verifyOpts(), fetchImpl, timeoutMs: 50 },
  );
  await new Promise((resolve) => setTimeout(resolve, 200));
  controller.abort();
  await assert.rejects(
    withSettleGuard(promise, "the hung body stream"),
    (e: unknown) => {
      assert.ok(e instanceof Error, "must throw an Error");
      assert.equal(e.name, "AbortError");
      assert.ok(!isVerifyError(e), "an abort is not a verification failure");
      assert.doesNotMatch(e.message, /timed out after/);
      return true;
    },
  );
});
