import test from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import {
  generateEd25519KeyPair,
  signResponse,
  verifiedFetch,
  type SignedHttpResponse,
  type VerifiedFetchResponse,
} from "../src/index.js";

// Backlog #1617: `verifiedFetch` had no way to cap how many
// redirects `"follow"` chases — the count was the underlying fetch's
// own (undici's 20), invisible to the caller, so a settlement
// callback that looped or bounced through open redirects could
// burn twenty hops before anything said no. `maxRedirects` caps
// it: with `"follow"` the helper takes over following itself
// (passing `"manual"` to the fetch implementation), counts each
// hop, and rejects with a pinned message once the cap is hit —
// never silently truncating the chain. These cases pin the cap,
// the takeover, the pre-flight validation, and the chain-ending
// rules (no `location`, unparseable `location`, non-redirect 3xx).

const CREATED = 1700000000;
const NOW = CREATED + 60;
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
        server.close(() => resolve());
      }),
  };
}

function sendSigned(
  res: ServerResponse,
  signed: SignedHttpResponse,
  body: string,
): void {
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
  res.end(body);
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

function signedDouble(
  body: string,
  extra?: {
    url?: string;
    status?: number;
    signBody?: string;
    location?: string;
  },
): VerifiedFetchResponse {
  const signed = signGatewayResponse(extra?.signBody ?? body, extra?.status ?? 200);
  const headers = new Headers(signed.headers);
  if (extra?.location !== undefined) headers.set("location", extra.location);
  return {
    status: extra?.status ?? 200,
    headers,
    arrayBuffer: async () => {
      const buf = Buffer.from(body);
      return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
    },
    body: null,
    ...(extra?.url !== undefined ? { url: extra.url } : {}),
  };
}

const signOpts = {
  keyId: "client-key",
  alg: "ed25519",
  key: clientKeys.privateKey,
  created: CREATED,
} as const;
const verifyOpts = { key: gatewayKeys.publicKey, now: NOW };

/** A two-hop chain: /a -> 302 /b -> 302 /c (signed 200). */
function chainHandler(hits: Record<string, number>, signedAt: string[]) {
  return (req: IncomingMessage, res: ServerResponse) => {
    const path = req.url ?? "/";
    hits[path] = (hits[path] ?? 0) + 1;
    if (req.headers["signature-input"] !== undefined) signedAt.push(path);
    if (path === "/a") {
      res.writeHead(302, { location: "/b" });
      res.end();
      return;
    }
    if (path === "/b") {
      res.writeHead(302, { location: "/c" });
      res.end();
      return;
    }
    sendSigned(res, signGatewayResponse(RES_BODY), RES_BODY);
  };
}

test("verifiedFetch: maxRedirects 0 refuses the first 302 — the target is never hit", async () => {
  const hits: Record<string, number> = {};
  const signedAt: string[] = [];
  const { baseUrl, close } = await listen(chainHandler(hits, signedAt));
  try {
    await assert.rejects(
      verifiedFetch(`${baseUrl}/a`, undefined, {
        sign: signOpts,
        verify: verifyOpts,
        redirect: "follow",
        maxRedirects: 0,
      }),
      (e: unknown) => {
        assert.ok(e instanceof Error, "must throw an Error");
        assert.match(
          e.message,
          /verifiedFetch: redirect limit exceeded after 0 redirect\(s\) — the response at .*\/a redirects to .*\/b; raise opts\.maxRedirects to follow further/,
        );
        return true;
      },
    );
    assert.equal(hits["/b"], undefined);
    assert.equal(hits["/c"], undefined);
  } finally {
    await close();
  }
});

test("verifiedFetch: within the cap the chain is followed, signed headers ride along, and the landing response verifies", async () => {
  const hits: Record<string, number> = {};
  const signedAt: string[] = [];
  const { baseUrl, close } = await listen(chainHandler(hits, signedAt));
  try {
    const result = await verifiedFetch(`${baseUrl}/a`, undefined, {
      sign: signOpts,
      verify: verifyOpts,
      redirect: "follow",
      maxRedirects: 2,
    });
    assert.equal(result.body, RES_BODY);
    assert.equal(result.verifyResult.ok, true);
    assert.equal(result.finalUrl, `${baseUrl}/c`);
    assert.deepEqual(hits, { "/a": 1, "/b": 1, "/c": 1 });
    // The same signed request is re-sent unchanged to each hop —
    // exactly what the default fetch does when it follows on its
    // own — so every hop sees the signature headers.
    assert.deepEqual(signedAt, ["/a", "/b", "/c"]);
  } finally {
    await close();
  }
});

test("verifiedFetch: one hop over the cap rejects with the pinned wording — the next hop is never hit", async () => {
  const hits: Record<string, number> = {};
  const signedAt: string[] = [];
  const { baseUrl, close } = await listen(chainHandler(hits, signedAt));
  try {
    await assert.rejects(
      verifiedFetch(`${baseUrl}/a`, undefined, {
        sign: signOpts,
        verify: verifyOpts,
        redirect: "follow",
        maxRedirects: 1,
      }),
      (e: unknown) => {
        assert.ok(e instanceof Error, "must throw an Error");
        assert.match(
          e.message,
          /verifiedFetch: redirect limit exceeded after 1 redirect\(s\) — the response at .*\/b redirects to .*\/c; raise opts\.maxRedirects to follow further/,
        );
        return true;
      },
    );
    assert.equal(hits["/a"], 1);
    assert.equal(hits["/b"], 1);
    assert.equal(hits["/c"], undefined);
  } finally {
    await close();
  }
});

test("verifiedFetch: an illegal maxRedirects throws before any network", async () => {
  for (const bad of [-1, 1.5, "3", NaN]) {
    let calls = 0;
    const fetchImpl = async (): Promise<VerifiedFetchResponse> => {
      calls++;
      throw new Error("fetchImpl must not be called");
    };
    await assert.rejects(
      verifiedFetch(
        "https://gateway.example/v1/settlement",
        { method: "GET" },
        {
          sign: signOpts,
          verify: verifyOpts,
          fetchImpl,
          redirect: "follow",
          maxRedirects: bad as never,
        },
      ),
      /verifiedFetch: opts\.maxRedirects must be a non-negative integer/,
    );
    assert.equal(calls, 0);
  }
});

test("verifiedFetch: maxRedirects with redirect error or manual is a configuration error, thrown before any network", async () => {
  for (const redirect of ["manual", undefined] as const) {
    let calls = 0;
    const fetchImpl = async (): Promise<VerifiedFetchResponse> => {
      calls++;
      throw new Error("fetchImpl must not be called");
    };
    await assert.rejects(
      verifiedFetch(
        "https://gateway.example/v1/settlement",
        { method: "GET" },
        {
          sign: signOpts,
          verify: verifyOpts,
          fetchImpl,
          ...(redirect !== undefined ? { redirect } : {}),
          maxRedirects: 2,
        },
      ),
      /verifiedFetch: opts\.maxRedirects only applies with opts\.redirect "follow"/,
    );
    assert.equal(calls, 0);
  }
});

test("verifiedFetch: with maxRedirects set the fetchImpl receives manual; without it follow is forwarded unchanged", async () => {
  const seen: unknown[] = [];
  const fetchImpl = async (
    _url: string,
    init: { redirect?: string },
  ): Promise<VerifiedFetchResponse> => {
    seen.push(init.redirect);
    return signedDouble(RES_BODY);
  };
  const capped = await verifiedFetch(
    "https://gateway.example/v1/settlement",
    { method: "GET" },
    { sign: signOpts, verify: verifyOpts, fetchImpl, redirect: "follow", maxRedirects: 5 },
  );
  assert.equal(capped.body, RES_BODY);
  const uncapped = await verifiedFetch(
    "https://gateway.example/v1/settlement",
    { method: "GET" },
    { sign: signOpts, verify: verifyOpts, fetchImpl, redirect: "follow" },
  );
  assert.equal(uncapped.body, RES_BODY);
  assert.deepEqual(seen, ["manual", "follow"]);
});

test("verifiedFetch: a 3xx with no location ends the chain and is verified as the final response", async () => {
  const fetchImpl = async (): Promise<VerifiedFetchResponse> =>
    signedDouble(RES_BODY, { status: 302 });
  const result = await verifiedFetch(
    "https://gateway.example/v1/settlement",
    { method: "GET" },
    { sign: signOpts, verify: verifyOpts, fetchImpl, redirect: "follow", maxRedirects: 3 },
  );
  assert.equal(result.body, RES_BODY);
  assert.equal(result.verifyResult.ok, true);
  assert.equal(result.response.status, 302);
  assert.equal(result.finalUrl, "https://gateway.example/v1/settlement");
});

test("verifiedFetch: a 3xx whose location cannot be parsed ends the chain and is verified as the final response", async () => {
  const fetchImpl = async (): Promise<VerifiedFetchResponse> =>
    signedDouble(RES_BODY, { status: 302, location: "http://exa mple/target" });
  const result = await verifiedFetch(
    "https://gateway.example/v1/settlement",
    { method: "GET" },
    { sign: signOpts, verify: verifyOpts, fetchImpl, redirect: "follow", maxRedirects: 3 },
  );
  assert.equal(result.body, RES_BODY);
  assert.equal(result.verifyResult.ok, true);
  assert.equal(result.response.status, 302);
});

test("verifiedFetch: a non-redirect 3xx with a location is not followed", async () => {
  let calls = 0;
  const fetchImpl = async (): Promise<VerifiedFetchResponse> => {
    calls++;
    return signedDouble(RES_BODY, { status: 304, location: "/elsewhere" });
  };
  const result = await verifiedFetch(
    "https://gateway.example/v1/settlement",
    { method: "GET" },
    { sign: signOpts, verify: verifyOpts, fetchImpl, redirect: "follow", maxRedirects: 3 },
  );
  assert.equal(calls, 1);
  assert.equal(result.body, RES_BODY);
  assert.equal(result.response.status, 304);
});

test("verifiedFetch: the cross-origin refusal still runs after a followed redirect", async () => {
  const { baseUrl: baseB, close: closeB } = await listen((_req, res) => {
    sendSigned(res, signGatewayResponse(RES_BODY), RES_BODY);
  });
  const { baseUrl: baseA, close: closeA } = await listen((_req, res) => {
    res.writeHead(302, { location: `${baseB}/target` });
    res.end();
  });
  try {
    await assert.rejects(
      verifiedFetch(`${baseA}/old`, undefined, {
        sign: signOpts,
        verify: verifyOpts,
        redirect: "follow",
        maxRedirects: 3,
      }),
      (e: unknown) => {
        assert.ok(e instanceof Error, "must throw an Error");
        assert.match(e.message, /verifiedFetch: cross-origin redirect to /);
        assert.match(e.message, /refused/);
        return true;
      },
    );
  } finally {
    await closeA();
    await closeB();
  }
});
