import test from "node:test";
import assert from "node:assert/strict";
import {
  exportPublicKeyJwk,
  generateEd25519KeyPair,
  JwksKeyStore,
  type JwksFetchImpl,
  type JwksFetchInit,
  type JwksFetchResponse,
  type JwksRefreshOptions,
} from "../src/index.js";

const URL = "https://gateway.example.com/.well-known/jwks.json";
const ABORTED_MSG = "JwksKeyStore: JWKS refresh aborted";

// Compile-time shape pin: `JwksRefreshOptions` is exactly the
// one-field `{ signal?: AbortSignal }` bag, assignable in both
// directions. Adding a required field, or changing `signal`'s type,
// breaks this file's compilation.
type OptsExtendsPlain = JwksRefreshOptions extends { signal?: AbortSignal }
  ? true
  : false;
type PlainExtendsOpts = { signal?: AbortSignal } extends JwksRefreshOptions
  ? true
  : false;
const shapePin: [OptsExtendsPlain, PlainExtendsOpts] = [true, true];
void shapePin;

function docFor(
  publicKey: ReturnType<typeof generateEd25519KeyPair>["publicKey"],
  kid = "ed-key-1",
) {
  return { keys: [{ ...exportPublicKeyJwk(publicKey), kid }] };
}

function okResponse(body: unknown): JwksFetchResponse {
  return { ok: true, status: 200, json: async () => body };
}

/** A 200 response reporting an `ETag` header, case-insensitively. */
function etagResponse(etag: string, body: unknown): JwksFetchResponse {
  return {
    ok: true,
    status: 200,
    json: async () => body,
    headers: {
      get: (name: string) => (name.toLowerCase() === "etag" ? etag : null),
    },
  };
}

/** A 304 response whose `json()` throws if called: a 304 has no body. */
function notModifiedResponse(): JwksFetchResponse {
  return {
    ok: false,
    status: 304,
    json: async () => {
      throw new Error("json() must not be called on a 304 response");
    },
  };
}

function emptyStats() {
  return {
    refreshes: 0,
    refreshFailures: 0,
    hits: 0,
    misses: 0,
    conditionalRefreshes: 0,
    notModified: 0,
    duplicateKids: 0,
    staleResolutions: 0,
  };
}

/** A manually settled promise: the test decides when a fetch lands. */
function deferred<T = void>() {
  let resolve!: (value: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function preAborted(): AbortSignal {
  const controller = new AbortController();
  controller.abort();
  return controller.signal;
}

test("jwks JwksRefreshOptions: explicit undefined signal and unknown keys are inert", async () => {
  const { publicKey } = generateEd25519KeyPair();
  let fetchCalls = 0;
  const store = new JwksKeyStore(URL, {
    fetchImpl: async () => {
      fetchCalls++;
      return okResponse(docFor(publicKey));
    },
  });
  // An explicit `undefined` signal is exactly an absent one. (The
  // cast is needed because `exactOptionalPropertyTypes` rejects
  // the literal at compile time; JS callers and spread-built
  // option bags still produce this shape at runtime.)
  await store.refresh(
    { signal: undefined } as unknown as JwksRefreshOptions,
  );
  assert.equal(store.size, 1);
  // Unknown keys are ignored: only `signal` is read. A misspelled
  // key therefore means *no* cancellation — the refresh below runs
  // to completion even though the signal under the wrong key is
  // already aborted. (The honest limit is documented in the README:
  // the options bag is read by destructuring, not validated key by
  // key.)
  const misspelled = { signa1: preAborted() } as unknown as JwksRefreshOptions;
  await store.refresh(misspelled);
  assert.equal(fetchCalls, 2);
  assert.deepEqual(store.stats(), { ...emptyStats(), refreshes: 2 });
});

test("jwks JwksRefreshOptions: a pre-aborted refresh() does not join the in-flight refresh", async () => {
  const { publicKey } = generateEd25519KeyPair();
  const gate = deferred();
  let fetchCalls = 0;
  const store = new JwksKeyStore(URL, {
    fetchImpl: async () => {
      fetchCalls++;
      await gate.promise;
      return okResponse(docFor(publicKey));
    },
  });
  const first = store.refresh();
  // The pre-aborted check runs before the single-flight join, so
  // this call throws synchronously instead of sharing the flight —
  // and the shared flight is undisturbed by the refusal.
  assert.throws(
    () => store.refresh({ signal: preAborted() }),
    (err: unknown) => err instanceof Error && err.message === ABORTED_MSG,
  );
  gate.resolve();
  await first;
  assert.equal(fetchCalls, 1);
  assert.equal(store.size, 1);
  assert.ok(store.resolve("ed-key-1"));
  // The refused call counted nothing; the flight counted once.
  assert.deepEqual(store.stats(), {
    ...emptyStats(),
    refreshes: 1,
    hits: 1,
  });
});

test("jwks JwksRefreshOptions: a pre-aborted refreshIfStale() returns false without joining the in-flight refresh", async () => {
  const { publicKey } = generateEd25519KeyPair();
  const gate = deferred();
  let fetchCalls = 0;
  const store = new JwksKeyStore(URL, {
    fetchImpl: async () => {
      fetchCalls++;
      await gate.promise;
      return okResponse(docFor(publicKey));
    },
  });
  const first = store.refresh();
  // Returns false at once — while the gate is still closed, so the
  // answer cannot have come from joining the flight — where the
  // same pre-aborted signal makes refresh() throw.
  assert.equal(
    await store.refreshIfStale({ signal: preAborted() }),
    false,
  );
  gate.resolve();
  await first;
  assert.equal(fetchCalls, 1);
  assert.equal(store.size, 1);
  assert.deepEqual(store.stats(), { ...emptyStats(), refreshes: 1 });
});

test("jwks JwksRefreshOptions: aborting a slow 304 does not advance freshness, and the ETag survives", async () => {
  const { publicKey } = generateEd25519KeyPair();
  const doc = docFor(publicKey);
  let t = 1_700_000_000;
  const gate = deferred();
  const inits: (JwksFetchInit | undefined)[] = [];
  let call = 0;
  const fetchImpl: JwksFetchImpl = async (_url, init) => {
    call++;
    inits.push(init);
    if (call === 1) return etagResponse('"v1"', doc);
    if (call === 2) {
      await gate.promise; // the 304 is slow; the abort lands first
      return notModifiedResponse();
    }
    return notModifiedResponse();
  };
  const store = new JwksKeyStore(URL, { fetchImpl, ttlSec: 120, now: () => t });
  await store.refresh();
  assert.equal(store.lastRefreshedAt, 1_700_000_000);

  t = 1_700_000_500; // stale: the conditional refresh matters
  const controller = new AbortController();
  const pending = store.refresh({ signal: controller.signal });
  controller.abort();
  gate.resolve();
  await assert.rejects(
    () => pending,
    (err: unknown) => err instanceof Error && err.message === ABORTED_MSG,
  );
  // The conditional request really carried the remembered ETag…
  assert.deepEqual(inits[1]?.headers, { "If-None-Match": '"v1"' });
  // …but the abort was honoured before the 304 could advance
  // freshness: timestamp, staleness, and the conditional counters
  // are exactly as before, and the abort counts once as a failure.
  assert.equal(store.lastRefreshedAt, 1_700_000_000);
  assert.equal(store.isStale(), true);
  assert.equal(store.size, 1);
  assert.deepEqual(store.stats(), {
    ...emptyStats(),
    refreshes: 1,
    refreshFailures: 1,
  });

  // The remembered ETag survived the aborted 304: the next refresh
  // is conditional again, and this time the 304 lands.
  await store.refresh();
  assert.deepEqual(inits[2]?.headers, { "If-None-Match": '"v1"' });
  assert.equal(store.lastRefreshedAt, 1_700_000_500);
  assert.equal(store.isStale(), false);
  assert.deepEqual(store.stats(), {
    ...emptyStats(),
    refreshes: 2,
    refreshFailures: 1,
    conditionalRefreshes: 1,
    notModified: 1,
  });
});

test("jwks JwksRefreshOptions: an abort landing before a fetch failure beats the failure and the retry policy", async () => {
  const gate = deferred();
  let fetchCalls = 0;
  const sleepDelays: number[] = [];
  const store = new JwksKeyStore(URL, {
    fetchImpl: async () => {
      fetchCalls++;
      await gate.promise;
      throw new Error("network down");
    },
    fetchRetries: 2,
    sleepImpl: async (ms: number) => {
      sleepDelays.push(ms);
    },
  });
  const controller = new AbortController();
  const pending = store.refresh({ signal: controller.signal });
  controller.abort();
  gate.resolve();
  // The fetch fails *after* the abort fired: the caller sees the
  // aborted error, not the wrapped fetch failure, and the retry
  // policy never starts a backoff sleep.
  await assert.rejects(
    () => pending,
    (err: unknown) => err instanceof Error && err.message === ABORTED_MSG,
  );
  assert.equal(fetchCalls, 1);
  assert.deepEqual(sleepDelays, []);
  assert.deepEqual(store.stats(), { ...emptyStats(), refreshFailures: 1 });
});

test("jwks JwksRefreshOptions: an abort landing inside the backoff sleep starts no new attempt", async () => {
  const { publicKey } = generateEd25519KeyPair();
  let fetchCalls = 0;
  const sleepDelays: number[] = [];
  const controller = new AbortController();
  const store = new JwksKeyStore(URL, {
    fetchImpl: async () => {
      fetchCalls++;
      if (fetchCalls === 1) throw new Error("network down");
      return okResponse(docFor(publicKey));
    },
    fetchRetries: 1,
    // The abort fires synchronously inside the sleep itself and
    // the sleep then resolves normally: only the post-sleep abort
    // check can stop the next attempt.
    sleepImpl: async (ms: number) => {
      sleepDelays.push(ms);
      controller.abort();
    },
  });
  await assert.rejects(
    () => store.refresh({ signal: controller.signal }),
    (err: unknown) => err instanceof Error && err.message === ABORTED_MSG,
  );
  assert.equal(fetchCalls, 1);
  assert.deepEqual(sleepDelays, [1000]);
  assert.equal(store.size, 0);
  assert.deepEqual(store.stats(), { ...emptyStats(), refreshFailures: 1 });
});

test("jwks JwksRefreshOptions: the owner's abort rejects every joiner and counts one failure", async () => {
  const { publicKey } = generateEd25519KeyPair();
  const gate = deferred();
  let fetchCalls = 0;
  const store = new JwksKeyStore(URL, {
    fetchImpl: async () => {
      fetchCalls++;
      await gate.promise;
      return okResponse(docFor(publicKey));
    },
  });
  const controller = new AbortController();
  const owner = store.refresh({ signal: controller.signal });
  const joiner = store.refresh();
  const staleJoiner = store.refreshIfStale();
  controller.abort();
  gate.resolve();
  // One shared flight, one shared outcome: every waiter receives
  // the aborted error, and the single-flight body counts the
  // failure exactly once however many callers shared it.
  for (const pending of [owner, joiner, staleJoiner]) {
    await assert.rejects(
      () => pending,
      (err: unknown) => err instanceof Error && err.message === ABORTED_MSG,
    );
  }
  assert.equal(fetchCalls, 1);
  assert.equal(store.size, 0);
  assert.equal(store.lastRefreshedAt, null);
  assert.deepEqual(store.stats(), { ...emptyStats(), refreshFailures: 1 });
});

test("jwks JwksRefreshOptions: refreshIfStale() validates options before the freshness shortcut", async () => {
  const { publicKey } = generateEd25519KeyPair();
  let t = 1_700_000_000;
  let fetchCalls = 0;
  const store = new JwksKeyStore(URL, {
    fetchImpl: async () => {
      fetchCalls++;
      return okResponse(docFor(publicKey));
    },
    ttlSec: 120,
    now: () => t,
  });
  await store.refresh();
  t = 1_700_000_060; // fresh: a valid call would return false
  assert.equal(store.isStale(), false);
  // A malformed signal is a configuration error even though no
  // refresh was needed — validation runs before the staleness
  // read, so the caller learns its options are broken instead of
  // silently receiving false.
  await assert.rejects(
    () => store.refreshIfStale({ signal: "nope" as unknown as AbortSignal }),
    (err: unknown) =>
      err instanceof Error &&
      err.message ===
        "JwksKeyStore: refresh signal must be an AbortSignal, got nope",
  );
  await assert.rejects(
    () =>
      store.refreshIfStale(
        null as unknown as Parameters<JwksKeyStore["refreshIfStale"]>[0],
      ),
    (err: unknown) =>
      err instanceof Error &&
      err.message ===
        "JwksKeyStore: refresh options must be an object, got null",
  );
  assert.equal(fetchCalls, 1);
  assert.deepEqual(store.stats(), { ...emptyStats(), refreshes: 1 });
});

test("jwks JwksRefreshOptions: aborting after a refresh settles changes nothing, and the spent signal refuses reuse", async () => {
  const { publicKey } = generateEd25519KeyPair();
  let fetchCalls = 0;
  const store = new JwksKeyStore(URL, {
    fetchImpl: async () => {
      fetchCalls++;
      return okResponse(docFor(publicKey));
    },
  });
  const controller = new AbortController();
  await store.refresh({ signal: controller.signal });
  // The refresh already settled: the late abort cannot reach back
  // into its outcome or its counting.
  controller.abort();
  assert.equal(store.size, 1);
  assert.deepEqual(store.stats(), { ...emptyStats(), refreshes: 1 });
  // The same signal is now spent: reusing it is the pre-aborted
  // case, refused before any fetch and counted nowhere.
  assert.throws(
    () => store.refresh({ signal: controller.signal }),
    (err: unknown) => err instanceof Error && err.message === ABORTED_MSG,
  );
  assert.equal(fetchCalls, 1);
  assert.deepEqual(store.stats(), { ...emptyStats(), refreshes: 1 });
});
