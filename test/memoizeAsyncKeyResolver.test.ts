import test from "node:test";
import assert from "node:assert/strict";
import type { KeyObject } from "node:crypto";
import {
  generateEd25519KeyPair,
  memoizeAsyncKeyResolver,
  signRequest,
  verifyRequestAsync,
  type SignedHttpRequest,
} from "../src/index.js";

const CREATED = 1700000000;
const REQ = {
  method: "POST",
  url: "https://api.example.com/v1/payments",
  headers: {} as Record<string, string>,
  body: '{"amount":100}',
};

function freshReq(): typeof REQ {
  return { ...REQ, headers: { ...REQ.headers } };
}

function signAs(keyId: string, privateKey: KeyObject): SignedHttpRequest {
  return signRequest(freshReq(), {
    keyId,
    alg: "ed25519",
    key: privateKey,
    created: CREATED,
  });
}

/** A two-key store with an observable call counter behind an async resolver. */
function countingAsyncStore() {
  const k1 = generateEd25519KeyPair();
  const k2 = generateEd25519KeyPair();
  const store = new Map<string, KeyObject>([
    ["merchant-key-1", k1.publicKey],
    ["merchant-key-2", k2.publicKey],
  ]);
  let calls = 0;
  const resolver = async (
    id: string,
  ): Promise<KeyObject | undefined> => {
    calls++;
    // A real async keystore hop: one scheduler tick, like the #1469
    // bench rows use.
    await new Promise((resolve) => setImmediate(resolve));
    return store.get(id);
  };
  return { k1, k2, store, resolver, calls: () => calls };
}

test("memoizeAsyncKeyResolver: same keyid, three consecutive async verifies -> one underlying call", async () => {
  const { k1, resolver, calls } = countingAsyncStore();
  const memoized = memoizeAsyncKeyResolver(resolver, {
    ttlSec: 60,
    now: () => 1_700_000_000,
  });
  const signed = signAs("merchant-key-1", k1.privateKey);
  for (let i = 0; i < 3; i++) {
    const r = await verifyRequestAsync(signed, {
      keyResolver: memoized,
      now: CREATED,
    });
    assert.equal(r.ok, true);
  }
  assert.equal(calls(), 1);
});

test("memoizeAsyncKeyResolver: concurrent lookups for one keyid share a single underlying resolution", async () => {
  const { k1, resolver, calls } = countingAsyncStore();
  const memoized = memoizeAsyncKeyResolver(resolver, {
    ttlSec: 60,
    now: () => 1_700_000_000,
  });
  // Three lookups issued before any of them settles: single-flight.
  const [a, b, c] = await Promise.all([
    memoized("merchant-key-1"),
    memoized("merchant-key-1"),
    memoized("merchant-key-1"),
  ]);
  assert.equal(a, k1.publicKey);
  assert.equal(b, k1.publicKey);
  assert.equal(c, k1.publicKey);
  assert.equal(calls(), 1);
  // Joiners found no live entry, so they count as misses even though
  // no new underlying call was issued.
  assert.deepEqual(memoized.stats(), {
    size: 1,
    hits: 0,
    misses: 3,
    evictions: 0,
  });
  // The shared resolution is now cached: a fourth lookup is a hit.
  assert.equal(await memoized("merchant-key-1"), k1.publicKey);
  assert.equal(calls(), 1);
  assert.equal(memoized.stats().hits, 1);
});

test("memoizeAsyncKeyResolver: TTL expiry re-invokes the underlying resolver", async () => {
  let t = 1_700_000_000;
  const { k1, resolver, calls } = countingAsyncStore();
  const memoized = memoizeAsyncKeyResolver(resolver, {
    ttlSec: 10,
    now: () => t,
  });
  const signed = signAs("merchant-key-1", k1.privateKey);
  assert.equal(
    (await verifyRequestAsync(signed, { keyResolver: memoized, now: CREATED }))
      .ok,
    true,
  );
  assert.equal(calls(), 1);
  t = 1_700_000_009; // still within TTL
  assert.equal(
    (await verifyRequestAsync(signed, { keyResolver: memoized, now: CREATED }))
      .ok,
    true,
  );
  assert.equal(calls(), 1);
  t = 1_700_000_010; // exactly at TTL boundary: expired
  assert.equal(
    (await verifyRequestAsync(signed, { keyResolver: memoized, now: CREATED }))
      .ok,
    true,
  );
  assert.equal(calls(), 2);
});

test("memoizeAsyncKeyResolver: unknown keyid (undefined) is never cached", async () => {
  const { k1, resolver, calls } = countingAsyncStore();
  const memoized = memoizeAsyncKeyResolver(resolver, {
    ttlSec: 60,
    now: () => 1_700_000_000,
  });
  // Sign with a real key but claim a keyid the store does not know.
  const signed = signAs("ghost-key", k1.privateKey);
  for (let i = 0; i < 2; i++) {
    const r = await verifyRequestAsync(signed, {
      keyResolver: memoized,
      now: CREATED,
    });
    assert.equal(r.ok, false);
    assert.equal(r.code, "KEY_RESOLUTION_FAILED");
  }
  // Not cached: the store is consulted again so a rotated-in keyid is
  // discoverable on the very next verify.
  assert.equal(calls(), 2);
});

test("memoizeAsyncKeyResolver: a rejecting resolver is not cached, error propagates and recovery works", async () => {
  const { k1 } = countingAsyncStore();
  const keys = new Map<string, KeyObject>([
    ["merchant-key-1", k1.publicKey],
  ]);
  let calls = 0;
  let broken = true;
  const flaky = async (id: string): Promise<KeyObject | undefined> => {
    calls++;
    await new Promise((resolve) => setImmediate(resolve));
    if (broken) throw new Error("keystore down");
    return keys.get(id);
  };
  const memoized = memoizeAsyncKeyResolver(flaky, {
    ttlSec: 60,
    now: () => 1_700_000_000,
  });
  const signed = signAs("merchant-key-1", k1.privateKey);

  const r1 = await verifyRequestAsync(signed, {
    keyResolver: memoized,
    now: CREATED,
  });
  assert.equal(r1.ok, false);
  assert.equal(r1.code, "VERIFICATION_ERROR");
  assert.equal(r1.reason, "key resolver threw an error");
  assert.equal(calls, 1);

  // The failure was not cached: recovering the keystore is visible on
  // the next verify, and that success is then cached normally.
  broken = false;
  const r2 = await verifyRequestAsync(signed, {
    keyResolver: memoized,
    now: CREATED,
  });
  assert.equal(r2.ok, true);
  assert.equal(calls, 2);
  const r3 = await verifyRequestAsync(signed, {
    keyResolver: memoized,
    now: CREATED,
  });
  assert.equal(r3.ok, true);
  assert.equal(calls, 2);
});

test("memoizeAsyncKeyResolver: a synchronously throwing resolver rejects and is not cached", async () => {
  const { k1 } = countingAsyncStore();
  let calls = 0;
  let broken = true;
  const flaky = (id: string): KeyObject | undefined => {
    calls++;
    if (broken) throw new Error("keystore down");
    return id === "merchant-key-1" ? k1.publicKey : undefined;
  };
  const memoized = memoizeAsyncKeyResolver(flaky, {
    ttlSec: 60,
    now: () => 1_700_000_000,
  });
  await assert.rejects(memoized("merchant-key-1"), /keystore down/);
  assert.equal(calls, 1);
  broken = false;
  assert.equal(await memoized("merchant-key-1"), k1.publicKey);
  assert.equal(calls, 2);
  assert.equal(await memoized("merchant-key-1"), k1.publicKey);
  assert.equal(calls, 2); // the recovered success is cached
});

test("memoizeAsyncKeyResolver: maxEntries cap is enforced (underlying call counts)", async () => {
  const { k1 } = countingAsyncStore();
  const store = new Map<string, KeyObject>([
    ["a", k1.publicKey],
    ["b", k1.publicKey],
    ["c", k1.publicKey],
  ]);
  let calls = 0;
  const resolver = async (id: string): Promise<KeyObject | undefined> => {
    calls++;
    await new Promise((resolve) => setImmediate(resolve));
    return store.get(id);
  };
  const memoized = memoizeAsyncKeyResolver(resolver, {
    ttlSec: 60,
    maxEntries: 2,
    now: () => 1_700_000_000,
  });
  await memoized("a");
  await memoized("b");
  assert.equal(calls, 2);
  await memoized("a");
  await memoized("b");
  assert.equal(calls, 2); // both cached
  await memoized("c"); // fills beyond cap -> evicts the LRU entry (a)
  assert.equal(calls, 3);
  await memoized("b");
  await memoized("c");
  assert.equal(calls, 3); // b and c retained
  await memoized("a");
  assert.equal(calls, 4); // a was evicted
});

test("memoizeAsyncKeyResolver: LRU eviction keeps the most recently hit entry", async () => {
  const { k1 } = countingAsyncStore();
  const store = new Map<string, KeyObject>([
    ["a", k1.publicKey],
    ["b", k1.publicKey],
    ["c", k1.publicKey],
  ]);
  let calls = 0;
  const resolver = async (id: string): Promise<KeyObject | undefined> => {
    calls++;
    return store.get(id);
  };
  const memoized = memoizeAsyncKeyResolver(resolver, {
    ttlSec: 60,
    maxEntries: 2,
    now: () => 1_700_000_000,
  });
  await memoized("a");
  await memoized("b");
  assert.equal(calls, 2);
  await memoized("a"); // hit: a becomes most recently used
  assert.equal(calls, 2);
  await memoized("c"); // must evict b (LRU), not a
  assert.equal(calls, 3);
  await memoized("a");
  assert.equal(calls, 3); // a retained
  await memoized("c");
  assert.equal(calls, 3); // c retained
  await memoized("b");
  assert.equal(calls, 4); // b was evicted
});

test("memoizeAsyncKeyResolver: a hit does not extend the entry TTL", async () => {
  let t = 2_000;
  const { resolver, calls } = countingAsyncStore();
  const memoized = memoizeAsyncKeyResolver(resolver, {
    ttlSec: 10,
    now: () => t,
  });
  await memoized("merchant-key-1");
  assert.equal(calls(), 1);
  t = 2_009;
  await memoized("merchant-key-1"); // hit just before expiry
  assert.equal(calls(), 1);
  t = 2_010; // original expiry, despite the hit at 2009
  await memoized("merchant-key-1");
  assert.equal(calls(), 2);
});

test("memoizeAsyncKeyResolver: invalid resolver/options throw configuration errors", () => {
  const { resolver } = countingAsyncStore();
  assert.throws(
    () => memoizeAsyncKeyResolver(undefined as never),
    /`resolver` must be a function/,
  );
  assert.throws(
    () => memoizeAsyncKeyResolver(resolver, { ttlSec: 0 }),
    /`ttlSec` must be a finite number > 0/,
  );
  assert.throws(
    () => memoizeAsyncKeyResolver(resolver, { ttlSec: NaN }),
    /`ttlSec` must be a finite number > 0/,
  );
  assert.throws(
    () => memoizeAsyncKeyResolver(resolver, { ttlSec: Infinity }),
    /`ttlSec` must be a finite number > 0/,
  );
  assert.throws(
    () => memoizeAsyncKeyResolver(resolver, { now: 42 as never }),
    /`now` must be a function/,
  );
  for (const bad of [0, -1, 1.5, NaN, Infinity]) {
    assert.throws(
      () => memoizeAsyncKeyResolver(resolver, { maxEntries: bad }),
      /`maxEntries` must be a positive integer/,
    );
  }
});

test("memoizeAsyncKeyResolver: default ttlSec is 300 (verified with injected clock)", async () => {
  let t = 5_000_000;
  const { k1, resolver, calls } = countingAsyncStore();
  const memoized = memoizeAsyncKeyResolver(resolver, { now: () => t });
  const signed = signAs("merchant-key-1", k1.privateKey);
  assert.equal(
    (await verifyRequestAsync(signed, { keyResolver: memoized, now: CREATED }))
      .ok,
    true,
  );
  assert.equal(calls(), 1);
  t = 5_000_299;
  assert.equal(
    (await verifyRequestAsync(signed, { keyResolver: memoized, now: CREATED }))
      .ok,
    true,
  );
  assert.equal(calls(), 1); // still cached at 299s
  t = 5_000_300; // default TTL of 300s expires here
  assert.equal(
    (await verifyRequestAsync(signed, { keyResolver: memoized, now: CREATED }))
      .ok,
    true,
  );
  assert.equal(calls(), 2);
});

test("memoizeAsyncKeyResolver: stats() reports counters and clear() resets them; a sync-returning resolver also works", async () => {
  const { k1 } = countingAsyncStore();
  let calls = 0;
  // AsyncKeyResolver accepts a synchronous return too: the wrapper
  // must cache it the same way.
  const syncReturn = (id: string): KeyObject | undefined => {
    calls++;
    return id === "merchant-key-1" ? k1.publicKey : undefined;
  };
  const memoized = memoizeAsyncKeyResolver(syncReturn, {
    ttlSec: 60,
    now: () => 1_700_000_000,
  });
  assert.deepEqual(memoized.stats(), {
    size: 0,
    hits: 0,
    misses: 0,
    evictions: 0,
  });
  await memoized("merchant-key-1");
  await memoized("merchant-key-1");
  await memoized("ghost-key");
  assert.deepEqual(memoized.stats(), {
    size: 1,
    hits: 1,
    misses: 2,
    evictions: 0,
  });
  memoized.clear();
  assert.deepEqual(memoized.stats(), {
    size: 0,
    hits: 0,
    misses: 0,
    evictions: 0,
  });
  await memoized("merchant-key-1");
  assert.equal(calls, 3); // cleared entry re-resolves
});

test("memoizeAsyncKeyResolver: clear() during an in-flight resolution does not let the late result repopulate the cache", async () => {
  const { k1 } = countingAsyncStore();
  let calls = 0;
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const slow = async (id: string): Promise<KeyObject | undefined> => {
    calls++;
    await gate;
    return id === "merchant-key-1" ? k1.publicKey : undefined;
  };
  const memoized = memoizeAsyncKeyResolver(slow, {
    ttlSec: 60,
    now: () => 1_700_000_000,
  });
  const pending = memoized("merchant-key-1");
  memoized.clear(); // the clear wins over the in-flight resolution
  release();
  assert.equal(await pending, k1.publicKey); // the waiter still sees the result
  assert.equal(memoized.stats().size, 0); // but it was not cached
  assert.equal(await memoized("merchant-key-1"), k1.publicKey);
  assert.equal(calls, 2); // the next lookup re-resolves
});
