import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import {
  exportPublicKeyJwk,
  generateEd25519KeyPair,
  JwksKeyStore,
  type JwksFetchImpl,
  type JwksFromSignedSnapshotOptions,
  type JwksKeyStoreOptions,
  type JwksSignedSnapshotRestoreOptions,
} from "../src/index.js";

// Direct pins for the merged options shape behind
// JwksKeyStore.fromSignedSnapshot (backlog #1787):
// JwksFromSignedSnapshotOptions is the intersection of the store
// configuration and the signed-restore options, sharing the one
// `now` clock. test/jwksSignedSnapshotOptions.test.ts (#1772) pins
// the two halves separately; this file pins the merged surface —
// the single clock doing both jobs, the validation order across
// the seam (options guard, constructor, authenticity, clock,
// expiry, snapshot parse), which layer owns each bad-clock
// message, and that a failed restore produces no store.

const SECRET = "jwks-from-signed-snapshot-options-test-secret";
const URL = "https://gateway.example.com/.well-known/jwks.json";

/** 2023-11-14T22:13:20.000Z in unix seconds. */
const T0 = 1_700_000_000;
/** T0 + 3600s, rendered exactly as the envelope carries it. */
const EXPIRY = "2023-11-14T23:13:20.000Z";

/** A fetch that must never be called: restore paths are offline. */
const noFetch: JwksFetchImpl = async () => {
  throw new Error("fetch must not be called by snapshot restore");
};

function stubFetch(body: unknown): JwksFetchImpl {
  return async () => ({ ok: true, status: 200, json: async () => body });
}

async function sourceStore() {
  const ed = generateEd25519KeyPair();
  const store = new JwksKeyStore(URL, {
    fetchImpl: stubFetch({
      keys: [{ ...exportPublicKeyJwk(ed.publicKey), kid: "ed-key-1" }],
    }),
    now: () => T0,
  });
  await store.refresh();
  return store;
}

/** Canonical JSON mirroring src/jwks.ts (sorted keys, array order kept). */
function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "number") return JSON.stringify(value);
  if (typeof value === "string" || typeof value === "boolean")
    return JSON.stringify(value);
  if (Array.isArray(value))
    return `[${value.map((entry) => canonicalJson(entry)).join(",")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
      .join(",")}}`;
  }
  throw new Error(`cannot canonicalize ${typeof value}`);
}

// ---------------------------------------------------------------------------
// The merged shape itself
// ---------------------------------------------------------------------------

test("merged options: one object carries both halves and stays assignable to each", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  // Compile-time pin: the intersection accepts store fields and the
  // shared restore clock together, and is assignable to each half.
  const merged: JwksFromSignedSnapshotOptions = {
    fetchImpl: noFetch,
    ttlSec: 120,
    maxStaleSec: 600,
    requireHttps: true,
    now: () => T0,
  };
  const asStore: JwksKeyStoreOptions = merged;
  const asRestore: JwksSignedSnapshotRestoreOptions = merged;
  void asStore;
  void asRestore;
  const store = JwksKeyStore.fromSignedSnapshot(
    envelope,
    SECRET,
    URL,
    merged,
  );
  assert.notEqual(store.resolve("ed-key-1"), undefined);
  assert.equal(store.effectiveTtlSec, 120);
});

test("merged options: the one clock is read once at restore, then runs the store", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  let t = T0 + 100;
  let calls = 0;
  const clock = () => {
    calls++;
    return t;
  };
  const store = JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
    fetchImpl: noFetch,
    ttlSec: 300,
    now: clock,
  });
  // Exactly one read judged the envelope expiry; the constructor
  // itself never reads the clock.
  assert.equal(calls, 1);
  assert.equal(store.isStale(), false);
  assert.equal(calls, 2);
  // The same clock now drives staleness from the snapshot's
  // original fetchedAtSec: at exactly ttlSec the snapshot is stale.
  t = T0 + 300;
  assert.equal(store.isStale(), true);
  // And the same clock judged expiry: past EXPIRY the same envelope
  // is refused, at exactly EXPIRY it still restores.
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
        fetchImpl: noFetch,
        now: () => T0 + 3601,
      }),
    {
      message: `JwksKeyStore: signed snapshot envelope expired at ${EXPIRY}`,
    },
  );
  const atBoundary = JwksKeyStore.fromSignedSnapshot(
    envelope,
    SECRET,
    URL,
    { fetchImpl: noFetch, now: () => T0 + 3600 },
  );
  assert.notEqual(atBoundary.resolve("ed-key-1"), undefined);
});

test("merged options: the shared clock also drives the maxStaleSec cutoff", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET);
  let t = T0 + 100;
  const store = JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
    fetchImpl: noFetch,
    maxStaleSec: 600,
    now: () => t,
  });
  assert.notEqual(store.resolve("ed-key-1"), undefined);
  // Exactly at the bound still resolves; one second past refuses.
  t = T0 + 600;
  assert.notEqual(store.resolve("ed-key-1"), undefined);
  t = T0 + 601;
  assert.equal(store.resolve("ed-key-1"), undefined);
  assert.equal(store.stats().staleResolutions, 1);
});

test("merged options: a later option-less restore is judged by the same clock", async () => {
  const source = await sourceStore();
  const first = source.exportSignedSnapshot(SECRET);
  const expiring = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  let t = T0;
  const store = JwksKeyStore.fromSignedSnapshot(first, SECRET, URL, {
    fetchImpl: noFetch,
    now: () => t,
  });
  t = T0 + 7200;
  assert.throws(() => store.restoreSignedSnapshot(expiring, SECRET), {
    message: `JwksKeyStore: signed snapshot envelope expired at ${EXPIRY}`,
  });
  t = T0 + 60;
  store.restoreSignedSnapshot(expiring, SECRET);
  assert.notEqual(store.resolve("ed-key-1"), undefined);
});

// ---------------------------------------------------------------------------
// Validation order across the seam
// ---------------------------------------------------------------------------

test("merged options: the options-shape guard runs before url and envelope checks", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET);
  for (const bad of [null, [], "opts", 42]) {
    assert.throws(
      () =>
        JwksKeyStore.fromSignedSnapshot(
          envelope,
          SECRET,
          // Even a malformed url loses to the options guard.
          "not a url",
          bad as unknown as JwksFromSignedSnapshotOptions,
        ),
      {
        message:
          "JwksKeyStore: fromSignedSnapshot options must be an object",
      },
    );
  }
});

test("merged options: url validation beats envelope defects", async () => {
  assert.throws(
    () => JwksKeyStore.fromSignedSnapshot(null, SECRET, "not a url", {}),
    {
      message: 'JwksKeyStore: `url` is not a valid URL: "not a url"',
    },
  );
});

test("merged options: store configuration beats secret, MAC, and expiry", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  const ttlMessage =
    "JwksKeyStore: `ttlSec` must be a finite number > 0, got -1";
  // Bad ttlSec wins over an empty secret...
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, "", URL, {
        ttlSec: -1,
        now: () => T0,
      }),
    { message: ttlMessage },
  );
  // ...over a MAC mismatch...
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(
        { ...envelope, mac: "0".repeat(64) },
        SECRET,
        URL,
        { ttlSec: -1, now: () => T0 },
      ),
    { message: ttlMessage },
  );
  // ...and over an already-expired envelope: the store is
  // constructed before the envelope is ever authenticated.
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
        ttlSec: -1,
        now: () => T0 + 7200,
      }),
    { message: ttlMessage },
  );
  // The merged requireHttps guard is part of that constructor pass.
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(
        envelope,
        SECRET,
        "http://gateway.example.com/jwks.json",
        { requireHttps: true, now: () => T0 },
      ),
    {
      message:
        'JwksKeyStore: `requireHttps` requires https: for the JWKS endpoint, got "http:"',
    },
  );
});

test("merged options: a malformed snapshot parses last, after clock and expiry", async () => {
  // A v:2 snapshot under a valid MAC: authenticity passes, so the
  // clock and expiry verdicts must land before the parse refusal.
  const badSnapshot = { v: 2, fetchedAtSec: T0, keys: [] };
  const mac = createHmac("sha256", SECRET)
    .update(
      canonicalJson({ expiresAt: EXPIRY, snapshot: badSnapshot }),
      "utf8",
    )
    .digest("hex");
  const envelope = { v: 1, snapshot: badSnapshot, expiresAt: EXPIRY, mac };
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
        fetchImpl: noFetch,
        now: () => T0 + 7200,
      }),
    {
      message: `JwksKeyStore: signed snapshot envelope expired at ${EXPIRY}`,
    },
  );
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
        fetchImpl: noFetch,
        now: () => NaN,
      }),
    {
      message:
        "JwksKeyStore: invalid signed snapshot envelope: restore option now must return a finite number of unix seconds",
    },
  );
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
        fetchImpl: noFetch,
        now: () => T0,
      }),
    {
      message:
        "JwksKeyStore: invalid snapshot: unsupported snapshot version 2 (expected 1)",
    },
  );
});

// ---------------------------------------------------------------------------
// Bad-clock message ownership
// ---------------------------------------------------------------------------

test("merged options: a non-function now gets the constructor wording, not the restore one", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET);
  // The merged clock passes through the constructor first, so the
  // restore-side "restore option now must be a function" wording is
  // unreachable through fromSignedSnapshot.
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
        now: 42 as unknown as () => number,
      }),
    {
      message:
        "JwksKeyStore: `now` must be a function returning unix seconds",
    },
  );
});

test("merged options: a non-finite reading gets the restore wording, after the MAC", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET);
  // MAC mismatch wins over the broken clock...
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(
        { ...envelope, mac: "0".repeat(64) },
        SECRET,
        URL,
        { fetchImpl: noFetch, now: () => NaN },
      ),
    {
      message:
        "JwksKeyStore: signed snapshot MAC mismatch: the snapshot was tampered with or the secret is wrong",
    },
  );
  // ...and the clock is resolved even for a never-expiring envelope.
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
        fetchImpl: noFetch,
        now: () => NaN,
      }),
    {
      message:
        "JwksKeyStore: invalid signed snapshot envelope: restore option now must return a finite number of unix seconds",
    },
  );
});

test("merged options: a throwing clock propagates its own error", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET);
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
        fetchImpl: noFetch,
        now: () => {
          throw new Error("boom-clock");
        },
      }),
    { message: "boom-clock" },
  );
});

test("merged options: a clock that turns non-finite later surfaces the store-clock wording", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET);
  let t: number = T0;
  const store = JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
    fetchImpl: noFetch,
    now: () => t,
  });
  t = NaN;
  // Post-restore reads go through the store guard, whose wording
  // differs from the restore-option one used during the restore.
  assert.throws(() => store.isStale(), {
    message:
      "JwksKeyStore: clock must return a finite number of seconds since the epoch, got NaN",
  });
});

// ---------------------------------------------------------------------------
// Unknown keys, fallback, and failure atomicity
// ---------------------------------------------------------------------------

test("merged options: unknown keys are ignored, so a misspelled now leaves the wall clock in charge", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  const store = JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
    fetchImpl: noFetch,
    now: () => T0,
    bogus: 1,
  } as JwksFromSignedSnapshotOptions);
  assert.notEqual(store.resolve("ed-key-1"), undefined);
  // With only the misspelling present, the 2023 envelope is judged
  // by the real wall clock and reports expired.
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
        fetchImpl: noFetch,
        noww: () => T0,
      } as unknown as JwksFromSignedSnapshotOptions),
    {
      message: `JwksKeyStore: signed snapshot envelope expired at ${EXPIRY}`,
    },
  );
});

test("merged options: an explicitly undefined now falls back to the wall clock", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: "2100-01-01T00:00:00.000Z",
  });
  const store = JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
    fetchImpl: noFetch,
    now: undefined,
  } as unknown as JwksFromSignedSnapshotOptions);
  assert.notEqual(store.resolve("ed-key-1"), undefined);
  // The 2023 snapshot is stale under any real wall clock.
  assert.equal(store.isStale(), true);
});

test("merged options: failure produces no store, leaves the envelope untouched, and retry succeeds", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  const before = JSON.stringify(envelope);
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
        fetchImpl: noFetch,
        now: () => T0 + 7200,
      }),
    {
      message: `JwksKeyStore: signed snapshot envelope expired at ${EXPIRY}`,
    },
  );
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, "wrong-secret", URL, {
        fetchImpl: noFetch,
        now: () => T0,
      }),
    {
      message:
        "JwksKeyStore: signed snapshot MAC mismatch: the snapshot was tampered with or the secret is wrong",
    },
  );
  assert.equal(JSON.stringify(envelope), before);
  const store = JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
    fetchImpl: noFetch,
    now: () => T0,
  });
  assert.notEqual(store.resolve("ed-key-1"), undefined);
});

// ---------------------------------------------------------------------------
// The returned store
// ---------------------------------------------------------------------------

test("merged options: the returned store resolves immediately with the merged configuration", async () => {
  const source = await sourceStore();
  const secret = Buffer.from("buffer-secret-for-merged-restore");
  const envelope = source.exportSignedSnapshot(secret);
  const store = JwksKeyStore.fromSignedSnapshot(envelope, secret, URL, {
    fetchImpl: noFetch,
    ttlSec: 120,
    now: () => T0 + 30,
  });
  assert.equal(store.endpoint, URL);
  assert.equal(store.size, 1);
  assert.equal(store.lastRefreshedAt, T0);
  assert.equal(store.effectiveTtlSec, 120);
  assert.deepEqual(store.stats(), {
    refreshes: 0,
    refreshFailures: 0,
    hits: 0,
    misses: 0,
    conditionalRefreshes: 0,
    notModified: 0,
    duplicateKids: 0,
    staleResolutions: 0,
  });
  assert.notEqual(store.resolve("ed-key-1"), undefined);
  assert.equal(store.stats().hits, 1);
});

test("merged options: a later refresh uses the merged fetchImpl and clock", async () => {
  const source = await sourceStore();
  const envelope = source.exportSignedSnapshot(SECRET);
  const ed2 = generateEd25519KeyPair();
  let fetched = 0;
  const fetchImpl: JwksFetchImpl = async () => {
    fetched++;
    return {
      ok: true,
      status: 200,
      json: async () => ({
        keys: [{ ...exportPublicKeyJwk(ed2.publicKey), kid: "ed-key-2" }],
      }),
    };
  };
  const store = JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
    fetchImpl,
    now: () => T0 + 1000,
  });
  await store.refresh();
  assert.equal(fetched, 1);
  assert.notEqual(store.resolve("ed-key-2"), undefined);
  assert.equal(store.resolve("ed-key-1"), undefined);
  assert.equal(store.lastRefreshedAt, T0 + 1000);
});
