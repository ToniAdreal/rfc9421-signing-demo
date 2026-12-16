import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import {
  exportPublicKeyJwk,
  generateEd25519KeyPair,
  JwksKeyStore,
  type JwksFetchImpl,
  type JwksSignedSnapshotExportOptions,
  type JwksSignedSnapshotRestoreOptions,
} from "../src/index.js";

// Direct pins for the two JWKS signed-snapshot option shapes
// (backlog #1772): JwksSignedSnapshotExportOptions bounds an exported
// envelope's life, JwksSignedSnapshotRestoreOptions carries the
// restore-side expiry clock. test/signedSnapshotExpiry.test.ts pins
// the round-trip behaviour; this file pins the option contracts
// themselves — verbatim refusal messages, the fixed validation
// order, the millisecond/second unit split, and the exact expiry
// boundary — so a drift in either shape fails loudly.

const SECRET = "jwks-signed-snapshot-options-test-secret";
const URL = "https://gateway.example.com/.well-known/jwks.json";

/** 2023-11-14T22:13:20.000Z in unix seconds. */
const T0 = 1_700_000_000;
/** T0 + 3600s, rendered exactly as the envelope carries it. */
const EXPIRY = "2023-11-14T23:13:20.000Z";
/** T0 + 3600.5s: the sub-second boundary fixture. */
const EXPIRY_HALF = "2023-11-14T23:13:20.500Z";

function stubFetch(body: unknown): JwksFetchImpl {
  return async () => ({ ok: true, status: 200, json: async () => body });
}

/** A fetch that must never be called: restore paths are offline. */
const noFetch: JwksFetchImpl = async () => {
  throw new Error("fetch must not be called by snapshot restore");
};

async function refreshedStore(now: () => number = () => T0) {
  const ed = generateEd25519KeyPair();
  const store = new JwksKeyStore(URL, {
    fetchImpl: stubFetch({
      keys: [{ ...exportPublicKeyJwk(ed.publicKey), kid: "ed-key-1" }],
    }),
    now,
  });
  await store.refresh();
  return store;
}

function targetStore(now: () => number = () => T0) {
  return new JwksKeyStore(URL, { fetchImpl: noFetch, now });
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

function macFor(value: unknown): string {
  return createHmac("sha256", SECRET)
    .update(canonicalJson(value), "utf8")
    .digest("hex");
}

// ---------------------------------------------------------------------------
// Export options: shape and the no-expiry form
// ---------------------------------------------------------------------------

test("export options: omitted, empty, and explicitly-undefined fields export a never-expiring envelope", async () => {
  const source = await refreshedStore();
  const shapes: Array<JwksSignedSnapshotExportOptions | undefined> = [
    undefined,
    {},
    // exactOptionalPropertyTypes rejects explicit undefined at
    // compile time; the runtime still treats it as unset.
    {
      expiresAt: undefined,
      maxAgeMs: undefined,
      now: undefined,
    } as unknown as JwksSignedSnapshotExportOptions,
  ];
  for (const opts of shapes) {
    const envelope = source.exportSignedSnapshot(SECRET, opts);
    assert.equal(envelope.expiresAt, undefined);
    assert.equal("expiresAt" in envelope, false);
    assert.deepEqual(Object.keys(envelope), ["v", "snapshot", "mac"]);
    // A never-expiring envelope restores under a far-future clock.
    const target = targetStore();
    target.restoreSignedSnapshot(envelope, SECRET, {
      now: () => 4_102_444_800, // 2100-01-01
    });
    assert.notEqual(target.resolve("ed-key-1"), undefined);
  }
});

test("export options: a set expiry inserts expiresAt between snapshot and mac", async () => {
  const source = await refreshedStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  assert.equal(envelope.expiresAt, EXPIRY);
  assert.deepEqual(Object.keys(envelope), [
    "v",
    "snapshot",
    "expiresAt",
    "mac",
  ]);
});

// ---------------------------------------------------------------------------
// Export options: maxAgeMs resolution
// ---------------------------------------------------------------------------

test("export options: maxAgeMs with a pinned now resolves to the verbatim expiresAt", async () => {
  const source = await refreshedStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    maxAgeMs: 3_600_000,
    now: T0 * 1000,
  });
  assert.equal(envelope.expiresAt, EXPIRY);
});

test("export options: now 0 is a real clock reading, and fractional maxAgeMs truncates to whole milliseconds", async () => {
  const source = await refreshedStore();
  assert.equal(
    source.exportSignedSnapshot(SECRET, { maxAgeMs: 1500, now: 0 })
      .expiresAt,
    "1970-01-01T00:00:01.500Z",
  );
  // 1500.9ms renders as 1500ms: the fractional part is truncated by
  // the Date rendering, never rounded up.
  assert.equal(
    source.exportSignedSnapshot(SECRET, { maxAgeMs: 1500.9, now: 0 })
      .expiresAt,
    "1970-01-01T00:00:01.500Z",
  );
});

test("export options: maxAgeMs without now resolves against the wall clock", async () => {
  const source = await refreshedStore();
  const before = Date.now();
  const envelope = source.exportSignedSnapshot(SECRET, { maxAgeMs: 60_000 });
  const after = Date.now();
  const resolved = Date.parse(envelope.expiresAt ?? "");
  assert.ok(resolved >= before + 60_000, `${resolved} >= ${before + 60_000}`);
  assert.ok(resolved <= after + 60_000, `${resolved} <= ${after + 60_000}`);
});

test("export options: a past expiresAt is accepted at export and simply already expired at restore", async () => {
  const source = await refreshedStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: "2020-01-01T00:00:00.000Z",
  });
  assert.equal(envelope.expiresAt, "2020-01-01T00:00:00.000Z");
  assert.throws(
    () => targetStore().restoreSignedSnapshot(envelope, SECRET),
    {
      message:
        "JwksKeyStore: signed snapshot envelope expired at 2020-01-01T00:00:00.000Z",
    },
  );
});

// ---------------------------------------------------------------------------
// Export options: refusals and their fixed order
// ---------------------------------------------------------------------------

test("export options: expiresAt and maxAgeMs together throw the mutual-exclusion error, winning over a malformed expiresAt", async () => {
  const source = await refreshedStore();
  const message =
    "JwksKeyStore: exportSignedSnapshot options must not combine expiresAt and maxAgeMs";
  assert.throws(
    () =>
      source.exportSignedSnapshot(SECRET, {
        expiresAt: EXPIRY,
        maxAgeMs: 1000,
      }),
    { message },
  );
  // The exclusion is checked before either field is validated.
  assert.throws(
    () =>
      source.exportSignedSnapshot(SECRET, {
        expiresAt: "tomorrow",
        maxAgeMs: 0,
      }),
    { message },
  );
});

test("export options: now without maxAgeMs is a configuration error, winning over a malformed expiresAt", async () => {
  const source = await refreshedStore();
  const message =
    "JwksKeyStore: exportSignedSnapshot option now is only used with maxAgeMs";
  assert.throws(() => source.exportSignedSnapshot(SECRET, { now: T0 * 1000 }), {
    message,
  });
  assert.throws(
    () =>
      source.exportSignedSnapshot(SECRET, {
        expiresAt: EXPIRY,
        now: T0 * 1000,
      }),
    { message },
  );
  // now-without-maxAgeMs is judged before the expiresAt form.
  assert.throws(
    () =>
      source.exportSignedSnapshot(SECRET, {
        expiresAt: "tomorrow",
        now: T0 * 1000,
      }),
    { message },
  );
});

test("export options: now must be a finite number of milliseconds, judged before maxAgeMs", async () => {
  const source = await refreshedStore();
  const message =
    "JwksKeyStore: exportSignedSnapshot option now must be a finite number of milliseconds since the epoch";
  for (const now of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    assert.throws(
      () => source.exportSignedSnapshot(SECRET, { maxAgeMs: 1000, now }),
      { message },
    );
  }
  assert.throws(
    () =>
      source.exportSignedSnapshot(SECRET, {
        maxAgeMs: 1000,
        now: "1700000000000" as never,
      }),
    { message },
  );
  // A bad now beats a bad maxAgeMs: the clock is validated first.
  assert.throws(
    () => source.exportSignedSnapshot(SECRET, { maxAgeMs: 0, now: Number.NaN }),
    { message },
  );
});

test("export options: expiresAt must be a canonical ISO-8601 UTC timestamp string", async () => {
  const source = await refreshedStore();
  const message =
    "JwksKeyStore: exportSignedSnapshot option expiresAt must be a canonical ISO-8601 UTC timestamp string";
  const refused: unknown[] = [
    "tomorrow",
    "2023-11-14", // date only
    "2023-11-14T23:13:20+00:00", // non-UTC offset form
    "2023-11-14T23:13:20Z", // missing millisecond part
    1_700_003_600, // non-string
    null,
  ];
  for (const expiresAt of refused) {
    assert.throws(
      () =>
        source.exportSignedSnapshot(SECRET, {
          expiresAt: expiresAt as never,
        }),
      { message },
    );
  }
});

test("export options: maxAgeMs must be a positive finite number", async () => {
  const source = await refreshedStore();
  const message =
    "JwksKeyStore: exportSignedSnapshot option maxAgeMs must be a positive finite number";
  for (const maxAgeMs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(() => source.exportSignedSnapshot(SECRET, { maxAgeMs }), {
      message,
    });
  }
  assert.throws(
    () =>
      source.exportSignedSnapshot(SECRET, {
        maxAgeMs: "3600000" as never,
      }),
    { message },
  );
});

test("export options: a non-object options value throws, after the secret and snapshot checks", async () => {
  const source = await refreshedStore();
  const message =
    "JwksKeyStore: exportSignedSnapshot options must be an object";
  for (const opts of [null, [], "expiresAt", 42]) {
    assert.throws(
      () => source.exportSignedSnapshot(SECRET, opts as never),
      { message },
    );
  }
  // The secret is validated before the options are resolved.
  assert.throws(
    () =>
      source.exportSignedSnapshot("", { expiresAt: EXPIRY, maxAgeMs: 1000 }),
    { message: "JwksKeyStore: signed snapshot secret must not be empty" },
  );
  // Before any refresh, the missing-snapshot error precedes option
  // resolution — but the secret check still comes first.
  const fresh = targetStore();
  assert.throws(
    () =>
      fresh.exportSignedSnapshot(SECRET, {
        expiresAt: "tomorrow",
        maxAgeMs: 1000,
      }),
    /cannot export a snapshot before a successful refresh\(\)/,
  );
  assert.throws(() => fresh.exportSignedSnapshot("", { now: 5 }), {
    message: "JwksKeyStore: signed snapshot secret must not be empty",
  });
});

test("export options: unknown fields are ignored, so a misspelled expiresat silently never expires", async () => {
  const source = await refreshedStore();
  const typo = source.exportSignedSnapshot(SECRET, {
    expiresat: "2020-01-01T00:00:00.000Z",
  } as never);
  assert.equal("expiresAt" in typo, false);
  // The typo'd envelope restores under a far-future clock: the
  // intended expiry never landed. Pin the trap, not a hope.
  const target = targetStore();
  target.restoreSignedSnapshot(typo, SECRET, { now: () => 4_102_444_800 });
  assert.notEqual(target.resolve("ed-key-1"), undefined);
  // Unknown fields alongside a valid expiry are equally inert.
  const withJunk = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
    comment: "nightly rotation",
  } as never);
  assert.equal(withJunk.expiresAt, EXPIRY);
});

test("export options: a refused export leaves the store resolving and its snapshot unchanged", async () => {
  const source = await refreshedStore();
  const before = source.exportSnapshot();
  assert.throws(
    () => source.exportSignedSnapshot(SECRET, { maxAgeMs: 0 }),
    /maxAgeMs must be a positive finite number/,
  );
  assert.deepEqual(source.exportSnapshot(), before);
  assert.notEqual(source.resolve("ed-key-1"), undefined);
  assert.equal(source.lastRefreshedAt, T0);
});

// ---------------------------------------------------------------------------
// Restore options: the seconds clock and its default
// ---------------------------------------------------------------------------

test("restore options: without now, the store's own clock judges expiry", async () => {
  const source = await refreshedStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  // Store clock before expiry: restores with no restore options.
  const early = targetStore(() => T0);
  early.restoreSignedSnapshot(envelope, SECRET);
  assert.notEqual(early.resolve("ed-key-1"), undefined);
  // Store clock exactly at expiry: the boundary is inclusive.
  const boundary = targetStore(() => T0 + 3600);
  boundary.restoreSignedSnapshot(envelope, SECRET, {});
  assert.notEqual(boundary.resolve("ed-key-1"), undefined);
  // Store clock past expiry: rejected, snapshot untouched.
  const late = await refreshedStore(() => T0 + 3601);
  assert.throws(() => late.restoreSignedSnapshot(envelope, SECRET), {
    message: `JwksKeyStore: signed snapshot envelope expired at ${EXPIRY}`,
  });
  assert.equal(late.lastRefreshedAt, T0 + 3601);
  assert.notEqual(late.resolve("ed-key-1"), undefined);
});

test("restore options: now overrides the store clock in both directions", async () => {
  const source = await refreshedStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  const opts: JwksSignedSnapshotRestoreOptions = { now: () => T0 };
  // Store clock past expiry, override inside the window: restores.
  const rescued = targetStore(() => T0 + 7200);
  rescued.restoreSignedSnapshot(envelope, SECRET, opts);
  assert.notEqual(rescued.resolve("ed-key-1"), undefined);
  // Store clock inside the window, override past expiry: rejected.
  const doomed = targetStore(() => T0);
  assert.throws(
    () =>
      doomed.restoreSignedSnapshot(envelope, SECRET, {
        now: () => T0 + 3601,
      }),
    { message: `JwksKeyStore: signed snapshot envelope expired at ${EXPIRY}` },
  );
  assert.equal(doomed.resolve("ed-key-1"), undefined);
});

test("restore options: the expiry boundary is sub-second exact, and a millisecond clock reads as far-future seconds", async () => {
  const source = await refreshedStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY_HALF,
  });
  // expiresAt is T0+3600.5s: whole-second and exact-half readings
  // restore; one millisecond past the half-second expires.
  for (const nowSec of [T0 + 3600, T0 + 3600.5]) {
    const target = targetStore();
    target.restoreSignedSnapshot(envelope, SECRET, { now: () => nowSec });
    assert.notEqual(target.resolve("ed-key-1"), undefined);
  }
  assert.throws(
    () =>
      targetStore().restoreSignedSnapshot(envelope, SECRET, {
        now: () => T0 + 3600.501,
      }),
    {
      message: `JwksKeyStore: signed snapshot envelope expired at ${EXPIRY_HALF}`,
    },
  );
  // The unit trap: a millisecond reading is taken as unix seconds,
  // landing millennia out, so the envelope reads as expired.
  assert.throws(
    () =>
      targetStore().restoreSignedSnapshot(envelope, SECRET, {
        now: () => T0 * 1000,
      }),
    {
      message: `JwksKeyStore: signed snapshot envelope expired at ${EXPIRY_HALF}`,
    },
  );
});

test("restore options: now must be a function returning finite unix seconds; a negative reading is finite and restores", async () => {
  const source = await refreshedStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  const notAFunction =
    "JwksKeyStore: invalid signed snapshot envelope: restore option now must be a function";
  for (const now of [T0, "now", null]) {
    assert.throws(
      () =>
        targetStore().restoreSignedSnapshot(envelope, SECRET, {
          now: now as never,
        }),
      { message: notAFunction },
    );
  }
  const notFinite =
    "JwksKeyStore: invalid signed snapshot envelope: restore option now must return a finite number of unix seconds";
  for (const reading of [Number.NaN, Number.POSITIVE_INFINITY, "1700000000"]) {
    assert.throws(
      () =>
        targetStore().restoreSignedSnapshot(envelope, SECRET, {
          now: () => reading as never,
        }),
      { message: notFinite },
    );
  }
  // Only finiteness is required: a pre-epoch reading is simply
  // before any expiry.
  const target = targetStore();
  target.restoreSignedSnapshot(envelope, SECRET, { now: () => -5 });
  assert.notEqual(target.resolve("ed-key-1"), undefined);
});

test("restore options: the clock is resolved even for a never-expiring envelope, so a broken now still throws", async () => {
  const source = await refreshedStore();
  const legacy = source.exportSignedSnapshot(SECRET);
  assert.equal("expiresAt" in legacy, false);
  assert.throws(
    () =>
      targetStore().restoreSignedSnapshot(legacy, SECRET, {
        now: () => Number.NaN,
      }),
    {
      message:
        "JwksKeyStore: invalid signed snapshot envelope: restore option now must return a finite number of unix seconds",
    },
  );
  assert.throws(
    () =>
      targetStore().restoreSignedSnapshot(legacy, SECRET, {
        now: 5 as never,
      }),
    {
      message:
        "JwksKeyStore: invalid signed snapshot envelope: restore option now must be a function",
    },
  );
  const target = targetStore();
  target.restoreSignedSnapshot(legacy, SECRET, { now: () => T0 });
  assert.notEqual(target.resolve("ed-key-1"), undefined);
});

test("restore options: clock validation runs after the MAC check and before snapshot parsing", async () => {
  const source = await refreshedStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  // Tampered expiry + broken clock: the MAC mismatch wins.
  const tampered = { ...envelope, expiresAt: "2030-01-01T00:00:00.000Z" };
  assert.throws(
    () =>
      targetStore().restoreSignedSnapshot(tampered, SECRET, {
        now: () => Number.NaN,
      }),
    /signed snapshot MAC mismatch/,
  );
  // MAC-valid but malformed snapshot + broken clock: the clock
  // error wins over snapshot parsing (expiry precedes parsing).
  const malformedSnapshot = { v: 1, fetchedAtSec: T0, keys: "not-an-array" };
  const malformed = {
    v: 1,
    snapshot: malformedSnapshot,
    expiresAt: EXPIRY,
    mac: macFor({ expiresAt: EXPIRY, snapshot: malformedSnapshot }),
  };
  assert.throws(
    () =>
      targetStore().restoreSignedSnapshot(malformed, SECRET, {
        now: () => Number.NaN,
      }),
    /restore option now must return a finite number of unix seconds/,
  );
  // Broken clock + genuinely expired envelope: the clock error
  // wins over the expiry verdict it cannot compute.
  assert.throws(
    () =>
      targetStore().restoreSignedSnapshot(envelope, SECRET, {
        now: () => Number.NaN,
      }),
    /restore option now must return a finite number of unix seconds/,
  );
});

test("restore options: a broken store clock fails through the store-clock guard, and a good override bypasses it", async () => {
  const source = await refreshedStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  // No override: the fallback read goes through the store's own
  // clock guard, whose message differs from the restore-option one.
  assert.throws(
    () => targetStore(() => Number.NaN).restoreSignedSnapshot(envelope, SECRET),
    {
      message:
        "JwksKeyStore: clock must return a finite number of seconds since the epoch, got NaN",
    },
  );
  // With an override the store clock is never read for the expiry
  // check, so the same broken store restores.
  const target = targetStore(() => Number.NaN);
  target.restoreSignedSnapshot(envelope, SECRET, { now: () => T0 });
  assert.notEqual(target.resolve("ed-key-1"), undefined);
});

test("restore options: empty, undefined-now, and misspelled-now options fall back to the store clock; null options throw TypeError", async () => {
  const source = await refreshedStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  const expired = {
    message: `JwksKeyStore: signed snapshot envelope expired at ${EXPIRY}`,
  };
  // The store clock is past expiry in every fallback case.
  assert.throws(
    () => targetStore(() => T0 + 3601).restoreSignedSnapshot(envelope, SECRET, {}),
    expired,
  );
  assert.throws(
    () =>
      targetStore(() => T0 + 3601).restoreSignedSnapshot(envelope, SECRET, {
        now: undefined,
      } as unknown as JwksSignedSnapshotRestoreOptions),
    expired,
  );
  // Unknown fields are ignored: a misspelled `noww` silently
  // leaves the store clock in charge.
  assert.throws(
    () =>
      targetStore(() => T0 + 3601).restoreSignedSnapshot(envelope, SECRET, {
        noww: () => T0,
      } as never),
    expired,
  );
  // The instance restore has no options-shape guard (unlike
  // fromSignedSnapshot): a null options value surfaces as a
  // TypeError from the property read. Pin the wart as-is.
  assert.throws(
    () =>
      targetStore().restoreSignedSnapshot(envelope, SECRET, null as never),
    TypeError,
  );
});

test("restore options: fromSignedSnapshot judges expiry with the same clock that then runs the store", async () => {
  const source = await refreshedStore();
  const envelope = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  // Past expiry under the shared clock: no store is produced.
  assert.throws(
    () =>
      JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
        fetchImpl: noFetch,
        now: () => T0 + 3601,
      }),
    { message: `JwksKeyStore: signed snapshot envelope expired at ${EXPIRY}` },
  );
  // Exactly at expiry: builds, and a later option-less restore is
  // judged by that same clock — an envelope expiring at the shared
  // reading restores, one expiring a second earlier does not.
  const store = JwksKeyStore.fromSignedSnapshot(envelope, SECRET, URL, {
    fetchImpl: noFetch,
    now: () => T0 + 3600,
  });
  const atBoundary = source.exportSignedSnapshot(SECRET, {
    expiresAt: EXPIRY,
  });
  store.restoreSignedSnapshot(atBoundary, SECRET);
  assert.notEqual(store.resolve("ed-key-1"), undefined);
  const aSecondEarly = source.exportSignedSnapshot(SECRET, {
    expiresAt: "2023-11-14T23:13:19.000Z",
  });
  assert.throws(() => store.restoreSignedSnapshot(aSecondEarly, SECRET), {
    message:
      "JwksKeyStore: signed snapshot envelope expired at 2023-11-14T23:13:19.000Z",
  });
});
