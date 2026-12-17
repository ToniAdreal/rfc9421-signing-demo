import test from "node:test";
import assert from "node:assert/strict";
import { ReplayCache, type ReplayCacheOptions } from "../src/index.js";

// Direct pins for `ReplayCacheOptions` (backlog #1799): the three
// constructor fields — `maxEntries`, `ttlSec`, `now` — had their
// defaults, rejection wording, and validation order only in JSDoc.
// The behavior around them is pinned elsewhere
// (test/replayCacheOptsShape.test.ts for the non-object `opts`
// guard, test/replayClockValidation.test.ts for bad clock
// readings, test/replay.test.ts for the replay verdicts); this
// file pins the options shape itself: the default values at full
// scale, which values each field refuses and in which order,
// explicit-`undefined` (and `null`) fallback, unknown-key
// tolerance, LRU eviction order under `maxEntries`, the exact
// `ttlSec` boundary, and that the restore entry points validate
// and apply the same options.

const MAX_ENTRIES_MESSAGE =
  "ReplayCache: maxEntries must be a positive integer";
const TTL_MESSAGE = "ReplayCache: ttlSec must be a positive finite number";
const CLOCK_MESSAGE =
  "ReplayCache: clock must return a finite number of seconds since the epoch, got NaN";

function assertConfigError(fn: () => unknown, message: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof Error, "must throw an Error");
    assert.ok(
      !(err instanceof TypeError),
      "must be a plain Error, not a TypeError",
    );
    assert.equal((err as Error).message, message);
    return true;
  });
}

test("defaults: ttlSec is 3600 by getter and by behavior", () => {
  const cache = new ReplayCache();
  assert.equal(cache.ttlSec, 3600);
  assert.equal(new ReplayCache({}).ttlSec, 3600);
  assert.equal(cache.check("n1", 1000), false);
  assert.equal(cache.has("n1", 4599), true); // 3599s old: still tracked
  assert.equal(cache.has("n1", 4600), false); // exactly 3600s: expired
});

test("defaults: maxEntries is 10000, exercised at full scale", () => {
  const cache = new ReplayCache({ now: () => 1000 });
  for (let i = 0; i < 10_000; i++) cache.check(`n${i}`, 1000);
  assert.deepEqual(cache.stats(), {
    size: 10_000,
    hits: 0,
    misses: 10_000,
    evictions: 0,
  });
  assert.equal(cache.check("n10000", 1000), false);
  assert.equal(cache.stats().evictions, 1);
  assert.equal(cache.has("n0", 1000), false); // least recently seen: evicted
  assert.equal(cache.has("n1", 1000), true);
  assert.equal(cache.has("n10000", 1000), true);
});

test("defaults: now falls back to the wall clock in unix seconds", () => {
  const cache = new ReplayCache();
  assert.equal(cache.check("wall"), false);
  assert.equal(cache.check("wall"), true); // replay inside the TTL
  assert.equal(cache.size, 1);
});

test("explicit undefined fields fall back to the defaults", () => {
  // Under `exactOptionalPropertyTypes` a typed literal cannot carry
  // these, but a runtime caller can; the constructor reads each
  // field with `??`, so an explicit `undefined` is the default.
  const opts = {
    maxEntries: undefined,
    ttlSec: undefined,
    now: undefined,
  } as unknown as ReplayCacheOptions;
  const cache = new ReplayCache(opts);
  assert.equal(cache.ttlSec, 3600);
  assert.equal(cache.check("n1", 1000), false);
  assert.equal(cache.has("n1", 4600), false);
});

test("partial undefined: the given field applies, the rest default", () => {
  const opts = {
    maxEntries: 2,
    ttlSec: undefined,
    now: () => 1000,
  } as unknown as ReplayCacheOptions;
  const cache = new ReplayCache(opts);
  assert.equal(cache.ttlSec, 3600);
  cache.check("a", 1000);
  cache.check("b", 1000);
  cache.check("c", 1000);
  assert.equal(cache.has("a", 1000), false); // capacity 2 enforced
});

test("null fields fall back to the defaults (the `??` seam)", () => {
  // `null` is not a legal field value in the types, but the
  // constructor resolves defaults with `??`, which treats `null`
  // exactly like `undefined` — a runtime caller passing `null`
  // gets the default, not a rejection.
  const opts = {
    maxEntries: null,
    ttlSec: null,
    now: null,
  } as unknown as ReplayCacheOptions;
  const cache = new ReplayCache(opts);
  assert.equal(cache.ttlSec, 3600);
  assert.equal(cache.check("wall"), false); // wall clock, not a crash
  assert.equal(cache.check("wall"), true);
  const capacity = new ReplayCache({
    maxEntries: null,
    now: () => 1000,
  } as unknown as ReplayCacheOptions);
  capacity.check("a", 1000);
  capacity.check("b", 1000);
  capacity.check("c", 1000);
  assert.equal(capacity.size, 3); // default capacity, nothing evicted
});

test("maxEntries: non-positive-integer values are refused by name", () => {
  for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assertConfigError(
      () => new ReplayCache({ maxEntries: bad }),
      MAX_ENTRIES_MESSAGE,
    );
  }
  for (const bad of ["3", true, {}, []]) {
    assertConfigError(
      () => new ReplayCache({ maxEntries: bad as never }),
      MAX_ENTRIES_MESSAGE,
    );
  }
  assert.equal(new ReplayCache({ maxEntries: 1 }).ttlSec, 3600); // floor is legal
});

test("ttlSec: non-positive or non-finite values are refused by name", () => {
  for (const bad of [0, -5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assertConfigError(() => new ReplayCache({ ttlSec: bad }), TTL_MESSAGE);
  }
  for (const bad of ["60", true, {}]) {
    assertConfigError(
      () => new ReplayCache({ ttlSec: bad as never }),
      TTL_MESSAGE,
    );
  }
  assert.equal(new ReplayCache({ ttlSec: 0.5 }).ttlSec, 0.5); // fractional is legal
});

test("validation order: opts shape, then maxEntries, then ttlSec", () => {
  assertConfigError(
    () => new ReplayCache(null as never),
    "ReplayCache: opts must be an object",
  );
  assertConfigError(
    () => new ReplayCache({ maxEntries: 0, ttlSec: 0 }),
    MAX_ENTRIES_MESSAGE,
  );
  assertConfigError(
    () => new ReplayCache({ maxEntries: 5, ttlSec: 0 }),
    TTL_MESSAGE,
  );
});

test("unknown option keys are ignored, so a typo silently defaults", () => {
  const opts = {
    maxentries: 2,
    ttlsecs: 5,
    now: () => 1000,
  } as unknown as ReplayCacheOptions;
  const cache = new ReplayCache(opts);
  assert.equal(cache.ttlSec, 3600); // `ttlsecs` never read
  cache.check("a", 1000);
  cache.check("b", 1000);
  cache.check("c", 1000);
  assert.equal(cache.size, 3); // `maxentries` never read: no eviction
});

test("options are copied at construction; later mutation has no effect", () => {
  const opts: ReplayCacheOptions = {
    ttlSec: 60,
    maxEntries: 2,
    now: () => 1000,
  };
  const cache = new ReplayCache(opts);
  opts.ttlSec = 5;
  opts.maxEntries = 99;
  assert.equal(cache.ttlSec, 60);
  cache.check("a", 1000);
  cache.check("b", 1000);
  cache.check("c", 1000);
  assert.equal(cache.has("a", 1000), false); // capacity stayed 2
});

test("ttlSec is exposed read-only: a getter with no setter", () => {
  const descriptor = Object.getOwnPropertyDescriptor(
    ReplayCache.prototype,
    "ttlSec",
  );
  assert.equal(typeof descriptor?.get, "function");
  assert.equal(descriptor?.set, undefined);
  assert.equal(new ReplayCache({ ttlSec: 42 }).ttlSec, 42);
});

test("LRU: a hit refreshes recency, so the next insert evicts the other", () => {
  const cache = new ReplayCache({ maxEntries: 3, ttlSec: 1000, now: () => 100 });
  cache.check("a", 100);
  cache.check("b", 100);
  cache.check("c", 100);
  assert.deepEqual(cache.exportSnapshot().entries, [
    ["", "a", 100],
    ["", "b", 100],
    ["", "c", 100],
  ]);
  assert.equal(cache.check("a", 101), true); // hit: recency refresh
  assert.deepEqual(cache.exportSnapshot().entries, [
    ["", "b", 100],
    ["", "c", 100],
    ["", "a", 100], // moved to the tail, first-seen kept
  ]);
  assert.equal(cache.check("d", 102), false);
  assert.equal(cache.has("b", 102), false); // least recently seen: evicted
  assert.equal(cache.has("a", 102), true);
  assert.equal(cache.has("c", 102), true);
  assert.deepEqual(cache.stats(), { size: 3, hits: 1, misses: 4, evictions: 1 });
  assert.deepEqual(cache.exportSnapshot().entries, [
    ["", "c", 100],
    ["", "a", 100],
    ["", "d", 102],
  ]);
});

test("LRU: a has() probe does not refresh recency", () => {
  const cache = new ReplayCache({ maxEntries: 2, ttlSec: 1000, now: () => 100 });
  cache.check("a", 100);
  cache.check("b", 100);
  assert.equal(cache.has("a", 101), true); // probe only
  cache.check("c", 102);
  assert.equal(cache.has("a", 102), false); // still the LRU entry: evicted
  assert.equal(cache.has("b", 102), true);
});

test("capacity: expired entries are reclaimed before live ones are evicted", () => {
  const cache = new ReplayCache({ maxEntries: 2, ttlSec: 10, now: () => 0 });
  cache.check("a", 0);
  cache.check("b", 5);
  assert.equal(cache.check("c", 10), false); // a is exactly ttlSec old
  assert.equal(cache.has("a", 10), false);
  assert.equal(cache.has("b", 10), true); // live entry kept its slot
  assert.deepEqual(cache.stats(), { size: 2, hits: 0, misses: 3, evictions: 1 });
});

test("capacity: below maxEntries nothing is reclaimed and re-recording is a miss", () => {
  let t = 0;
  const cache = new ReplayCache({ maxEntries: 10, ttlSec: 10, now: () => t });
  cache.check("a", 0);
  t = 100;
  assert.equal(cache.check("b", 100), false);
  assert.deepEqual(cache.stats(), { size: 1, hits: 0, misses: 2, evictions: 0 });
  assert.equal(cache.check("a", 100), false); // expired: unseen, re-recorded
  assert.deepEqual(cache.stats(), { size: 2, hits: 0, misses: 3, evictions: 0 });
  assert.deepEqual(cache.exportSnapshot().entries, [
    ["", "b", 100],
    ["", "a", 100], // re-recorded at the tail with the new first sight
  ]);
});

test("capacity: maxEntries 1 keeps exactly the newest entry", () => {
  const cache = new ReplayCache({ maxEntries: 1, ttlSec: 1000, now: () => 100 });
  cache.check("a", 100);
  cache.check("b", 100);
  assert.equal(cache.has("a", 100), false);
  assert.equal(cache.check("a", 100), false);
  assert.equal(cache.has("b", 100), false);
  assert.deepEqual(cache.stats(), { size: 1, hits: 0, misses: 3, evictions: 2 });
});

test("capacity counts (scope, nonce) pairs, not bare nonces", () => {
  const cache = new ReplayCache({ maxEntries: 2, ttlSec: 1000, now: () => 100 });
  cache.check("n", 100, "s1");
  cache.check("n", 100, "s2");
  assert.equal(cache.size, 2); // one nonce, two entries
  cache.check("m", 100, "s1");
  assert.equal(cache.has("n", 100, "s1"), false); // LRU pair evicted
  assert.equal(cache.has("n", 100, "s2"), true);
});

test("TTL boundary: exactly ttlSec after first sight is expired everywhere", () => {
  const cache = new ReplayCache({ ttlSec: 60, now: () => 1000 });
  cache.check("n", 1000);
  assert.equal(cache.has("n", 1059), true);
  assert.equal(cache.has("n", 1060), false);
  assert.equal(cache.release("n", 1060), false); // expired: nothing to release
  assert.equal(cache.check("n", 1060), false); // re-recorded from 1060
  assert.equal(cache.release("n", 1119), true);

  const atBoundary = new ReplayCache({ ttlSec: 60, now: () => 1060 });
  atBoundary.check("x", 1000);
  assert.equal(atBoundary.size, 0);
  assert.deepEqual(atBoundary.exportSnapshot(), { v: 2, entries: [] });
});

test("TTL: a hit refreshes recency but never extends the window", () => {
  const cache = new ReplayCache({ ttlSec: 10, now: () => 0 });
  cache.check("a", 0);
  assert.equal(cache.check("a", 9), true); // replay near the edge
  assert.equal(cache.has("a", 10), false); // still expires from first sight
  assert.equal(cache.check("a", 10), false);
  assert.equal(cache.has("a", 19), true);
  assert.equal(cache.has("a", 20), false);
});

test("TTL: fractional ttlSec and fractional clock readings are kept as-is", () => {
  const cache = new ReplayCache({ ttlSec: 0.5, now: () => 1000 });
  cache.check("f", 1000.25);
  assert.equal(cache.has("f", 1000.5), true);
  assert.equal(cache.has("f", 1000.75), false); // exactly 0.5 later
  assert.deepEqual(cache.exportSnapshot().entries, [["", "f", 1000.25]]);
});

test("now: the clock is not read at construction, only per operation", () => {
  let calls = 0;
  const cache = new ReplayCache({
    now: () => {
      calls++;
      return 1000;
    },
  });
  assert.equal(calls, 0);
  assert.equal(cache.check("n"), false);
  assert.equal(calls, 1);
  assert.equal(cache.check("n", 1000), true); // explicit now: clock untouched
  assert.equal(calls, 1);
});

test("now: a non-finite reading fails closed and leaves no residue", () => {
  let t = 1000;
  const cache = new ReplayCache({ ttlSec: 60, now: () => t });
  cache.check("n", 1000);
  t = Number.NaN;
  assertConfigError(() => cache.check("n"), CLOCK_MESSAGE);
  assertConfigError(() => cache.size, CLOCK_MESSAGE);
  t = 1000;
  assert.equal(cache.check("n", 1000), true); // still tracked: window never opened
  assert.deepEqual(cache.stats(), { size: 1, hits: 1, misses: 1, evictions: 0 });
});

test("now: a throwing clock propagates its own error; explicit now bypasses it", () => {
  const cache = new ReplayCache({
    now: () => {
      throw new Error("boom-clock");
    },
  });
  assert.throws(() => cache.check("n"), /boom-clock/);
  assert.equal(cache.check("n", 1000), false); // explicit now never reads the clock
  assert.equal(cache.check("n", 1000), true);
});

test("now: a non-function clock constructs, then fails closed as TypeError", () => {
  // The constructor stores `opts.now` without a function check
  // (unlike the signed-restore clock resolver), so the defect
  // surfaces at the first clock read — as a bare TypeError, but
  // still fail-closed: nothing is recorded or reported.
  const cache = new ReplayCache({
    now: 42,
  } as unknown as ReplayCacheOptions);
  assert.throws(() => cache.check("n"), TypeError);
  assert.throws(() => cache.size, TypeError);
  assert.throws(() => cache.stats(), TypeError);
  assert.equal(cache.check("n", 1000), false); // explicit now bypasses it
  assert.equal(cache.check("n", 1000), true);
});

test("restore: the same options validation runs, in the same order", () => {
  const empty = { v: 2, entries: [] };
  assertConfigError(
    () => ReplayCache.restore(empty, { maxEntries: 0 }),
    MAX_ENTRIES_MESSAGE,
  );
  assertConfigError(() => ReplayCache.restore(empty, { ttlSec: 0 }), TTL_MESSAGE);
  assertConfigError(
    () => ReplayCache.restore(empty, { maxEntries: 0, ttlSec: 0 }),
    MAX_ENTRIES_MESSAGE,
  );
});

test("restore: restore-side maxEntries and ttlSec govern the loaded entries", () => {
  const snapshot = {
    v: 2,
    entries: [
      ["", "a", 1000],
      ["", "b", 1010],
      ["", "c", 1020],
    ],
  };
  const capped = ReplayCache.restore(snapshot, {
    maxEntries: 2,
    ttlSec: 3600,
    now: () => 1030,
  });
  assert.equal(capped.size, 2);
  assert.equal(capped.has("a", 1030), false); // oldest dropped at load
  assert.equal(capped.has("c", 1030), true);
  assert.deepEqual(capped.stats(), { size: 2, hits: 0, misses: 0, evictions: 0 });

  const shortLived = ReplayCache.restore(
    { v: 2, entries: [["", "a", 1000]] },
    { ttlSec: 10, now: () => 1010 },
  );
  assert.equal(shortLived.ttlSec, 10);
  assert.equal(shortLived.size, 0); // exactly ttlSec old under the new TTL

  const defaulted = ReplayCache.restore(
    { v: 2, entries: [["", "a", 1000]] },
    { now: () => 1000 },
  );
  assert.equal(defaulted.ttlSec, 3600);
});
