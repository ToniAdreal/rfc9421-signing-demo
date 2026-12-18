import test from "node:test";
import assert from "node:assert/strict";
import {
  exportPublicKeyJwk,
  generateEd25519KeyPair,
  JwksKeyStore,
  type JwksAutoRefreshOptions,
  type JwksAutoRefreshTimer,
  type JwksFetchImpl,
  type JwksSetIntervalImpl,
} from "../src/index.js";

const URL = "https://gateway.example.com/.well-known/jwks.json";

/** One ed25519 key, the JWKS document a gateway would publish for it. */
function jwksDoc(): { keys: unknown[] } {
  const { publicKey } = generateEd25519KeyPair();
  return { keys: [{ ...exportPublicKeyJwk(publicKey), kid: "ed-key-1" }] };
}

/** A fetch stub that counts calls and serves a fixed JWKS document. */
function countingFetch(
  doc: unknown,
  calls: { count: number },
): JwksFetchImpl {
  return async () => {
    calls.count++;
    return { ok: true, status: 200, json: async () => doc };
  };
}

/** A fetch stub that always fails at the network layer. */
const failingFetch: JwksFetchImpl = async () => {
  throw new Error("boom");
};

/**
 * A stub interval implementation with per-instance state, so a test
 * can run several timers side by side (restart, old-stop) and tell
 * their `unref()` / `clear()` calls apart. `fire()` after `clear()`
 * is a no-op, exactly like a cleared real timer.
 */
function stubTimer(): {
  state: {
    callback: (() => void) | null;
    ms: number | null;
    implCalls: number;
    unrefCalls: number;
    clearCalls: number;
    cleared: boolean;
    fires: number;
  };
  impl: JwksSetIntervalImpl;
  fire: () => void;
} {
  const state = {
    callback: null as (() => void) | null,
    ms: null as number | null,
    implCalls: 0,
    unrefCalls: 0,
    clearCalls: 0,
    cleared: false,
    fires: 0,
  };
  const impl: JwksSetIntervalImpl = (callback, ms) => {
    state.implCalls++;
    state.callback = callback;
    state.ms = ms;
    return {
      unref: () => {
        state.unrefCalls++;
      },
      clear: () => {
        state.clearCalls++;
        state.cleared = true;
      },
    };
  };
  return {
    state,
    impl,
    fire(): void {
      if (state.cleared) return;
      state.fires++;
      state.callback?.();
    },
  };
}

/** Let a fired tick's async refresh settle (the stub fetch resolves in a microtask). */
const flush = (): Promise<void> =>
  new Promise<void>((resolve) => setTimeout(resolve, 5));

test("JwksKeyStore.startAutoRefresh options: validation order is intervalMs, then onError, then setIntervalImpl", () => {
  const timer = stubTimer();
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), { count: 0 }),
  });
  // A bad intervalMs wins over a bad onError: the interval is checked
  // before the options are even read.
  assert.throws(
    () =>
      store.startAutoRefresh(0, {
        onError: "not a function" as unknown as (err: Error) => void,
        setIntervalImpl: timer.impl,
      }),
    /`intervalMs` must be a finite number > 0/,
  );
  // A bad onError wins over a bad setIntervalImpl.
  assert.throws(
    () =>
      store.startAutoRefresh(60_000, {
        onError: "not a function" as unknown as (err: Error) => void,
        setIntervalImpl: 42 as unknown as JwksSetIntervalImpl,
      }),
    /`onError` must be a function/,
  );
  assert.equal(timer.state.implCalls, 0);
});

test("JwksKeyStore.startAutoRefresh options: option validation runs before the already-running check", async () => {
  const calls = { count: 0 };
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), calls),
  });
  const timer = stubTimer();
  const stop = store.startAutoRefresh(60_000, { setIntervalImpl: timer.impl });
  try {
    // While a timer is running, a malformed option still reports the
    // option error, not "already running": the options are validated
    // first, so a caller fixing its options learns about them even
    // when the store is busy.
    assert.throws(
      () =>
        store.startAutoRefresh(60_000, {
          setIntervalImpl: 42 as unknown as JwksSetIntervalImpl,
        }),
      /`setIntervalImpl` must be a function/,
    );
    // With well-formed options the running check is what fires, and
    // the first timer is untouched either way.
    assert.throws(
      () => store.startAutoRefresh(60_000, { setIntervalImpl: timer.impl }),
      /auto-refresh is already running/,
    );
    assert.equal(timer.state.implCalls, 1);
    assert.equal(timer.state.clearCalls, 0);
    timer.fire();
    await flush();
    assert.equal(calls.count, 1);
  } finally {
    stop();
  }
});

test("JwksKeyStore.startAutoRefresh options: a rejected start leaves the store startable", async () => {
  const calls = { count: 0 };
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), calls),
  });
  const timer = stubTimer();
  assert.throws(
    () =>
      store.startAutoRefresh(60_000, {
        onError: "not a function" as unknown as (err: Error) => void,
        setIntervalImpl: timer.impl,
      }),
    /`onError` must be a function/,
  );
  // The failed validation created no timer and stored none: a valid
  // start right after works and ticks normally.
  const stop = store.startAutoRefresh(60_000, { setIntervalImpl: timer.impl });
  try {
    assert.equal(timer.state.implCalls, 1);
    timer.fire();
    await flush();
    assert.equal(calls.count, 1);
    assert.equal(store.stats().refreshes, 1);
  } finally {
    stop();
  }
});

test("JwksKeyStore.startAutoRefresh options: explicit undefined is exactly absent", async () => {
  const store = new JwksKeyStore(URL, { fetchImpl: failingFetch });
  const timer = stubTimer();
  // Under `exactOptionalPropertyTypes` a typed literal cannot carry
  // an explicit `undefined`, but a runtime caller can; the store
  // reads each field against `undefined`, so it is the absent form.
  const opts = {
    onError: undefined,
    setIntervalImpl: timer.impl,
  } as unknown as JwksAutoRefreshOptions;
  const stop = store.startAutoRefresh(60_000, opts);
  try {
    // `onError: undefined` is the no-onError form: the failure is
    // swallowed, counted, and never thrown out of the tick.
    timer.fire();
    await flush();
    assert.equal(store.stats().refreshFailures, 1);
    assert.equal(store.stats().refreshes, 0);
  } finally {
    stop();
  }
});

test("JwksKeyStore.startAutoRefresh options: explicit undefined setIntervalImpl uses the real timer", async () => {
  const calls = { count: 0 };
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), calls),
  });
  const opts = {
    onError: undefined,
    setIntervalImpl: undefined,
  } as unknown as JwksAutoRefreshOptions;
  const stop = store.startAutoRefresh(10, opts);
  try {
    await new Promise<void>((resolve) => setTimeout(resolve, 150));
    assert.equal(calls.count, 1);
    assert.equal(store.stats().refreshes, 1);
  } finally {
    stop();
  }
});

test("JwksKeyStore.startAutoRefresh options: null is not undefined for either field", () => {
  const timer = stubTimer();
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), { count: 0 }),
  });
  assert.throws(
    () =>
      store.startAutoRefresh(60_000, {
        onError: null as unknown as (err: Error) => void,
        setIntervalImpl: timer.impl,
      }),
    /`onError` must be a function/,
  );
  assert.throws(
    () =>
      store.startAutoRefresh(60_000, {
        setIntervalImpl: null as unknown as JwksSetIntervalImpl,
      }),
    /`setIntervalImpl` must be a function/,
  );
  assert.equal(timer.state.implCalls, 0);
});

test("JwksKeyStore.startAutoRefresh options: null opts throws a TypeError, after the interval check", () => {
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), { count: 0 }),
  });
  // The `= {}` default covers an omitted argument, not null: null
  // reaches the destructure and throws a TypeError before any timer
  // exists. Pin the type, not the engine's wording.
  assert.throws(
    () =>
      store.startAutoRefresh(
        60_000,
        null as unknown as Parameters<JwksKeyStore["startAutoRefresh"]>[1],
      ),
    TypeError,
  );
  // The interval is validated before the options are destructured,
  // so a bad intervalMs with null opts reports the interval error.
  assert.throws(
    () =>
      store.startAutoRefresh(
        0,
        null as unknown as Parameters<JwksKeyStore["startAutoRefresh"]>[1],
      ),
    /`intervalMs` must be a finite number > 0/,
  );
});

test("JwksKeyStore.startAutoRefresh options: a throwing setIntervalImpl propagates and stores no timer", async () => {
  const calls = { count: 0 };
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), calls),
  });
  const factoryError = new Error("timer factory broke");
  let implCalls = 0;
  const throwingImpl: JwksSetIntervalImpl = () => {
    implCalls++;
    throw factoryError;
  };
  assert.throws(
    () => store.startAutoRefresh(60_000, { setIntervalImpl: throwingImpl }),
    (err: unknown) => err === factoryError,
  );
  assert.equal(implCalls, 1);
  // Nothing was stored: the store is not "already running", and a
  // retry with a working implementation starts and ticks.
  const timer = stubTimer();
  const stop = store.startAutoRefresh(60_000, { setIntervalImpl: timer.impl });
  try {
    timer.fire();
    await flush();
    assert.equal(calls.count, 1);
  } finally {
    stop();
  }
});

test("JwksKeyStore.startAutoRefresh options: a throwing unref propagates before the timer is stored", async () => {
  const calls = { count: 0 };
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), calls),
  });
  const unrefError = new Error("unref broke");
  let clearCalls = 0;
  const impl: JwksSetIntervalImpl = () => ({
    unref: () => {
      throw unrefError;
    },
    clear: () => {
      clearCalls++;
    },
  });
  assert.throws(
    () => store.startAutoRefresh(60_000, { setIntervalImpl: impl }),
    (err: unknown) => err === unrefError,
  );
  // The handle was created but never stored, so it is also never
  // cleared through the store — the start failed outright. A retry
  // with a working handle succeeds.
  assert.equal(clearCalls, 0);
  const timer = stubTimer();
  const stop = store.startAutoRefresh(60_000, { setIntervalImpl: timer.impl });
  try {
    timer.fire();
    await flush();
    assert.equal(calls.count, 1);
  } finally {
    stop();
  }
});

test("JwksKeyStore.startAutoRefresh options: a missing or non-function unref is skipped", async () => {
  const calls = { count: 0 };
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), calls),
  });
  for (const unref of [undefined, 42, "unref"]) {
    let callback!: () => void;
    let clearCalls = 0;
    const impl: JwksSetIntervalImpl = (cb) => {
      callback = cb;
      return {
        unref: unref as unknown as () => void,
        clear: () => {
          clearCalls++;
        },
      } satisfies JwksAutoRefreshTimer;
    };
    const stop = store.startAutoRefresh(60_000, { setIntervalImpl: impl });
    callback();
    await flush();
    stop();
    assert.equal(clearCalls, 1, `unref ${String(unref)}: stop still clears`);
    store.clear();
  }
  assert.equal(calls.count, 3);
});

test("JwksKeyStore.startAutoRefresh options: the interval reaches the implementation verbatim", () => {
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), { count: 0 }),
  });
  for (const ms of [1500.5, 2 ** 40, 1]) {
    const timer = stubTimer();
    const stop = store.startAutoRefresh(ms, { setIntervalImpl: timer.impl });
    assert.equal(timer.state.ms, ms);
    stop();
  }
});

test("JwksKeyStore.startAutoRefresh options: an old stop() never clears a later timer", async () => {
  const calls = { count: 0 };
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), calls),
  });
  const first = stubTimer();
  const second = stubTimer();
  const stopFirst = store.startAutoRefresh(60_000, {
    setIntervalImpl: first.impl,
  });
  stopFirst();
  assert.equal(first.state.clearCalls, 1);
  const stopSecond = store.startAutoRefresh(30_000, {
    setIntervalImpl: second.impl,
  });
  try {
    // The first stop() is spent: calling it again must not reach the
    // second timer, which keeps ticking.
    stopFirst();
    assert.equal(second.state.clearCalls, 0);
    assert.equal(first.state.clearCalls, 1);
    second.fire();
    await flush();
    assert.equal(calls.count, 1);
  } finally {
    stopSecond();
  }
  assert.equal(second.state.clearCalls, 1);
});

test("JwksKeyStore.startAutoRefresh options: stop() after clear() never clears a later timer", async () => {
  const calls = { count: 0 };
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), calls),
  });
  const first = stubTimer();
  const second = stubTimer();
  const stopFirst = store.startAutoRefresh(60_000, {
    setIntervalImpl: first.impl,
  });
  store.clear();
  assert.equal(first.state.clearCalls, 1);
  const stopSecond = store.startAutoRefresh(30_000, {
    setIntervalImpl: second.impl,
  });
  try {
    stopFirst();
    assert.equal(second.state.clearCalls, 0);
    second.fire();
    await flush();
    assert.equal(calls.count, 1);
  } finally {
    stopSecond();
  }
});

test("JwksKeyStore.startAutoRefresh options: restart after stop uses the new interval and keeps counting", async () => {
  const calls = { count: 0 };
  let nowSec = 1_000;
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), calls),
    ttlSec: 10,
    now: () => nowSec,
  });
  const first = stubTimer();
  const stopFirst = store.startAutoRefresh(60_000, {
    setIntervalImpl: first.impl,
  });
  first.fire();
  await flush();
  assert.equal(store.stats().refreshes, 1);
  stopFirst();
  // The snapshot ages past its TTL; a restart with a new interval
  // picks rotation back up, and stats() keep counting across the
  // restart — stopping the timer resets nothing but the timer.
  nowSec = 2_000;
  const second = stubTimer();
  const stopSecond = store.startAutoRefresh(5_000, {
    setIntervalImpl: second.impl,
  });
  try {
    assert.equal(second.state.ms, 5_000);
    second.fire();
    await flush();
    assert.equal(calls.count, 2);
    assert.equal(store.stats().refreshes, 2);
    assert.equal(store.isStale(), false);
  } finally {
    stopSecond();
  }
});

test("JwksKeyStore.startAutoRefresh options: stop() during an in-flight refresh still installs the snapshot", async () => {
  const doc = jwksDoc();
  let resolveFetch!: (res: {
    ok: boolean;
    status: number;
    json: () => Promise<unknown>;
  }) => void;
  let fetchCalls = 0;
  const deferredFetch: JwksFetchImpl = () => {
    fetchCalls++;
    return new Promise((resolve) => {
      resolveFetch = resolve;
    });
  };
  const store = new JwksKeyStore(URL, { fetchImpl: deferredFetch });
  const timer = stubTimer();
  const stop = store.startAutoRefresh(60_000, { setIntervalImpl: timer.impl });
  timer.fire();
  await flush();
  assert.equal(fetchCalls, 1);
  assert.equal(store.size, 0);
  // stop() cancels future ticks only: the refresh already in flight
  // keeps its contract and installs its snapshot when it settles.
  stop();
  assert.equal(timer.state.clearCalls, 1);
  resolveFetch({ ok: true, status: 200, json: async () => doc });
  await flush();
  assert.equal(store.size, 1);
  assert.equal(store.stats().refreshes, 1);
  assert.equal(store.isStale(), false);
  timer.fire();
  await flush();
  assert.equal(fetchCalls, 1);
});

test("JwksKeyStore.startAutoRefresh options: a throwing onError does not stop the next tick's retry", async () => {
  let fetchCalls = 0;
  const countingFailingFetch: JwksFetchImpl = async () => {
    fetchCalls++;
    throw new Error("boom");
  };
  const seen: string[] = [];
  const store = new JwksKeyStore(URL, { fetchImpl: countingFailingFetch });
  const timer = stubTimer();
  const stop = store.startAutoRefresh(60_000, {
    onError: (err) => {
      seen.push(err.message);
      if (seen.length === 1) throw new Error("onError itself broke");
    },
    setIntervalImpl: timer.impl,
  });
  try {
    timer.fire();
    await flush();
    assert.equal(seen.length, 1);
    assert.equal(store.stats().refreshFailures, 1);
    // The throw was swallowed and the timer kept running: the next
    // tick fetches again and reports again.
    timer.fire();
    await flush();
    assert.equal(fetchCalls, 2);
    assert.equal(seen.length, 2);
    assert.equal(store.stats().refreshFailures, 2);
    timer.fire();
    await flush();
    assert.equal(fetchCalls, 3);
    assert.equal(seen.length, 3);
  } finally {
    stop();
  }
});

test("JwksKeyStore.startAutoRefresh options: onError receives the refresh error verbatim", async () => {
  const errors: Error[] = [];
  const store = new JwksKeyStore(URL, { fetchImpl: failingFetch });
  const timer = stubTimer();
  const stop = store.startAutoRefresh(60_000, {
    onError: (err) => {
      errors.push(err);
    },
    setIntervalImpl: timer.impl,
  });
  try {
    timer.fire();
    await flush();
    assert.equal(errors.length, 1);
    assert.ok(errors[0] instanceof Error);
    assert.equal(
      errors[0]?.message,
      `JwksKeyStore: failed to fetch JWKS from ${URL}: boom`,
    );
  } finally {
    stop();
  }
});

test("JwksKeyStore.startAutoRefresh options: a non-Error refresh rejection reaches onError as an Error", async () => {
  // A response whose headers.get throws a raw string: the throw
  // escapes fetchAndSwap unwrapped (the Content-Length precheck
  // calls it outside any try), so refresh() rejects with the string
  // itself — while the timer's catch contains it as an Error for
  // onError, whose contract is `(err: Error) => void`.
  const doc = jwksDoc();
  for (const thrown of ["header-boom", 42]) {
    const fetchImpl: JwksFetchImpl = async () => ({
      ok: true,
      status: 200,
      headers: {
        get: () => {
          throw thrown;
        },
      },
      json: async () => doc,
    });
    const store = new JwksKeyStore(URL, { fetchImpl });
    await assert.rejects(
      store.refresh(),
      (err: unknown) => err === thrown,
      "refresh() itself rejects with the raw non-Error value",
    );
    const errors: Error[] = [];
    const timer = stubTimer();
    const stop = store.startAutoRefresh(60_000, {
      onError: (err) => {
        errors.push(err);
      },
      setIntervalImpl: timer.impl,
    });
    try {
      timer.fire();
      await flush();
      assert.equal(errors.length, 1);
      assert.ok(errors[0] instanceof Error);
      assert.equal(errors[0]?.message, String(thrown));
    } finally {
      stop();
    }
  }
});

test("JwksKeyStore.startAutoRefresh options: a successful tick never calls onError", async () => {
  const calls = { count: 0 };
  let onErrorCalls = 0;
  const store = new JwksKeyStore(URL, {
    fetchImpl: countingFetch(jwksDoc(), calls),
  });
  const timer = stubTimer();
  const stop = store.startAutoRefresh(60_000, {
    onError: () => {
      onErrorCalls++;
    },
    setIntervalImpl: timer.impl,
  });
  try {
    timer.fire();
    await flush();
    // A fresh tick is a no-op success too: still no onError.
    timer.fire();
    await flush();
    assert.equal(calls.count, 1);
    assert.equal(store.stats().refreshes, 1);
    assert.equal(onErrorCalls, 0);
  } finally {
    stop();
  }
});
