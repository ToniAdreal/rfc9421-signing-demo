import { createHmac, timingSafeEqual, type KeyObject } from "node:crypto";
import {
  exportPublicKeyJwk,
  exportPublicKeyJwkP256,
  exportPublicKeyJwkP384,
  exportPublicKeyJwkP521,
  exportPublicKeyJwkRsa,
  exportSymmetricKeyJwk,
  importPublicKeyJwk,
  importPublicKeyJwkP256,
  importPublicKeyJwkP384,
  importPublicKeyJwkP521,
  importPublicKeyJwkRsa,
  importSymmetricKeyJwk,
  type Ed25519PublicJwk,
  type HmacJwk,
  type P256PublicJwk,
  type P384PublicJwk,
  type P521PublicJwk,
  type RsaPublicJwk,
} from "./keys.js";

/**
 * The minimal slice of the Fetch API's `Response` that
 * {@link JwksKeyStore} consumes. The global `fetch` (Node ≥ 20) returns
 * objects satisfying this shape; tests and non-standard runtimes can
 * inject any function returning it.
 */
export interface JwksFetchResponse {
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
  /**
   * Raw body text. The default fetch's native `Response` always
   * provides it; a custom `fetchImpl` may provide it so that the
   * `maxBodyBytes` body limit (see
   * {@link JwksKeyStoreOptions.maxBodyBytes}) can be enforced by
   * measuring the body before parsing. When absent, `fetchAndSwap`
   * falls back to `json()` and the limit cannot be measured on that
   * path — the response is parsed exactly as before, and the
   * limitation is documented on the option, not papered over.
   */
  text?: () => Promise<string>;
  /**
   * Response headers, for the `Content-Length` precheck of the
   * `maxBodyBytes` body limit, the `Cache-Control: max-age`
   * freshness read (see {@link JwksKeyStoreOptions.maxBodyBytes}
   * and {@link JwksKeyStore.effectiveTtlSec}), and the
   * `Retry-After` wait on a retried 429/503 (see
   * {@link JwksKeyStoreOptions.fetchMaxRetryDelayMs}). The native
   * `Headers` satisfies this shape; a custom `fetchImpl` may
   * provide any object with a `get(name)` accessor. When absent
   * (or when a header itself is absent or unparseable) the precheck
   * is skipped and only the post-read byte check applies, a missing
   * or malformed `max-age` leaves `ttlSec` in force, and a missing
   * or unparseable `Retry-After` falls back to the fixed retry
   * backoff.
   */
  headers?: { get(name: string): string | null };
  /**
   * Final URL the response was fetched from, after any redirects.
   * The default fetch populates this from the native `Response.url`;
   * a custom `fetchImpl` may omit it, in which case the
   * `requireHttps` redirect check (see
   * {@link JwksKeyStoreOptions.requireHttps}) cannot verify where
   * the response finally landed and that path is left unchecked —
   * the limitation is documented, not papered over.
   */
  url?: string;
}

/**
 * Optional second argument of a {@link JwksFetchImpl}: request init the
 * store passes when it has something to send beyond the URL. Today the
 * only member is `headers` — the store sends
 * `If-None-Match: <etag>` here when it holds a remembered `ETag` from
 * the last successful refresh (see the conditional-refresh note on
 * {@link JwksKeyStore}), so a publisher that supports conditional
 * requests can answer `304 Not Modified` instead of re-serving an
 * unchanged key set. The argument is omitted entirely when there is
 * no remembered `ETag`, so a legacy single-argument implementation
 * keeps working untouched.
 */
export interface JwksFetchInit {
  /** Request headers to send with the fetch, when any. */
  headers?: Record<string, string>;
}

/**
 * Fetch implementation used by {@link JwksKeyStore.refresh}. Receives
 * the JWKS endpoint URL and, when the store holds a remembered `ETag`,
 * an init object carrying `If-None-Match` (see {@link JwksFetchInit}).
 * Resolves with the response. Defaults to the global `fetch`.
 */
export type JwksFetchImpl = (
  url: string,
  init?: JwksFetchInit,
) => Promise<JwksFetchResponse>;

/**
 * Sleep implementation used between JWKS fetch retries (see
 * {@link JwksKeyStoreOptions.sleepImpl}). Receives the delay in
 * milliseconds and resolves when it has elapsed. Defaults to a
 * `setTimeout`-based sleep.
 */
export type JwksSleepImpl = (ms: number) => Promise<void>;

/** Error message thrown when a `refresh()` is cancelled through its
 * caller signal (see {@link JwksKeyStore.refresh}). One pinned
 * string, so every abort site reports the cancellation the same way
 * and the retry loop can tell it apart from a fetch failure. */
const REFRESH_ABORTED_MESSAGE = "JwksKeyStore: JWKS refresh aborted";

/** Throw the refresh-aborted error when the caller signal has fired.
 * A no-op without a signal or with a live one, so the abort check
 * reads the same at every site that honours it. */
function throwIfRefreshAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw new Error(REFRESH_ABORTED_MESSAGE);
}

/**
 * Validate `refresh()` options and return the caller signal, if any.
 * A non-object options value, or a `signal` that is not an
 * `AbortSignal`, is a configuration error thrown before any fetch
 * is attempted — mirroring the `init.signal` check in
 * `verifiedFetch`.
 */
function refreshSignalOf(
  opts: JwksRefreshOptions | undefined,
): AbortSignal | undefined {
  if (opts === undefined) return undefined;
  if (typeof opts !== "object" || opts === null)
    throw new Error(
      `JwksKeyStore: refresh options must be an object, got ${String(opts)}`,
    );
  const { signal } = opts;
  if (signal !== undefined && !(signal instanceof AbortSignal))
    throw new Error(
      `JwksKeyStore: refresh signal must be an AbortSignal, got ${String(signal)}`,
    );
  return signal;
}

/**
 * Options for {@link JwksKeyStore.refresh}: today only the caller
 * cancellation signal. The semantics — what aborts, what counts in
 * `stats()`, and the two honest limits — live on `refresh()` itself.
 */
export interface JwksRefreshOptions {
  /**
   * Caller cancellation signal for this refresh (see
   * {@link JwksKeyStore.refresh}). A signal already aborted when
   * `refresh()` is called throws at once without fetching; an
   * abort while the refresh is running cancels the default fetch
   * and interrupts any retry backoff wait, and the refresh throws
   * `JwksKeyStore: JWKS refresh aborted`. A custom `fetchImpl`
   * never receives the signal, so an in-flight custom fetch runs
   * to completion and the abort is honoured before the snapshot
   * is swapped instead. `refreshIfStale()` takes the same options
   * and passes the signal through (see
   * {@link JwksKeyStore.refreshIfStale}) — except that a signal
   * already aborted when `refreshIfStale()` is called returns
   * `false` without fetching instead of throwing.
   * `startAutoRefresh()` ticks still take no signal and never pass
   * one through: the timer itself has none.
   */
  signal?: AbortSignal;
}

/**
 * The minimal timer handle a {@link JwksSetIntervalImpl} returns.
 * `clear` cancels the timer (the `clearInterval` half); `unref`
 * detaches it from the event loop when the environment supports it
 * (the `NodeJS.Timeout.unref` half) so the timer never holds a
 * process open on its own. Both are called by
 * {@link JwksKeyStore.startAutoRefresh} — `unref` once at start,
 * `clear` when the returned `stop()` runs or `clear()` is called —
 * so a stub only needs to record those two calls to pin the
 * contract. The default implementation (see
 * {@link JwksKeyStore.startAutoRefresh}) wraps the global
 * `setInterval` / `clearInterval`.
 */
export interface JwksAutoRefreshTimer {
  /** Detach the timer from the event loop, when supported. */
  unref?: () => void;
  /** Cancel the timer. Must be safe to call more than once. */
  clear: () => void;
}

/**
 * Interval implementation used by
 * {@link JwksKeyStore.startAutoRefresh}. Receives the tick callback
 * and the interval in milliseconds and returns a
 * {@link JwksAutoRefreshTimer}. Defaults to the global `setInterval`
 * (wrapped so the store can `clearInterval` it and `unref()` it).
 * Inject a stub in tests to fire ticks deterministically without
 * waiting for real time.
 */
export type JwksSetIntervalImpl = (
  callback: () => void,
  ms: number,
) => JwksAutoRefreshTimer;

/**
 * Options for {@link JwksKeyStore.startAutoRefresh}.
 */
export interface JwksAutoRefreshOptions {
  /**
   * Called with the refresh error when a scheduled `refreshIfStale()`
   * fails (network error, HTTP error, malformed JWKS document —
   * exactly the errors `refresh()` throws). A failed tick never
   * throws an uncaught exception: without `onError` the failure is
   * silently swallowed and the next tick retries as usual, so a
   * JWKS outage can never crash a long-lived verifier process
   * through its refresh timer. If `onError` itself throws, that
   * throw is likewise swallowed — the timer's contract is that it
   * never raises.
   */
  onError?: (err: Error) => void;
  /**
   * Interval implementation (see {@link JwksSetIntervalImpl}).
   * Defaults to the global `setInterval`.
   */
  setIntervalImpl?: JwksSetIntervalImpl;
}

/**
 * Options for {@link JwksKeyStore}.
 */
export interface JwksKeyStoreOptions {
  /**
   * Fetch implementation for {@link JwksKeyStore.refresh}. Defaults to
   * the global `fetch` (Node ≥ 20, zero runtime dependencies — nothing
   * is bundled). Inject a stub in tests or behind a proxy / custom TLS
   * stack in production.
   */
  fetchImpl?: JwksFetchImpl;
  /**
   * Seconds a fetched snapshot is considered fresh for
   * {@link JwksKeyStore.isStale}. Defaults to 300. Must be a finite
   * number > 0. `isStale()` is advisory only: `resolve` keeps serving
   * the last good snapshot past the TTL until a `refresh()` succeeds,
   * so a JWKS outage never turns into a verification outage — unless
   * the caller opts into the hard cutoff
   * ({@link JwksKeyStoreOptions.maxStaleSec}), which makes `resolve`
   * refuse a snapshot older than that bound instead.
   *
   * A fetched response's `Cache-Control: max-age` can only shorten
   * this TTL, never lengthen it: after a successful `refresh()` the
   * effective TTL is `min(ttlSec, max-age)` (see
   * {@link JwksKeyStore.effectiveTtlSec}), so a publisher that
   * declares `max-age=60` retires its keys from this store after 60
   * seconds, while a publisher declaring `max-age=3600` is still
   * re-fetched every 300 seconds. A missing or malformed `max-age`
   * leaves this value in force. `Expires` is not consulted — only
   * `max-age` (see the README's JWKS section for the honest limit).
   */
  ttlSec?: number;
  /**
   * Opt-in hard cutoff, in seconds, on how old a snapshot may be
   * before {@link JwksKeyStore.resolve} stops serving it. Unset by
   * default (zero behavior change: a stale snapshot keeps resolving,
   * exactly as before).
   *
   * When set, `resolve()` returns `undefined` for every `keyid` once
   * the snapshot's age (`now - lastRefreshedAt`, read through the
   * store's clock) is strictly greater than this value — the age
   * exactly equal to `maxStaleSec` still resolves, so the boundary
   * is inclusive — and `verifyRequest` fails those verifications
   * closed as `KEY_RESOLUTION_FAILED`. A restored snapshot is judged
   * the same way, from its `fetchedAtSec`, so a snapshot carried
   * across a restart cannot outlive the bound either. `isStale()`,
   * `refreshIfStale()` and `startAutoRefresh()` are untouched: the
   * cutoff only gates resolution, it never triggers a refresh, so a
   * caller that wants rotation to keep working must still refresh
   * on its own schedule — the cutoff is the backstop for when that
   * refresh stops happening (endpoint down, key revoked and never
   * re-fetched), not a replacement for it.
   *
   * Must be a finite number > 0 when set. Refusals are counted in
   * `stats()` as `staleResolutions` (and as `misses`, since they
   * return `undefined`). A non-finite clock reading throws a
   * configuration `Error` from `resolve()` while the cutoff is set
   * (see {@link JwksKeyStore.readClock}); with the cutoff unset,
   * `resolve()` never reads the clock and never throws.
   */
  maxStaleSec?: number;
  /**
   * Injected clock returning unix seconds — the same convention as
   * `ReplayCacheOptions.now` / `MemoizeKeyResolverOptions.now` — so
   * tests can pin time deterministically. Defaults to the wall clock.
   *
   * The clock must return a finite number of seconds since the epoch:
   * every clock read goes through one private guard (see
   * {@link JwksKeyStore.readClock}), and a `NaN` / `Infinity` / non-
   * number reading throws a configuration `Error` instead of silently
   * poisoning freshness — a `NaN` reading would make `isStale()`'s
   * comparison false forever, so a rotated or revoked kid would be
   * trusted indefinitely (backlog #1291).
   */
  now?: () => number;
  /**
   * Opt-in fetch timeout in milliseconds, so a hung JWKS endpoint
   * cannot leave `refresh()` unsettled forever: key rotation is the
   * path that must keep working precisely during an outage, and under
   * the single-flight mechanism every waiter shares the in-flight
   * fetch, so one hang stalls them all.
   *
   * Must be a positive integer. When set, the default fetch performs
   * `globalThis.fetch(url, { signal })` with an `AbortController`
   * that aborts at the deadline; the timeout throws
   * `JwksKeyStore: JWKS fetch timed out after Nms` from `refresh()`
   * with the previous snapshot and freshness timestamp untouched
   * (fail-closed, counted as a refresh failure). A caller signal
   * passed to `refresh({ signal })` aborts the same controller
   * (see {@link JwksKeyStore.refresh}): the caller's abort wins
   * over the deadline, and the refresh then throws the aborted
   * error instead of the timeout error.
   *
   * Applies to the DEFAULT fetch only. The `JwksFetchImpl` signature
   * takes no signal, so a custom `fetchImpl` never receives one —
   * custom implementations must implement their own timeout if they
   * need one. Unset by default (zero behavior change).
   */
  fetchTimeoutMs?: number;
  /**
   * Maximum JWKS response body size in bytes. Defaults to `1_048_576`
   * (1 MiB). Must be a positive integer.
   *
   * Calibration (measured 2026-11-08 on this repo's own key
   * material): a three-key JWKS document (ed25519 + P-256 + RSA-2048)
   * is 645 bytes, 100 ed25519 keys are 9,800 bytes, and 20 RSA-2048
   * keys are 7,860 bytes — so 1 MiB is roughly 100x headroom over a
   * 100-key rotation set, and a legitimate JWKS document never comes
   * near it; the cap only bites on a compromised or hostile endpoint
   * serving an absurd body.
   *
   * Enforcement happens in `fetchAndSwap`, before any parse, in two
   * layers: (1) a `Content-Length` precheck — when the response
   * reports one (see {@link JwksFetchResponse.headers}) and it
   * exceeds the cap, the body is rejected without being read at all;
   * (2) a post-read byte check — the body is read as text and its
   * UTF-8 byte length is checked before `JSON.parse`. An over-limit
   * response throws
   * `JwksKeyStore: JWKS response from <url> exceeds the <max> byte
   * body limit (...)`, leaves the previous snapshot and freshness
   * timestamp untouched (fail-closed, counted as a refresh failure),
   * and is terminal for retries — a too-large body will not heal by
   * re-fetching.
   *
   * Guarantee strength differs by path: the default fetch (a native
   * `Response`, which always carries `text()` and `headers`) gets
   * both layers, as does a custom `fetchImpl` that provides them. A
   * custom `fetchImpl` whose response offers only `json()` cannot
   * have its body measured, so the limit is NOT enforced there — the
   * document is parsed via `json()` exactly as before, and callers
   * on that path must enforce their own limit or provide `text()`.
   * The `Content-Length` precheck is best-effort (an absent or
   * unparseable header is skipped); the post-read byte check is
   * authoritative wherever `text()` is available.
   */
  maxBodyBytes?: number;
  /**
   * Opt-in transport-layer enforcement: when `true`, the JWKS
   * endpoint URL must use `https:` — a plaintext `http:` endpoint is
   * rejected at construction with a configuration error, before any
   * fetch happens. Whatever the endpoint serves becomes a
   * verification key, so over plaintext a path attacker can
   * substitute the entire key set; the plain-HTTP allowance exists
   * only for loopback development and tests.
   *
   * Defaults to `false` (an `http:` endpoint is allowed, so no
   * configuration change is zero behavior change). When `true`,
   * `refresh()` additionally intercepts a fetch that was redirected
   * from https to http: if the response carries a final `url`
   * (see {@link JwksFetchResponse.url}) whose protocol is `http:`,
   * `refresh()` throws
   * `JwksKeyStore: JWKS fetch redirected to insecure http: <url>`
   * and leaves the previous snapshot and freshness timestamp
   * untouched, counted as a refresh failure. A custom `fetchImpl`
   * that does not report a final `url` cannot be checked on this
   * path — such a response is passed through unchecked, not
   * treated as verified — so the redirect guarantee holds only
   * where the final URL is actually reported (the default fetch
   * always reports it, via the native `Response.url`).
   */
  requireHttps?: boolean;
  /**
   * Opt-in fetch retries: how many times `refresh()` re-attempts a
   * failed fetch before giving up. Defaults to `0` — the current
   * single-attempt behavior, so no configuration change is zero
   * behavior change. Must be a non-negative integer.
   *
   * Only transient failures are retried: network errors from the
   * fetch itself, HTTP 5xx responses, and HTTP 429 (Too Many
   * Requests) — the one 4xx that says "try again later" rather
   * than "the request is wrong". Every other 4xx response, a
   * malformed JWKS document, and a `fetchTimeoutMs` abort are
   * terminal — a bad document will not heal by re-fetching, a
   * non-429 4xx says the request itself is wrong, and re-hanging
   * a hung endpoint per attempt gains nothing (the caller
   * re-calls `refresh()` when ready). Retries never multiply the
   * `stats()` counters: one `refresh()` call counts once, however
   * many attempts it made. A 429 or 503 response that carries a
   * `Retry-After` header is honoured (see
   * {@link JwksKeyStoreOptions.fetchMaxRetryDelayMs}) instead of
   * sleeping the fixed backoff.
   */
  fetchRetries?: number;
  /**
   * Fixed delay in milliseconds between fetch retry attempts (see
   * {@link JwksKeyStoreOptions.fetchRetries}). Defaults to `1000`.
   * Must be a finite number >= 0; `0` means retry immediately. The
   * delay is fixed, not exponential — a JWKS refresh is
   * caller-driven and infrequent, so one predictable pause per
   * retry is enough, and it keeps the worst-case refresh latency
   * bounded and easy to reason about. Used whenever a retryable
   * failure carries no usable `Retry-After` header (see
   * {@link JwksKeyStoreOptions.fetchMaxRetryDelayMs}).
   */
  fetchBackoffMs?: number;
  /**
   * Cap in milliseconds on the delay honoured from a `Retry-After`
   * header on a 429 or 503 response (RFC 9110 §13.1.2). Defaults to
   * `60_000` — one minute. Must be a finite number >= 0. When the
   * response asks to wait longer than this, the store waits exactly
   * this long, never longer: an endpoint that asks for an hour of
   * silence must not stall a key rotation past the caller's
   * allowance. The delay itself is parsed from the header's two
   * forms — delay-seconds (`Retry-After: 2`) or an HTTP-date
   * (`Retry-After: Wed, 21 Oct 2015 07:28:00 GMT`, measured
   * against the injected `now` clock) — and a missing, unparseable,
   * or negative value falls back to the fixed `fetchBackoffMs`
   * instead of throwing: a broken header must not turn a
   * recoverable retry into a hard failure.
   */
  fetchMaxRetryDelayMs?: number;
  /**
   * Sleep implementation used between fetch retries. Defaults to a
   * `setTimeout`-based sleep. Inject a stub in tests to record the
   * requested delays without waiting for them.
   */
  sleepImpl?: JwksSleepImpl;
}

/**
 * Point-in-time observability counters for a {@link JwksKeyStore},
 * returned by {@link JwksKeyStore.stats} (mirroring `ReplayCache`'s
 * `stats()`).
 *
 * - `refreshes`: successful refreshes — one per `refresh()` call
 *   that fetched and swapped a snapshot, so concurrent calls merged
 *   by the single-flight mechanism count once, not once per waiter,
 *   and retry attempts inside one `refresh()` do not multiply the
 *   count either.
 * - `refreshFailures`: failed refreshes, under the same once-per-
 *   `refresh()`-call counting (a failed refresh shared by N waiters
 *   counts once, and a refresh that exhausted its retries counts
 *   once, not once per attempt). An aborted refresh counts once
 *   here too — the attempt was made and the caller stopped it. A
 *   signal already aborted before the call starts does not count:
 *   no fetch was attempted, so there is no failed refresh to
 *   count, exactly like a configuration error at the door.
 * - `hits`: `resolve()` calls that returned a key.
 * - `misses`: `resolve()` calls that returned `undefined` — an unknown
 *   keyid, any keyid before the first successful refresh, or an
 *   invalid (non-string / empty) keyid. `hits + misses` therefore
 *   equals the total number of `resolve()` calls.
 * - `conditionalRefreshes`: successful refreshes whose fetch carried
 *   an `If-None-Match` header (the store held a remembered `ETag`).
 *   A 304 counts here too — the conditional request was sent and
 *   answered — under the same once-per-`refresh()`-call counting, so
 *   a refresh that sent the header but failed before any response
 *   does not count.
 * - `notModified`: successful refreshes answered `304 Not Modified`:
 *   the previous snapshot was kept and only `lastRefreshedAt`
 *   advanced. Every `notModified` is also a `conditionalRefreshes`
 *   (a 304 can only arrive on a conditional request), so
 *   `conditionalRefreshes - notModified` is the count of conditional
 *   fetches that actually re-downloaded the key set.
 * - `duplicateKids`: repeated `kid`s inside one fetched JWKS document
 *   or one restored snapshot — the same `kid` listed twice counts 1,
 *   three times counts 2. It counts repeats, not discarded keys: the
 *   later entry wins and is the key served, so a publisher that
 *   re-issues one `kid` for two key versions during rotation silently
 *   retires the first key. Rotation must give each key version its
 *   own `kid`; this counter is the signal when it does not. Only
 *   successfully installed documents and restores count — a refresh
 *   or restore that fails before the swap leaves the counter
 *   untouched, exactly like the other counters.
 * - `staleResolutions`: `resolve()` calls refused by the opt-in
 *   `maxStaleSec` cutoff — the snapshot was older than the bound,
 *   so no key was served. Every such refusal is also a `miss`
 *   (it returned `undefined`), so `staleResolutions <= misses` and
 *   `hits + misses` still equals the total number of `resolve()`
 *   calls. Zero on a store without `maxStaleSec`, since the cutoff
 *   never fires there.
 *
 * Counters start at zero, run for the lifetime of the store, and are
 * deliberately NOT part of a snapshot: `exportSnapshot()` does not
 * carry them and `restoreSnapshot()` does not reset them, so a
 * process that carries its keys across its own restart keeps one
 * continuous count. (A store built by the static
 * `JwksKeyStore.restore()` is a new store and starts at zero, like
 * any freshly constructed store.) The one exception is
 * {@link JwksKeyStore.clear}: discarding the cached snapshot also
 * resets all eight counters to zero, so a post-clear `stats()` reads
 * as a fresh store until new activity accrues.
 */
export interface JwksKeyStoreStats {
  refreshes: number;
  refreshFailures: number;
  hits: number;
  misses: number;
  conditionalRefreshes: number;
  notModified: number;
  duplicateKids: number;
  staleResolutions: number;
}

/**
 * One key in a {@link JwksKeyStoreSnapshot}: a JWK in exactly one of
 * the six shapes this library's JWK importers accept (ed25519 /
 * P-256 / P-384 / P-521 / RSA public keys, plus HMAC `oct` shared
 * secrets), tagged with the `kid` it resolves under.
 * The five public-key shapes carry public material only, but an
 * `oct` entry carries the shared secret itself — whoever holds a
 * snapshot containing one can sign as that key's owner, so a
 * snapshot with `oct` keys needs the same protection as the secret
 * (see {@link JwksKeyStoreSnapshot}).
 */
export type JwksSnapshotKey =
  | (Ed25519PublicJwk & { kid: string })
  | (P256PublicJwk & { kid: string })
  | (P384PublicJwk & { kid: string })
  | (P521PublicJwk & { kid: string })
  | (RsaPublicJwk & { kid: string })
  | (HmacJwk & { kid: string });

/**
 * Import one JWK object from a JWKS document or a persisted snapshot.
 * The verify side supports all three NIST curves, so EC entries are
 * dispatched by `crv` (`P-256` / `P-384` / `P-521`); any other curve —
 * or a missing `crv` — is an explicit `Error`, never a silent skip:
 * dropping a key the publisher expects verifiers to use would be a
 * nastier surprise than a loud setup error. `oct` entries import as
 * HMAC shared secrets (see {@link importSymmetricKeyJwk}): the
 * secret-length floor is enforced at import, so a JWKS publisher
 * cannot slip a brute-forceable secret into the store. Callers wrap
 * the thrown error with their own document/kid context.
 */
function importJwkEntry(entry: unknown): KeyObject {
  const o = entry as Record<string, unknown>;
  const kty = o["kty"];
  if (kty === "OKP") return importPublicKeyJwk(entry);
  if (kty === "RSA") return importPublicKeyJwkRsa(entry);
  if (kty === "oct") return importSymmetricKeyJwk(entry);
  if (kty === "EC") {
    const crv = o["crv"];
    if (crv === "P-256") return importPublicKeyJwkP256(entry);
    if (crv === "P-384") return importPublicKeyJwkP384(entry);
    if (crv === "P-521") return importPublicKeyJwkP521(entry);
    throw new Error(
      `unsupported EC crv ${JSON.stringify(crv)} (supported: "P-256", "P-384", "P-521")`,
    );
  }
  throw new Error(
    `unsupported kty ${JSON.stringify(kty)} (supported: "OKP", "EC", "RSA", "oct")`,
  );
}

/**
 * The `alg` values this library's verify side accepts for each JWKS
 * key family, in JWA naming: an ed25519 (OKP) key is `EdDSA`, the
 * three NIST curves are `ES256` / `ES384` / `ES512`, an RSA key
 * is `PS512` (rsa-pss-sha512) or `RS256` (rsa-v1_5-sha256) — the two
 * RSA algorithms the verify side supports — and an HMAC (`oct`) key
 * is `HS256` (hmac-sha256) or `HS512` (hmac-sha512).
 *
 * Returns the expected list for a family the importers recognize, or
 * `null` for an unknown `kty` / `crv`, so an unrecognized family keeps
 * its existing "unsupported kty/crv" error from `importJwkEntry`
 * instead of gaining a second, misleading alg error.
 */
function expectedJwkAlgs(entry: Record<string, unknown>): string[] | null {
  const kty = entry["kty"];
  if (kty === "OKP") return ["EdDSA"];
  if (kty === "RSA") return ["PS512", "RS256"];
  if (kty === "oct") return ["HS256", "HS512"];
  if (kty === "EC") {
    const crv = entry["crv"];
    if (crv === "P-256") return ["ES256"];
    if (crv === "P-384") return ["ES384"];
    if (crv === "P-521") return ["ES512"];
  }
  return null;
}

/**
 * Check a JWKS entry's self-declared `alg` against its key family,
 * used only by the `refresh()` path (see `fetchAndSwap`). An entry
 * carrying no `alg` is unchecked — the field is optional in a JWKS
 * document, and the verify side keys off the signature-input `alg`
 * anyway — but an entry that *does* declare one must agree with its
 * key: a publisher labeling an ed25519 key `ES256`, or a P-256 key
 * `EdDSA`, is either misconfigured or hostile, and silently
 * importing it would leave the mismatch for a later reader to
 * notice. A non-string `alg` is likewise rejected, not coerced.
 * Throws a descriptive `Error`; `fetchAndSwap` wraps it with the
 * entry's `kid` and leaves the previous snapshot untouched.
 */
function assertJwkEntryAlg(entry: Record<string, unknown>): void {
  const alg = entry["alg"];
  if (alg === undefined) return;
  const expected = expectedJwkAlgs(entry);
  if (expected === null) return;
  if (typeof alg !== "string")
    throw new Error(
      `"alg" must be a string when present, got ${typeof alg}`,
    );
  if (!expected.includes(alg))
    throw new Error(
      `"alg" ${JSON.stringify(alg)} does not match this key's family ` +
        `(expected ${expected.map((a) => JSON.stringify(a)).join(" or ")})`,
    );
}

/**
 * Check a JWKS entry's lifetime against the store's clock, used
 * only by the `refresh()` path (see `fetchAndSwap`). RFC 7517 §4.6
 * `exp` (expiration time) and §4.7 `nbf` (not before) are NumericDate
 * values — seconds since the epoch — bounding when a key may be
 * used: a key at or past its `exp` is expired, and a key before its
 * `nbf` is not yet valid. Both fields are optional in a JWKS
 * document, and an entry carrying neither is unchecked — but an
 * entry that *does* declare one must satisfy it: a publisher that
 * keeps serving a retired key, or publishes a rotation key early,
 * must not have that key silently enter the verify path.
 *
 * Boundaries follow the JWT convention (RFC 7519 §4.1.4/§4.1.5):
 * `exp` is exclusive — at exactly `exp` the key is already expired
 * — while `nbf` is inclusive — at exactly `nbf` the key is already
 * valid. A non-finite-number value is rejected, not coerced: a
 * string `exp` is a misconfigured or hostile publisher, and
 * guessing its meaning would be worse than a loud setup error.
 * Throws a descriptive `Error`; `fetchAndSwap` wraps it with the
 * entry's `kid` and leaves the previous snapshot untouched.
 *
 * Snapshot restore does not re-apply this check: a snapshot is this
 * store's own export format and carries no `exp` / `nbf` (the
 * exporters re-export keys from the imported `KeyObject`, which
 * holds no lifetime), so a restored key's lifetime was enforced at
 * fetch time and the next successful refresh re-enforces it — see
 * the README's JWKS section for the honest limit.
 */
function assertJwkEntryLifetime(
  entry: Record<string, unknown>,
  nowSec: number,
): void {
  const exp = entry["exp"];
  if (exp !== undefined) {
    if (typeof exp !== "number" || !Number.isFinite(exp))
      throw new Error(
        `"exp" must be a finite number of seconds since the epoch when present, got ${typeof exp}`,
      );
    if (nowSec >= exp)
      throw new Error(
        `key expired at ${exp} (now ${nowSec})`,
      );
  }
  const nbf = entry["nbf"];
  if (nbf !== undefined) {
    if (typeof nbf !== "number" || !Number.isFinite(nbf))
      throw new Error(
        `"nbf" must be a finite number of seconds since the epoch when present, got ${typeof nbf}`,
      );
    if (nowSec < nbf)
      throw new Error(
        `key not yet valid until ${nbf} (now ${nowSec})`,
      );
  }
}

/**
 * Whether a JWKS entry declares itself for a purpose other than
 * signature verification, used only by the `refresh()` path (see
 * `fetchAndSwap`). RFC 7517 §4.2 `use` and §4.3 `key_ops` describe
 * what a key is for: a key the publisher labels `use: "enc"` (or any
 * `use` other than `"sig"`), or whose `key_ops` does not list
 * `"verify"`, is not a verification key — importing it would let
 * `resolve()` hand an encryption key (or a signing-only key) to a
 * verifier. Such entries are skipped, like kid-less entries: the
 * document may legitimately publish keys for other protocols, and
 * skipping keeps the well-formed verification keys importable.
 * Entries carrying neither field are kept (both fields are optional
 * in a JWKS document, and most published verification keys declare
 * neither). A malformed value — a non-string `use`, a non-array
 * `key_ops` — is likewise skipped rather than coerced: the
 * fail-closed direction for a key that would otherwise become a
 * verification key. Snapshot restore does not re-apply this filter:
 * a snapshot is this store's own export format and carries no
 * `use` / `key_ops`.
 */
function isNonSigningJwkEntry(entry: Record<string, unknown>): boolean {
  const use = entry["use"];
  if (use !== undefined && use !== "sig") return true;
  const keyOps = entry["key_ops"];
  if (keyOps === undefined) return false;
  return !(Array.isArray(keyOps) && keyOps.includes("verify"));
}

/**
 * Parse a `Cache-Control` header value for a `max-age` directive
 * (RFC 9111 §5.2.2.1), used only by the `refresh()` path (see
 * `fetchAndSwap`). Returns the delta-seconds as a non-negative
 * integer, or `null` when the header is absent, not a string, or
 * carries no parseable `max-age` directive.
 *
 * Parsing is deliberately tolerant of the shapes real endpoints
 * send — comma-separated directive lists (`public, max-age=60`),
 * case-insensitive directive names (`MAX-AGE=60`), and optional
 * whitespace around the `=` (`max-age = 60`) — and deliberately
 * strict about the value: it must be digits only, so `max-age=abc`
 * or `max-age=60abc` is malformed and yields `null` (the caller
 * keeps `ttlSec`) rather than a guessed number. A quoted value
 * (`max-age="60"`) is likewise malformed: `max-age` is a
 * delta-seconds token, not a quoted-string, in RFC 9111. When
 * several `max-age` directives appear, the first parseable one
 * wins; a malformed one earlier in the list is skipped, not fatal.
 */
function parseCacheControlMaxAge(header: unknown): number | null {
  if (typeof header !== "string") return null;
  for (const directive of header.split(",")) {
    const match = /^\s*max-age\s*=\s*(\d+)\s*$/i.exec(directive);
    if (match === null) continue;
    const value = Number.parseInt(match[1] as string, 10);
    if (Number.isFinite(value) && value >= 0) return value;
  }
  return null;
}

/**
 * Read the `ETag` validator off a fetched response, or `null` when
 * the response carries none (or an empty one). The value is opaque
 * — strong or weak, quoted or not — and is remembered verbatim
 * (trimmed) for the next refresh's `If-None-Match` (see
 * `fetchAndSwap`). A missing or empty header yields `null`, so a
 * 200 without an `ETag` clears the remembered validator instead of
 * keeping a stale one.
 */
function readEtag(res: JwksFetchResponse): string | null {
  if (typeof res.headers?.get !== "function") return null;
  const raw = res.headers.get("etag");
  if (typeof raw !== "string") return null;
  const etag = raw.trim();
  return etag.length === 0 ? null : etag;
}

/**
 * Serializable snapshot of a {@link JwksKeyStore}, produced by
 * `exportSnapshot()` and consumed by `JwksKeyStore.restore()` /
 * `JwksKeyStore.fromSnapshot()` / `restoreSnapshot()`.
 *
 * - `v`: snapshot format version. Only `1` exists; restore rejects
 *   any other value (including a missing `v`) instead of guessing.
 * - `fetchedAtSec`: unix seconds of the successful `refresh()` that
 *   produced the snapshotted keys — the *original* fetch time, not
 *   the export time. A restored store's `isStale()` counts from this
 *   timestamp, so restoring never renews freshness: a snapshot taken
 *   just before its TTL expires is stale almost immediately after a
 *   restart, exactly as if no restart had happened.
 * - `keys`: the snapshot's keys, each carrying its `kid` — public
 *   keys for the five asymmetric shapes, and the shared secret
 *   itself for an `oct` entry (a snapshot round-trip must preserve
 *   it). A snapshot containing an `oct` entry therefore needs the
 *   same protection as the secret: anyone who can read the persisted
 *   snapshot learns the signing secret, not just a verification key.
 *
 * The snapshot is plain JSON data (`JSON.stringify` it to persist
 * it), but it is **not signed and not integrity-protected**: anyone
 * who can rewrite the persisted snapshot can substitute their own
 * verification keys. Treat it as trusted configuration — store and
 * transport it only where you would store the JWKS endpoint's own
 * trust decision — and the endpoint-trust responsibility described on
 * {@link JwksKeyStore} is unchanged: whatever keys are restored
 * become verification keys. For an integrity-protected form, use
 * the signed envelope instead (see
 * {@link JwksSignedSnapshotEnvelope} and
 * `JwksKeyStore.exportSignedSnapshot()` /
 * `JwksKeyStore.restoreSignedSnapshot()`): the unsigned snapshot
 * stays unsigned, the envelope is the opt-in that catches a
 * rewrite.
 *
 * A snapshot covers a single process across its own restart only:
 * two processes restoring the same snapshot afterwards diverge, and
 * rotations fetched by one are invisible to the other.
 */
export interface JwksKeyStoreSnapshot {
  v: 1;
  fetchedAtSec: number;
  keys: JwksSnapshotKey[];
}

/**
 * Integrity-protected form of a {@link JwksKeyStoreSnapshot},
 * produced by `JwksKeyStore.exportSignedSnapshot(secret)` and
 * consumed by `JwksKeyStore.restoreSignedSnapshot(envelope, secret)`
 * (see those methods for the exact contract).
 *
 * - `v`: envelope format version. Only `1` exists; restore rejects
 *   any other value (including a missing `v`) instead of guessing.
 * - `snapshot`: the wrapped {@link JwksKeyStoreSnapshot}, exactly as
 *   `exportSnapshot()` produces it (public keys only).
 * - `expiresAt`: optional absolute expiry for the envelope, a
 *   canonical ISO-8601 UTC timestamp string (backlog #1104). It is
 *   covered by the MAC, so it cannot be extended without the secret.
 *   An envelope without it never expires, exactly as before; an
 *   expired envelope is rejected at restore, before any snapshot
 *   parsing, when `now` is past `expiresAt` (restoring at exactly
 *   `expiresAt` still succeeds).
 * - `mac`: lowercase hex HMAC-SHA256 over the canonical JSON of
 *   `snapshot` (object keys sorted recursively, array order
 *   preserved) under the caller's secret — or, when `expiresAt` is
 *   present, over the canonical JSON of `{ expiresAt, snapshot }`,
 *   so the expiry timestamp is inside the MAC coverage. Envelopes
 *   without `expiresAt` MAC exactly as before, so envelopes exported
 *   before this field existed still verify.
 *
 * The envelope carries no secret: the secret is caller configuration,
 * never persisted in the envelope, and the same secret must be
 * supplied at restore time. An envelope with any other field is
 * rejected, so a caller cannot smuggle extra data (including a
 * secret) past restore. The MAC is integrity protection only — it
 * proves the snapshot was not rewritten by anyone without the
 * secret — not confidentiality: the public keys inside are public,
 * but an `oct` entry inside is a shared secret, and the envelope
 * itself is plain JSON, so anyone who can read it learns that
 * secret. A caller that needs the snapshot kept private must
 * encrypt it separately; this envelope does not.
 */
export interface JwksSignedSnapshotEnvelope {
  v: 1;
  snapshot: JwksKeyStoreSnapshot;
  expiresAt?: string;
  mac: string;
}

/**
 * Options for {@link JwksKeyStore.exportSignedSnapshot} (backlog
 * #1104): an optional expiry for the envelope. Exactly one of
 * `expiresAt` / `maxAgeMs` may be set; `now` is only used with
 * `maxAgeMs`. The resolved timestamp is written into the envelope
 * and covered by its MAC, so it cannot be extended without the
 * secret. An envelope exported with neither option never expires.
 */
export interface JwksSignedSnapshotExportOptions {
  /**
   * Absolute expiry for the envelope, a canonical ISO-8601 UTC
   * timestamp string (`new Date(ms).toISOString()` form — exactly
   * what `Date.parse` round-trips). Mutually exclusive with
   * `maxAgeMs`.
   */
  expiresAt?: string;
  /**
   * Relative expiry in milliseconds from `now` (below): the
   * envelope's `expiresAt` is set to
   * `new Date(now + maxAgeMs).toISOString()`. Mutually exclusive
   * with `expiresAt`. Must be a positive finite number.
   */
  maxAgeMs?: number;
  /**
   * Clock override (milliseconds since the epoch) used only with
   * `maxAgeMs` to compute `expiresAt`; defaults to `Date.now()`.
   * Inject a fixed time for deterministic tests. Supplying it
   * without `maxAgeMs` is a configuration error — there is nothing
   * for it to compute.
   */
  now?: number;
}

/**
 * Options for {@link JwksKeyStore.restoreSignedSnapshot} (backlog
 * #1104): an injectable clock for the envelope expiry check.
 * `now` returns unix seconds — the same convention as
 * `JwksKeyStoreOptions.now` — and defaults to the store's own
 * clock, so a store built with an injected clock checks expiry
 * against that clock unless the caller overrides it here.
 */
export interface JwksSignedSnapshotRestoreOptions {
  now?: () => number;
}

/**
 * Options for {@link JwksKeyStore.fromSignedSnapshot} (backlog
 * #1661): the new store's configuration
 * ({@link JwksKeyStoreOptions} — `fetchImpl`/`ttlSec`/
 * `maxStaleSec`/`now`/…) merged with the signed-restore options
 * ({@link JwksSignedSnapshotRestoreOptions}). The two shapes share
 * the one `now` clock (unix seconds, identical signature), so a
 * single injected clock both judges the envelope's `expiresAt` at
 * restore and runs the returned store afterwards — there is no
 * second clock to keep in sync.
 */
export type JwksFromSignedSnapshotOptions = JwksKeyStoreOptions &
  JwksSignedSnapshotRestoreOptions;

/**
 * Canonical JSON for snapshot MACing: object keys sorted
 * recursively (so a JSON round-trip that reorders keys still
 * verifies), array order preserved (reordering keys would change
 * which kid wins a duplicate, so it must change the MAC), and
 * primitives via `JSON.stringify`. A non-JSON value (notably
 * `undefined`, which `JSON.stringify` would silently drop) throws
 * instead of being silently normalized — a MAC computed over a
 * silently altered document would be worse than no MAC.
 */
function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isFinite(value))
      throw new Error(
        "JwksKeyStore: cannot canonicalize a non-finite number for snapshot signing",
      );
    return JSON.stringify(value);
  }
  if (typeof value === "string" || typeof value === "boolean")
    return JSON.stringify(value);
  if (Array.isArray(value))
    return `[${value.map((entry) => canonicalJson(entry)).join(",")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    return `{${keys
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
      .join(",")}}`;
  }
  throw new Error(
    `JwksKeyStore: cannot canonicalize a non-JSON value of type ${typeof value} for snapshot signing`,
  );
}

/**
 * Validate a signed-snapshot secret and return its bytes. A secret
 * is a non-empty string (UTF-8) or a non-empty `Buffer` — the same
 * input shapes as `keys.secretKey`, but deliberately without that
 * helper's 32-byte floor: this MAC is integrity protection for
 * public keys, and the backlog contract for this helper rejects
 * only an empty secret, so a shorter caller secret is the caller's
 * risk to take (use a long random secret; the envelope never
 * records how long it was). An empty or wrongly typed secret is a
 * caller-configuration error, thrown before any store state is
 * touched.
 */
function signedSnapshotSecretBytes(secret: unknown): Buffer {
  if (typeof secret === "string") {
    if (secret.length === 0)
      throw new Error(
        "JwksKeyStore: signed snapshot secret must not be empty",
      );
    return Buffer.from(secret, "utf8");
  }
  if (Buffer.isBuffer(secret)) {
    if (secret.length === 0)
      throw new Error(
        "JwksKeyStore: signed snapshot secret must not be empty",
      );
    return secret;
  }
  throw new Error(
    `JwksKeyStore: signed snapshot secret must be a non-empty string or Buffer, got ${typeof secret}`,
  );
}

/** HMAC-SHA256 (hex) over the canonical JSON of a snapshot — or,
 * when `expiresAt` is present, over the canonical JSON of
 * `{ expiresAt, snapshot }`, so the expiry timestamp is inside the
 * MAC coverage and cannot be extended without the secret. Envelopes
 * without `expiresAt` MAC exactly as before, so envelopes exported
 * before this field existed still verify. */
function computeSnapshotMac(
  snapshot: JwksKeyStoreSnapshot,
  secretBytes: Buffer,
  expiresAt?: string,
): string {
  const macInput =
    expiresAt === undefined ? snapshot : { expiresAt, snapshot };
  return createHmac("sha256", secretBytes)
    .update(canonicalJson(macInput), "utf8")
    .digest("hex");
}

/**
 * Canonical ISO-8601 UTC timestamp check: the string must parse
 * and re-render to itself via `toISOString()` — the same
 * round-trip rule the sibling escrow/dataquest snapshot envelopes
 * use (backlog #1103/#1076). A non-UTC offset form, a missing
 * millisecond part, or any unparseable text fails.
 */
function isCanonicalIsoTimestamp(s: unknown): boolean {
  if (typeof s !== "string") return false;
  const ms = Date.parse(s);
  return !Number.isNaN(ms) && new Date(ms).toISOString() === s;
}

/**
 * Resolve the `expiresAt` for a signed snapshot export from
 * `JwksSignedSnapshotExportOptions` (backlog #1104): `expiresAt`
 * must already be a canonical ISO-8601 UTC string, `maxAgeMs`
 * must be a positive finite number and is resolved against `now`
 * (default `Date.now()`), the two are mutually exclusive, and
 * `now` without `maxAgeMs` is a configuration error. Returns
 * `undefined` when the caller set neither (no expiry).
 */
function resolveSignedSnapshotExpiresAt(
  opts: JwksSignedSnapshotExportOptions | undefined,
): string | undefined {
  if (opts === undefined) return undefined;
  if (typeof opts !== "object" || opts === null || Array.isArray(opts))
    throw new Error(
      "JwksKeyStore: exportSignedSnapshot options must be an object",
    );
  const { expiresAt, maxAgeMs, now } = opts;
  if (expiresAt !== undefined && maxAgeMs !== undefined)
    throw new Error(
      "JwksKeyStore: exportSignedSnapshot options must not combine expiresAt and maxAgeMs",
    );
  if (now !== undefined && maxAgeMs === undefined)
    throw new Error(
      "JwksKeyStore: exportSignedSnapshot option now is only used with maxAgeMs",
    );
  if (
    now !== undefined &&
    (typeof now !== "number" || !Number.isFinite(now))
  )
    throw new Error(
      "JwksKeyStore: exportSignedSnapshot option now must be a finite number of milliseconds since the epoch",
    );
  if (expiresAt !== undefined) {
    if (!isCanonicalIsoTimestamp(expiresAt))
      throw new Error(
        "JwksKeyStore: exportSignedSnapshot option expiresAt must be a canonical ISO-8601 UTC timestamp string",
      );
    return expiresAt;
  }
  if (maxAgeMs !== undefined) {
    if (
      typeof maxAgeMs !== "number" ||
      !Number.isFinite(maxAgeMs) ||
      maxAgeMs <= 0
    )
      throw new Error(
        "JwksKeyStore: exportSignedSnapshot option maxAgeMs must be a positive finite number",
      );
    return new Date((now ?? Date.now()) + maxAgeMs).toISOString();
  }
  return undefined;
}

/**
 * Read and validate an envelope's `expiresAt` field (backlog
 * #1104): absent means no expiry; present must be a canonical
 * ISO-8601 UTC timestamp string, anything else fails the envelope
 * before the MAC is even computed. Reports through `fail`.
 */
function signedSnapshotExpiresAt(
  record: Record<string, unknown>,
  fail: (detail: string) => never,
): string | undefined {
  const raw: unknown = record.expiresAt;
  if (raw === undefined) return undefined;
  if (typeof raw !== "string" || !isCanonicalIsoTimestamp(raw))
    fail("expiresAt must be a canonical ISO-8601 UTC timestamp string");
  return raw;
}

/**
 * Resolve the clock (unix seconds) for a signed snapshot expiry
 * check from a restore options object's `now` clock function, or
 * the store's own clock when no override is given. A non-function
 * clock, or one that does not return a finite number, fails with a
 * configuration error before any snapshot parsing.
 */
function signedSnapshotRestoreNowSec(
  nowOpt: (() => number) | undefined,
  fallback: () => number,
): number {
  if (nowOpt === undefined) return fallback();
  if (typeof nowOpt !== "function")
    throw new Error(
      "JwksKeyStore: invalid signed snapshot envelope: restore option now must be a function",
    );
  const now = nowOpt();
  if (typeof now !== "number" || !Number.isFinite(now))
    throw new Error(
      "JwksKeyStore: invalid signed snapshot envelope: restore option now must return a finite number of unix seconds",
    );
  return now;
}

/**
 * Fail-closed expiry check for a signed snapshot envelope (backlog
 * #1104), run after the MAC verifies and before any snapshot
 * parsing: an envelope is expired only when
 * `nowSec * 1000 > Date.parse(expiresAt)` — restoring at exactly
 * `expiresAt` still succeeds, the same inclusive boundary the
 * settlement webhook freshness window uses. The seconds clock
 * compares at one-second granularity.
 */
function assertSignedSnapshotNotExpired(
  expiresAt: string | undefined,
  nowSec: number,
): void {
  if (expiresAt !== undefined && nowSec * 1000 > Date.parse(expiresAt))
    throw new Error(
      `JwksKeyStore: signed snapshot envelope expired at ${expiresAt}`,
    );
}

/**
 * The default {@link JwksSetIntervalImpl}: the global `setInterval`,
 * wrapped so the store can cancel it (`clearInterval`) and detach it
 * from the event loop (`unref`) through the
 * {@link JwksAutoRefreshTimer} shape instead of holding the raw
 * `NodeJS.Timeout`.
 */
function defaultSetInterval(
  callback: () => void,
  ms: number,
): JwksAutoRefreshTimer {
  const timer = setInterval(callback, ms);
  return {
    unref: () => {
      timer.unref();
    },
    clear: () => {
      clearInterval(timer);
    },
  };
}

/**
 * Strictly validate untrusted snapshot data and import every key it
 * carries, returning the parsed freshness timestamp and key map.
 * Shared by the static and instance restore paths so both fail
 * identically. Throws a descriptive configuration `Error` on any
 * defect — restore is fail-closed, never partially applied.
 *
 * Deliberate semantic difference from `refresh()`: a JWKS entry
 * without a usable `kid` is *skipped* by `refresh()` (the document
 * may legitimately publish keys for other protocols), but a snapshot
 * entry without a `kid` is *fatal* here. A snapshot is this store's
 * own export format, so a kid-less entry means corrupt or tampered
 * data, not a foreign key — silently dropping it could retire a key
 * the operator believes is still being served.
 *
 * Also counts repeated `kid`s in the snapshot (see
 * {@link JwksKeyStoreStats}): the returned `duplicateKids` is the
 * number of repeats — the same `kid` twice counts 1 — and the later
 * entry still wins, exactly like `refresh()`. Callers add it to the
 * store's counter only after this function returns, so a snapshot
 * that fails validation never counts.
 */
function parseJwksSnapshot(snapshot: unknown): {
  fetchedAtSec: number;
  keysByKid: Map<string, KeyObject>;
  duplicateKids: number;
} {
  const fail = (detail: string): never => {
    throw new Error(`JwksKeyStore: invalid snapshot: ${detail}`);
  };
  if (typeof snapshot !== "object" || snapshot === null || Array.isArray(snapshot))
    fail("expected an object of the form { v: 1, fetchedAtSec, keys: [...] }");
  const record = snapshot as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (key !== "v" && key !== "fetchedAtSec" && key !== "keys")
      fail(`unknown field "${key}"`);
  }
  if (record["v"] !== 1)
    fail(
      `unsupported snapshot version ${JSON.stringify(record["v"]) ?? String(record["v"])} (expected 1)`,
    );
  const fetchedAtSec = record["fetchedAtSec"];
  if (
    typeof fetchedAtSec !== "number" ||
    !Number.isFinite(fetchedAtSec) ||
    fetchedAtSec < 0
  )
    fail("fetchedAtSec must be a finite non-negative number (unix seconds)");
  const rawKeysUnknown: unknown = record["keys"];
  if (!Array.isArray(rawKeysUnknown)) fail(`"keys" must be an array`);
  const rawKeys = rawKeysUnknown as unknown[];
  const keysByKid = new Map<string, KeyObject>();
  let duplicateKids = 0;
  for (let i = 0; i < rawKeys.length; i++) {
    const entry: unknown = rawKeys[i];
    if (typeof entry !== "object" || entry === null || Array.isArray(entry))
      fail(`keys[${i}] must be a JWK object`);
    const o = entry as Record<string, unknown>;
    const kid = o["kid"];
    if (typeof kid !== "string" || kid.length === 0)
      fail(
        `keys[${i}]: kid must be a non-empty string ` +
          `(snapshot restore is fail-closed: unlike refresh(), kid-less entries are not skipped)`,
      );
    let key: KeyObject;
    try {
      key = importJwkEntry(entry);
    } catch (err) {
      throw new Error(
        `JwksKeyStore: invalid snapshot: keys[${i}] for kid ${JSON.stringify(kid)}: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
    // Duplicate kids: the later entry wins, matching refresh().
    // A repeat is counted once per re-listing (the same kid twice
    // counts 1, three times counts 2); the count is returned, not
    // committed here, so a snapshot that fails below never counts.
    if (keysByKid.has(kid as string)) duplicateKids++;
    keysByKid.set(kid as string, key);
  }
  return { fetchedAtSec: fetchedAtSec as number, keysByKid, duplicateKids };
}

/**
 * Network key discovery for RFC 9421 verifiers: fetch a JWKS document
 * (RFC 7517) from an HTTPS endpoint, import every public key it
 * publishes, and resolve `keyid`s against the fetched snapshot.
 *
 * This is the layer that was missing between the JWK importers
 * (`importPublicKeyJwk` / `importPublicKeyJwkP256` /
 * `importPublicKeyJwkP384` / `importPublicKeyJwkP521` /
 * `importPublicKeyJwkRsa` / `importSymmetricKeyJwk` in `keys.ts`,
 * which convert one JWK each) and `VerifyOptions.keyResolver` (which maps a claimed `keyid` to a key,
 * synchronously, in-process). Gateways and webhook receivers publish
 * their signing keys as JWKS precisely so verifiers can pick up key
 * rotation without a redeploy; this store is that pick-up mechanism:
 *
 * ```ts
 * const store = new JwksKeyStore("https://gateway.example.com/.well-known/jwks.json");
 * await store.refresh(); // async fetch stays in the caller's layer
 * const result = verifyRequest(signed, { keyResolver: store.resolve });
 * ```
 *
 * Architecture notes (deliberate, mirroring `NonceStore`):
 *
 * - **Fetching is async, resolution is sync.** `verifyRequest` calls
 *   `keyResolver` synchronously, so the network fetch cannot live
 *   inside `resolve`. `refresh()` is the async half, called by the
 *   caller at startup and whenever `isStale()` says the snapshot is
 *   old — either by the caller's own loop (`refreshIfStale()` is the
 *   one-call form) or by the opt-in `startAutoRefresh()` timer,
 *   which `unref()`s its timer and never lets a failed tick throw.
 *   `resolve` is the sync half, deliberately an
 *   arrow-function property so `store.resolve` can be passed to
 *   `verifyRequest` / `memoizeKeyResolver` without `.bind(store)`.
 * - **A failed refresh never touches the old snapshot.** HTTP errors,
 *   non-JSON bodies, malformed JWKS documents, and entries the JWK
 *   importers reject (including any entry carrying private `"d"`
 *   material) all throw a descriptive configuration `Error` from
 *   `refresh()` and leave the previously fetched keys — and the
 *   freshness timestamp — exactly as they were. Verification therefore
 *   fails closed on *unknown* keyids (`resolve` → `undefined` →
 *   `KEY_RESOLUTION_FAILED`), never on a half-parsed key set.
 * - **Entries without a usable `kid` are skipped, not fatal.** A JWKS
 *   may publish keys for other protocols that carry no `kid`; they
 *   simply cannot be selected by `keyid`, so they are ignored while
 *   their well-formed siblings still import.
 * - **Entries not meant for signature verification are skipped, not
 *   fatal.** A JWKS entry whose `use` is present and is not `"sig"`
 *   (RFC 7517 §4.2 — e.g. `use: "enc"`), or whose `key_ops` is
 *   present and does not list `"verify"` (§4.3), is not a
 *   verification key and is ignored while its siblings still import.
 *   Entries declaring neither field are kept: both are optional in a
 *   JWKS document. Snapshot restore does not re-apply this filter —
 *   a snapshot is this store's own export format and carries no
 *   `use` / `key_ops`.
 * - **Supported key types** are exactly the ones the importers support:
 *   `kty: "OKP"` (ed25519), `kty: "EC"` with `crv: "P-256"`, `"P-384"`,
 *   or `"P-521"`, `kty: "RSA"`, and `kty: "oct"` (an HMAC shared
 *   secret — the secret-length floor is enforced at import, and the
 *   entry's `alg`, when present, must be `HS256` or `HS512`). Any
 *   other `kty` — or an `EC` entry with an unsupported or missing
 *   `crv` — makes `refresh()` throw: silently dropping a key the
 *   publisher expects verifiers to use would be a nastier surprise
 *   than a loud setup error.
 * - **A carried `alg` must agree with the key family.** When a JWKS
 *   entry declares `alg`, `refresh()` checks it against the family
 *   table (OKP → `EdDSA`; P-256 → `ES256`; P-384 → `ES384`;
 *   P-521 → `ES512`; RSA → `PS512` or `RS256`; `oct` → `HS256` or
 *   `HS512`) and throws on a mismatch or a non-string value, leaving
 *   the previous snapshot untouched. An entry with no `alg` is
 *   unchecked: the field is optional in JWKS, and the verify side
 *   keys off the signature-input `alg`, not the entry's. Snapshot
 *   restore does not re-check `alg` — a snapshot is this store's own
 *   export format and carries no `alg`.
 * - **A carried `exp` / `nbf` must be satisfied.** When a JWKS entry
 *   declares `exp` (RFC 7517 §4.6) or `nbf` (§4.7), `refresh()`
 *   checks it against the store's clock (`now`, unix seconds) and
 *   throws — leaving the previous snapshot untouched — when the key
 *   is expired (`now` at or past `exp`) or not yet valid (`now`
 *   before `nbf`), or when either value is not a finite number. An
 *   entry carrying neither field is unchecked: both are optional in
 *   JWKS. Snapshot restore does not re-check them — a snapshot is
 *   this store's own export format and carries no `exp` / `nbf`
 *   (the exporters re-export keys from the imported `KeyObject`,
 *   which holds no lifetime), so a restored key's lifetime was
 *   enforced at fetch time and is re-enforced by the next successful
 *   refresh; the README says so plainly.
 * - **Duplicate `kid`s** within one document: the later entry wins
 *   (ordinary dictionary semantics). The repeats are observable:
 *   `stats().duplicateKids` counts them (the same `kid` twice
 *   counts 1), so an operator can see when a publisher re-issued
 *   one `kid` for two key versions — the first key is silently
 *   retired, and rotation must give each version its own `kid`.
 * - **Refreshes are single-flight.** Concurrent `refresh()` calls —
 *   and stale `refreshIfStale()` calls — share one in-flight fetch
 *   and its single atomic snapshot replacement, so a burst of
 *   verifiers hitting a stale window together cannot thundering-herd
 *   the JWKS endpoint. A settled refresh is never reused: the next
 *   call fetches again, and a failure is never cached.
 * - **A fetched `Cache-Control: max-age` can only shorten the
 *   snapshot TTL, never lengthen it.** After a successful
 *   `refresh()`, the effective TTL is `min(ttlSec, max-age)` (see
 *   {@link JwksKeyStore.effectiveTtlSec}): a publisher declaring
 *   `max-age=60` retires its keys after 60 seconds instead of the
 *   configured 300, while a publisher declaring `max-age=3600` is
 *   still re-fetched every 300 seconds. A missing or malformed
 *   `max-age` leaves `ttlSec` in force, and a failed refresh never
 *   moves the effective TTL — the previous snapshot keeps its own.
 *   Restored snapshots carry no cache headers (the snapshot format
 *   is this store's own), so they always use `ttlSec`. `Expires`
 *   is not consulted — only `max-age` — and the README says so
 *   plainly.
 * - **Conditional refresh (ETag / If-None-Match).** After a
 *   successful `refresh()` whose response carried an `ETag`, the
 *   store remembers that validator and sends it as `If-None-Match`
 *   on the next fetch (RFC 9110 §13.1.2). A publisher that supports
 *   conditional requests answers `304 Not Modified` when the key
 *   set is unchanged: the 304 is a success, not an error and never
 *   a retry — the body is not read, the snapshot is kept exactly as
 *   it was, and only `lastRefreshedAt` advances to the fetch time,
 *   so the unchanged keys stay fresh without a re-download. A 200
 *   replaces the snapshot as usual and updates the remembered
 *   `ETag` from its own response; a 200 without an `ETag` clears
 *   the remembered one, so the next fetch is unconditional again.
 *   `clear()` and both snapshot restores also clear the remembered
 *   `ETag` — a restored snapshot was never fetched with a
 *   validator, so the next fetch after a restore is unconditional.
 *   `stats()` counts the conditional path (`conditionalRefreshes`,
 *   `notModified`).
 * - **Opt-in staleness cutoff (`maxStaleSec`).** By default
 *   `isStale()` is advisory only and `resolve` keeps serving a
 *   stale snapshot — a JWKS outage degrades to staleness, never to
 *   a verification outage. A caller that would rather fail closed
 *   than trust keys past a bound can set `maxStaleSec`: once the
 *   snapshot is strictly older than that many seconds, `resolve`
 *   returns `undefined` for every `keyid` (counted in `stats()` as
 *   `staleResolutions` as well as a `miss`), and `verifyRequest`
 *   fails closed as `KEY_RESOLUTION_FAILED`. The cutoff never
 *   triggers a refresh — `refreshIfStale()` and `startAutoRefresh()`
 *   keep their own TTL schedule — and a restored snapshot is judged
 *   from its `fetchedAtSec`, so a snapshot carried across a restart
 *   cannot outlive the bound either. Unset, the behavior is exactly
 *   as before.
 * - **Observable via `stats()`.** Successful/failed refreshes and
 *   `resolve()` hits/misses are counted for the store's lifetime (see
 *   {@link JwksKeyStoreStats} for the exact counting rules, including
 *   the single-flight rule that merged calls count once), so an
 *   operator can tell whether rotation is taking effect and whether
 *   misses look like misconfiguration or retired keys. Retry
 *   attempts inside one `refresh()` do not multiply the counters.
 * - **Cached keys can be retired immediately with `clear()`.**
 *   Rotation works by re-fetching, and a *failed* refresh deliberately
 *   keeps the old snapshot — so when an endpoint stops being trusted
 *   (or a key is known compromised), the only local way to stop
 *   serving the cached keys at once is `clear()`: it drops the
 *   snapshot and the freshness timestamp and resets the `stats()`
 *   counters, exactly like `ReplayCache.clear()`. `refresh()` after a
 *   `clear()` re-fetches from the same endpoint, and a snapshot can
 *   still be restored into the cleared store. One limit: `clear()`
 *   does not cancel a refresh already in flight — that fetch still
 *   installs its snapshot when it settles (see `clear()` itself).
 * - **Opt-in fetch retries.** With `fetchRetries` set, a `refresh()`
 *   re-attempts transient failures (network errors, HTTP 5xx, and
 *   HTTP 429) after a pause, up to the configured retry count; a
 *   429 or 503 that carries a `Retry-After` header is waited out
 *   for the header's delay (capped at `fetchMaxRetryDelayMs`,
 *   default 60 seconds), otherwise the fixed `fetchBackoffMs`
 *   pause applies. Other 4xx responses, malformed documents, and
 *   fetch timeouts are terminal. The previous snapshot is
 *   untouched until an attempt fully succeeds, so retries can
 *   never install a partial key set.
 * - **Caller cancellation.** `refresh({ signal })` lets the caller
 *   cancel a refresh in progress (see {@link JwksKeyStore.refresh}):
 *   a signal already aborted when `refresh()` is called throws
 *   `JwksKeyStore: JWKS refresh aborted` at once — no fetch, no
 *   snapshot or freshness change, and no `stats()` change, since no
 *   refresh was attempted. An abort while the refresh is running
 *   aborts the default fetch through the same controller the
 *   `fetchTimeoutMs` deadline uses, interrupts a retry backoff
 *   wait at once, and starts no new attempt; the refresh throws
 *   the same aborted error, the previous snapshot and freshness
 *   timestamp stay untouched, and it counts once as a refresh
 *   failure. Two honest limits: a custom `fetchImpl` receives no
 *   signal, so an in-flight custom fetch runs to completion — the
 *   abort is honoured before the snapshot is swapped, never by
 *   interrupting the call — and a call that joins a refresh
 *   already in flight shares that refresh's outcome, so its own
 *   signal is ignored. `refreshIfStale()` takes the same options
 *   and passes the signal through, with one difference: a signal
 *   already aborted when `refreshIfStale()` is called returns
 *   `false` without fetching instead of throwing, since no refresh
 *   was attempted. `startAutoRefresh()` ticks still take no signal
 *   and never pass one through: the timer itself has none.
 *
 * Honest limits: trusting the endpoint is the caller's responsibility —
 * this store performs no TLS pinning, no response-signature check, and
 * no allow-listing beyond requiring an `http:`/`https:` URL; whatever
 * the endpoint serves becomes a verification key, so only point it at
 * origins you trust, over HTTPS. An `oct` entry raises the stakes
 * further: it is a shared secret, not a public key, so fetching it
 * hands the endpoint the power to make the verifier trust any
 * signature it chooses — and anyone who can read the response, or a
 * persisted snapshot containing it, learns the secret itself. Only
 * fetch `oct` keys from an endpoint you trust with the secret, over
 * HTTPS (`requireHttps: true` is the production posture), and store
 * a snapshot containing one like a secret. Rotation works by
 * re-fetching: a revoked key keeps verifying until the next
 * successful `refresh()` replaces the snapshot, bounded by how often
 * the caller refreshes (see `ttlSec` / `isStale()`) — or, with the
 * opt-in `maxStaleSec`, bounded by that hard cutoff instead, after
 * which `resolve` refuses the snapshot outright. The snapshot is
 * per-process and in-memory only; multiple verifier processes each
 * keep their own. A single process *can* carry its snapshot across
 * its own restart — `exportSnapshot()` before shutdown,
 * `JwksKeyStore.restore()` at startup — so a cold start during a
 * JWKS outage can still verify with the last fetched keys (staleness
 * still counted from the original fetch time; see
 * {@link JwksKeyStoreSnapshot}). This library never writes the
 * snapshot anywhere itself: persisting it is the caller's job, and
 * protecting its integrity is opt-in — the unsigned snapshot is
 * trusted configuration (see {@link JwksKeyStoreSnapshot}), while
 * `exportSignedSnapshot()` / `restoreSignedSnapshot()` wrap it in an
 * HMAC envelope that catches a rewritten snapshot at restore time.
 */
export class JwksKeyStore {
  private readonly url: string;
  private readonly fetchImpl: JwksFetchImpl;
  private readonly ttlSec: number;
  private readonly maxStaleSec: number | undefined;
  private readonly clock: () => number;
  /**
   * Whether the store uses the default fetch. The timeout — and a
   * caller signal passed to `refresh({ signal })` — only apply to
   * the default fetch (see `fetchTimeoutMs`): a custom `fetchImpl`
   * never receives an abort signal, so it is never wrapped in one;
   * on that path a caller signal only shortens the retry waits
   * between attempts, never the in-flight call itself (see
   * {@link JwksKeyStore.refresh}).
   */
  private readonly usingDefaultFetch: boolean;
  /** Opt-in fetch timeout in milliseconds, or undefined when unset. */
  private readonly fetchTimeoutMs?: number | undefined;
  /** Response body cap in bytes (default 1 MiB, see `maxBodyBytes`). */
  private readonly maxBodyBytes: number;
  /** Opt-in https-only enforcement, including the redirect check. */
  private readonly requireHttps: boolean;
  /** Opt-in fetch retry count (0 = single attempt, the default). */
  private readonly fetchRetries: number;
  /** Fixed delay in milliseconds between fetch retry attempts. */
  private readonly fetchBackoffMs: number;
  /** Cap in milliseconds on the delay honoured from `Retry-After`. */
  private readonly fetchMaxRetryDelayMs: number;
  /** Sleep implementation used between fetch retry attempts. */
  private readonly sleepImpl: JwksSleepImpl;
  /** kid -> imported public key, from the last successful refresh. */
  private keysByKid = new Map<string, KeyObject>();
  /** Unix seconds of the last successful refresh, or null if none. */
  private lastRefreshAtSec: number | null = null;
  /**
   * Effective TTL in seconds of the current snapshot — `min(ttlSec,
   * max-age)` from the last successful `refresh()` (see
   * {@link JwksKeyStore.effectiveTtlSec}), or `null` when no
   * snapshot is held (before the first refresh, after `clear()`)
   * or when the snapshot came from a restore (the snapshot format
   * carries no cache headers, so `ttlSec` applies). Only ever set
   * at the same atomic swap point as `lastRefreshAtSec`, so a
   * failed refresh can never move it.
   */
  private snapshotTtlSec: number | null = null;
  /**
   * The single in-flight refresh, if any (single-flight). Concurrent
   * `refresh()` / stale `refreshIfStale()` calls all await this same
   * promise instead of each fetching. Cleared as soon as the refresh
   * settles — success or failure — so a later call always starts a
   * fresh fetch (a failure is never cached).
   */
  private inFlightRefresh: Promise<void> | null = null;
  /**
   * The auto-refresh timer started by `startAutoRefresh()`, if any.
   * `null` when no auto-refresh is running (never started, stopped
   * via the returned `stop()`, or stopped by `clear()`). The store
   * owns exactly one at a time: starting a second one while one is
   * running throws instead of silently stacking timers.
   */
  private autoRefreshTimer: JwksAutoRefreshTimer | null = null;
  /** Successful actual fetches (single-flight merges count once). */
  private refreshCount = 0;
  /** Failed actual fetches (single-flight merges count once). */
  private refreshFailureCount = 0;
  /** `resolve()` calls that returned a key. */
  private hitCount = 0;
  /** `resolve()` calls that returned `undefined`. */
  private missCount = 0;
  /**
   * The `ETag` validator remembered from the last successful
   * `refresh()` whose response carried one, or `null` when no
   * validator is held (never fetched, the last 200 carried no
   * `ETag`, or after `clear()` / a snapshot restore). The next
   * `refresh()` sends it as `If-None-Match` (see `fetchOnce`).
   * Only ever set at the same atomic swap point as `keysByKid`,
   * so a failed refresh can never move it.
   */
  private rememberedEtag: string | null = null;
  /** Successful refreshes whose fetch carried `If-None-Match`. */
  private conditionalRefreshCount = 0;
  /** Successful refreshes answered `304 Not Modified`. */
  private notModifiedCount = 0;
  /**
   * Repeated `kid`s seen inside successfully installed documents
   * and restored snapshots (see {@link JwksKeyStoreStats}).
   */
  private duplicateKidCount = 0;

  private staleResolutionCount = 0;
  /**
   * Whether the fetch of the refresh currently running in
   * `fetchAndSwap` carried an `If-None-Match` header. Reset at the
   * start of each `fetchAndSwap` and read at its two success points
   * (304, swap) to count `conditionalRefreshes` once per
   * `refresh()` call, however many retry attempts it made.
   * Single-flight (`refresh()`) guarantees at most one
   * `fetchAndSwap` runs at a time, so an instance field is safe.
   */
  private sentConditionalRequest = false;

  constructor(url: string, opts: JwksKeyStoreOptions = {}) {
    if (typeof url !== "string" || url.length === 0)
      throw new Error(
        `JwksKeyStore: \`url\` must be a non-empty string, got ${String(url)}`,
      );
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw new Error(
        `JwksKeyStore: \`url\` is not a valid URL: ${JSON.stringify(url)}`,
      );
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:")
      throw new Error(
        `JwksKeyStore: \`url\` must use http: or https:, got ${JSON.stringify(parsed.protocol)}`,
      );
    const {
      fetchImpl,
      ttlSec = 300,
      maxStaleSec,
      now,
      fetchTimeoutMs,
      maxBodyBytes = 1_048_576,
      requireHttps,
      fetchRetries = 0,
      fetchBackoffMs = 1000,
      fetchMaxRetryDelayMs = 60_000,
      sleepImpl,
    } = opts;
    if (requireHttps !== undefined && typeof requireHttps !== "boolean")
      throw new Error(
        `JwksKeyStore: \`requireHttps\` must be a boolean, got ${String(requireHttps)}`,
      );
    if (requireHttps === true && parsed.protocol !== "https:")
      throw new Error(
        `JwksKeyStore: \`requireHttps\` requires https: for the JWKS endpoint, got ${JSON.stringify(parsed.protocol)}`,
      );
    if (fetchImpl !== undefined && typeof fetchImpl !== "function")
      throw new Error("JwksKeyStore: `fetchImpl` must be a function");
    if (typeof ttlSec !== "number" || !Number.isFinite(ttlSec) || ttlSec <= 0)
      throw new Error(
        `JwksKeyStore: \`ttlSec\` must be a finite number > 0, got ${String(ttlSec)}`,
      );
    if (
      maxStaleSec !== undefined &&
      (typeof maxStaleSec !== "number" ||
        !Number.isFinite(maxStaleSec) ||
        maxStaleSec <= 0)
    )
      throw new Error(
        `JwksKeyStore: \`maxStaleSec\` must be a finite number > 0, got ${String(maxStaleSec)}`,
      );
    if (now !== undefined && typeof now !== "function")
      throw new Error(
        "JwksKeyStore: `now` must be a function returning unix seconds",
      );
    if (
      fetchTimeoutMs !== undefined &&
      (typeof fetchTimeoutMs !== "number" ||
        !Number.isInteger(fetchTimeoutMs) ||
        fetchTimeoutMs <= 0)
    )
      throw new Error(
        `JwksKeyStore: \`fetchTimeoutMs\` must be a positive integer (milliseconds), got ${String(fetchTimeoutMs)}`,
      );
    if (
      typeof maxBodyBytes !== "number" ||
      !Number.isInteger(maxBodyBytes) ||
      maxBodyBytes <= 0
    )
      throw new Error(
        `JwksKeyStore: \`maxBodyBytes\` must be a positive integer (bytes), got ${String(maxBodyBytes)}`,
      );
    if (
      typeof fetchRetries !== "number" ||
      !Number.isInteger(fetchRetries) ||
      fetchRetries < 0
    )
      throw new Error(
        `JwksKeyStore: \`fetchRetries\` must be a non-negative integer, got ${String(fetchRetries)}`,
      );
    if (
      typeof fetchBackoffMs !== "number" ||
      !Number.isFinite(fetchBackoffMs) ||
      fetchBackoffMs < 0
    )
      throw new Error(
        `JwksKeyStore: \`fetchBackoffMs\` must be a finite number >= 0 (milliseconds), got ${String(fetchBackoffMs)}`,
      );
    if (
      typeof fetchMaxRetryDelayMs !== "number" ||
      !Number.isFinite(fetchMaxRetryDelayMs) ||
      fetchMaxRetryDelayMs < 0
    )
      throw new Error(
        `JwksKeyStore: \`fetchMaxRetryDelayMs\` must be a finite number >= 0 (milliseconds), got ${String(fetchMaxRetryDelayMs)}`,
      );
    if (sleepImpl !== undefined && typeof sleepImpl !== "function")
      throw new Error("JwksKeyStore: `sleepImpl` must be a function");
    this.url = url;
    this.requireHttps = requireHttps === true;
    this.usingDefaultFetch = fetchImpl === undefined;
    this.fetchImpl =
      fetchImpl ??
      ((u: string, init?: JwksFetchInit) => globalThis.fetch(u, init));
    this.fetchTimeoutMs = fetchTimeoutMs;
    this.maxBodyBytes = maxBodyBytes;
    this.fetchRetries = fetchRetries;
    this.fetchBackoffMs = fetchBackoffMs;
    this.fetchMaxRetryDelayMs = fetchMaxRetryDelayMs;
    this.sleepImpl =
      sleepImpl ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
    this.ttlSec = ttlSec;
    this.maxStaleSec = maxStaleSec;
    this.clock = now ?? (() => Math.floor(Date.now() / 1000));
  }

  /** The JWKS endpoint URL this store fetches from. */
  get endpoint(): string {
    return this.url;
  }

  /** Number of keys in the current snapshot (0 before any refresh). */
  get size(): number {
    return this.keysByKid.size;
  }

  /**
   * Unix seconds of the last successful `refresh()`, or `null` when no
   * refresh has succeeded yet. A failed refresh never moves this.
   */
  get lastRefreshedAt(): number | null {
    return this.lastRefreshAtSec;
  }

  /**
   * The TTL in seconds the current snapshot is actually fresh for:
   * `min(ttlSec, max-age)` from the last successful `refresh()`
   * when the fetched response carried a parseable `Cache-Control:
   * max-age`, otherwise the configured `ttlSec`. Before any
   * refresh, after `clear()`, and for a snapshot installed by
   * `restoreSnapshot()` / `restoreSignedSnapshot()` / `JwksKeyStore.
   * restore()` (the snapshot format carries no cache headers) this
   * is exactly `ttlSec`. A failed refresh never moves it, and a
   * later successful refresh re-derives it from that response's own
   * header, so the effective TTL always describes the snapshot
   * currently held — never a stale or a failed fetch.
   */
  get effectiveTtlSec(): number {
    return this.snapshotTtlSec ?? this.ttlSec;
  }

  /**
   * Resolve the current time (unix seconds) from the injected clock:
   * the value must be a finite number. A `NaN` reading would make
   * `isStale()`'s `clock() - lastRefreshAtSec >= ttlSec` comparison
   * false forever — `refreshIfStale()` would never re-fetch and a
   * rotated or revoked kid would be trusted indefinitely — a `NaN`
   * stored as `lastRefreshAtSec` would do the same, and a `NaN`
   * retry delay would collapse the `Retry-After` backoff to an
   * immediate retry. A bad value throws a configuration `Error`
   * before any store state is read or changed (backlog #1291), so a
   * failed call leaves no residue: no `NaN` timestamp is ever
   * stored and the counters are untouched. Every `this.clock()`
   * read in this class goes through this helper — `isStale()`, both
   * `lastRefreshAtSec` assignments in `fetchAndSwap()`, the
   * `Retry-After` date branch, and the signed-snapshot restore
   * fallback (whose explicit `now` override is already validated by
   * `signedSnapshotRestoreNowSec`).
   */
  private readClock(): number {
    const t = this.clock();
    if (typeof t !== "number" || !Number.isFinite(t))
      throw new Error(
        `JwksKeyStore: clock must return a finite number of seconds since the epoch, got ${typeof t === "number" ? String(t) : typeof t}`,
      );
    return t;
  }

  /**
   * Whether the snapshot should be re-fetched: `true` when no refresh
   * has succeeded yet, or when the last successful refresh is at least
   * the effective TTL (see {@link JwksKeyStore.effectiveTtlSec}) old
   * by the store's clock. Advisory only — see the class
   * documentation for why `resolve` keeps serving a stale snapshot.
   *
   * A clock that does not return a finite number throws a
   * configuration `Error` (see {@link JwksKeyStore.readClock}) rather
   * than reporting the snapshot fresh forever (backlog #1291).
   * Before the first successful refresh no clock read happens: the
   * snapshot is trivially stale.
   */
  isStale(): boolean {
    if (this.lastRefreshAtSec === null) return true;
    return this.readClock() - this.lastRefreshAtSec >= this.effectiveTtlSec;
  }

  /**
   * Point-in-time observability snapshot `{ refreshes, refreshFailures,
   * hits, misses, conditionalRefreshes, notModified, duplicateKids,
   * staleResolutions }` (see
   * {@link JwksKeyStoreStats} for the exact counting rules). The
   * returned object is a fresh copy — mutating it does not affect
   * the store's counters.
   */
  stats(): JwksKeyStoreStats {
    return {
      refreshes: this.refreshCount,
      refreshFailures: this.refreshFailureCount,
      hits: this.hitCount,
      misses: this.missCount,
      conditionalRefreshes: this.conditionalRefreshCount,
      notModified: this.notModifiedCount,
      duplicateKids: this.duplicateKidCount,
      staleResolutions: this.staleResolutionCount,
    };
  }

  /**
   * The key ids (`kid`) of the keys in the current snapshot, in
   * snapshot order (the order the JWKS document listed them, or the
   * order a restored snapshot carried them). An empty array before
   * the first successful refresh and after `clear()`. The returned
   * array is a fresh copy — mutating it does not affect the store —
   * and it is deduplicated by construction: the snapshot holds one
   * key per kid (a JWKS document listing the same kid twice keeps
   * the last entry, at its first position).
   *
   * The intended use is key-rotation audit: a caller can check
   * whether a retired kid has actually left the cache, or whether
   * a newly published kid has been fetched yet, without probing
   * `resolve()` kid by kid. It pairs with `size` (which only
   * counts) and `stats()` (which only counts resolutions): neither
   * can name the keys the store is currently serving.
   */
  keyIds(): string[] {
    return [...this.keysByKid.keys()];
  }

  /**
   * Discard the cached key snapshot and reset the observability
   * counters — the `ReplayCache.clear()` semantics, applied to this
   * store. After `clear()`, `size` is 0, `lastRefreshedAt` is `null`,
   * `isStale()` is `true`, and `resolve` returns `undefined` for
   * every keyid (counted as a miss, like any unknown keyid) until
   * the next successful `refresh()` or a `restoreSnapshot()` /
   * `restoreSignedSnapshot()` installs keys again. `exportSnapshot()`
   * after a `clear()` throws exactly like on a store that never
   * refreshed: there is no fetched snapshot to export.
   *
   * The intended use is key distrust / rotation response: when an
   * endpoint stops being trusted (or a key is known compromised),
   * `clear()` immediately stops the store serving the cached keys
   * instead of waiting for the TTL to expire or for a refresh to
   * succeed — a failed refresh deliberately keeps the old snapshot,
   * so `clear()` is the only way to retire keys locally without a
   * successful re-fetch. The endpoint, `fetchImpl`, TTL and clock
   * are unchanged, so `refresh()` after a `clear()` re-fetches from
   * the same endpoint.
   *
   * One honest limit: `clear()` does not cancel a refresh that is
   * already in flight — the single-flight fetch keeps its contract
   * and installs its snapshot when it settles (see
   * {@link JwksKeyStore.refresh}). To retire keys while a refresh is
   * in flight, `clear()` again after that refresh settles.
   *
   * `clear()` also stops an auto-refresh started by
   * {@link JwksKeyStore.startAutoRefresh}: a cleared store stops
   * re-fetching as well as stops serving keys.
   */
  clear(): void {
    this.stopAutoRefreshTimer();
    this.keysByKid = new Map<string, KeyObject>();
    this.lastRefreshAtSec = null;
    this.snapshotTtlSec = null;
    // A cleared store holds no snapshot, so the validator for it
    // goes too: the next refresh after a clear() is unconditional.
    this.rememberedEtag = null;
    this.refreshCount = 0;
    this.refreshFailureCount = 0;
    this.hitCount = 0;
    this.missCount = 0;
    this.conditionalRefreshCount = 0;
    this.notModifiedCount = 0;
    this.duplicateKidCount = 0;
    this.staleResolutionCount = 0;
  }

  /**
   * Stop the auto-refresh timer started by
   * {@link JwksKeyStore.startAutoRefresh}, if one is running. Safe
   * to call when none is running, and safe to call more than once:
   * the second call is a no-op. Called by `clear()` as well, so a
   * cleared store never keeps re-fetching. An in-flight refresh
   * started by an earlier tick is not cancelled — it keeps its
   * single-flight contract and installs its snapshot when it
   * settles (see the same limit on `clear()`); only future ticks
   * stop.
   */
  private stopAutoRefreshTimer(): void {
    const timer = this.autoRefreshTimer;
    if (timer === null) return;
    this.autoRefreshTimer = null;
    timer.clear();
  }

  /**
   * Start opt-in automatic refresh: every `intervalMs` milliseconds
   * the store calls `refreshIfStale()`, so a long-lived gateway
   * verifier picks up key rotation without the caller writing its
   * own polling loop — the two mistakes that loop invites (a timer
   * left referenced so the process never exits, and an unhandled
   * refresh rejection crashing the process) are handled here
   * instead: the timer is `unref()`d when the environment supports
   * it, and a failed tick never throws.
   *
   * `intervalMs` must be a finite number > 0 (an illegal value is a
   * fail-fast configuration error, before any timer is created).
   * Each tick is a `refreshIfStale()` call, so a fresh snapshot
   * costs no fetch and no `stats()` change; a stale snapshot
   * re-fetches with all of `refresh()`'s atomic semantics, and an
   * auto-refresh fetch counts in `stats()` exactly like a manual
   * one (see {@link JwksKeyStoreStats}). Ticks carry no
   * cancellation signal: the timer itself has none, and a caller
   * that needs to cancel a refresh calls `refresh({ signal })` or
   * `refreshIfStale({ signal })` directly (see
   * {@link JwksKeyStore.refresh}).
   *
   * On a tick failure the error is passed to `opts.onError` when
   * one is given, and silently swallowed otherwise — the timer
   * keeps running and the next tick retries as usual, so a JWKS
   * outage degrades to staleness instead of crashing the process.
   * If `onError` itself throws, that throw is swallowed too: the
   * timer's contract is that it never raises an uncaught exception.
   * For testability, `opts.setIntervalImpl` replaces the global
   * `setInterval` (see {@link JwksSetIntervalImpl}).
   *
   * Returns `stop()`: call it to stop the timer. `stop()` is
   * idempotent — calling it twice (or after `clear()`, which also
   * stops the timer) is safe, and it never clears a timer started
   * by a later `startAutoRefresh()` call. Starting a second
   * auto-refresh while one is already running throws a
   * configuration error: stop the first one (or `clear()` the
   * store) before starting another.
   *
   * The returned `stop()` only cancels future ticks. A refresh
   * already in flight when `stop()` runs keeps its contract and
   * installs its snapshot when it settles.
   */
  startAutoRefresh(
    intervalMs: number,
    opts: JwksAutoRefreshOptions = {},
  ): () => void {
    if (
      typeof intervalMs !== "number" ||
      !Number.isFinite(intervalMs) ||
      intervalMs <= 0
    )
      throw new Error(
        `JwksKeyStore: \`intervalMs\` must be a finite number > 0, got ${String(intervalMs)}`,
      );
    const { onError, setIntervalImpl } = opts;
    if (onError !== undefined && typeof onError !== "function")
      throw new Error("JwksKeyStore: `onError` must be a function");
    if (setIntervalImpl !== undefined && typeof setIntervalImpl !== "function")
      throw new Error(
        "JwksKeyStore: `setIntervalImpl` must be a function",
      );
    if (this.autoRefreshTimer !== null)
      throw new Error(
        "JwksKeyStore: auto-refresh is already running " +
          "(call the stop() returned by startAutoRefresh() or clear() first)",
      );
    const tick = (): void => {
      this.refreshIfStale().catch((err: unknown) => {
        const error =
          err instanceof Error ? err : new Error(String(err));
        if (onError === undefined) return;
        try {
          onError(error);
        } catch {
          // A throwing onError must not become an uncaught
          // exception in the timer callback: swallow it, like a
          // refresh failure without onError.
        }
      });
    };
    const createTimer = setIntervalImpl ?? defaultSetInterval;
    const timer = createTimer(tick, intervalMs);
    if (typeof timer.unref === "function") timer.unref();
    this.autoRefreshTimer = timer;
    return () => {
      // Only this timer may be cleared here: if clear() already
      // stopped it (or it was never started), this is a no-op, and
      // a timer from a later startAutoRefresh() is never touched.
      if (this.autoRefreshTimer !== timer) return;
      this.autoRefreshTimer = null;
      timer.clear();
    };
  }

  /**
   * Refresh only when the snapshot is stale: the convenience form of
   * the caller's `if (store.isStale()) await store.refresh()` loop.
   * Takes the same options as {@link JwksKeyStore.refresh} and passes
   * the caller signal through, so a manual polling loop can be
   * cancelled the same way a direct `refresh()` can (see
   * {@link JwksKeyStore.refresh}).
   *
   * Returns `false` — and never calls the configured `fetchImpl` —
   * when {@link JwksKeyStore.isStale} reports the snapshot fresh, or
   * when the caller signal is already aborted when the call starts
   * (no refresh was attempted, so `stats()` does not move — unlike
   * `refresh()`, which throws on a pre-aborted signal, this method
   * returns: a cancelled caller asked for no refresh, and `false`
   * reports that none happened). Returns `true` after delegating to
   * {@link JwksKeyStore.refresh} when the snapshot is stale
   * (including when no refresh has ever succeeded), inheriting all
   * of `refresh()`'s atomic semantics: on failure this method throws
   * the same descriptive `Error` and the previous snapshot and
   * freshness timestamp are left untouched, so the store remains
   * stale and a later call will retry. A signal that fires while
   * the delegated refresh is running aborts it exactly like a
   * direct `refresh({ signal })` — the aborted error is thrown and
   * it counts once as a refresh failure.
   *
   * Concurrency: refreshes are single-flight — overlapping calls
   * that observe a stale snapshot share the one in-flight fetch (see
   * {@link JwksKeyStore.refresh}) instead of each fetching, and all
   * of them settle with that fetch's outcome; a call that joins a
   * refresh already in flight shares that refresh's outcome, so its
   * own signal is ignored, exactly as for `refresh()`.
   *
   * A non-object options value, or a `signal` that is not an
   * `AbortSignal`, is a configuration error thrown before any fetch
   * is attempted (see {@link JwksKeyStore.refresh}).
   */
  async refreshIfStale(opts?: JwksRefreshOptions): Promise<boolean> {
    const signal = refreshSignalOf(opts);
    // A signal already aborted when the call starts: no refresh was
    // attempted — return false instead of refresh()'s throw (see the
    // JSDoc above). The check runs before the staleness read, so a
    // cancelled call never fetches even on a stale snapshot.
    if (signal?.aborted) return false;
    if (!this.isStale()) return false;
    // Pass the signal through only when one was given: an explicit
    // `undefined` property is not assignable to `JwksRefreshOptions`
    // under `exactOptionalPropertyTypes`.
    await this.refresh(signal === undefined ? undefined : { signal });
    return true;
  }

  /**
   * Fetch the JWKS document and atomically replace the key snapshot.
   *
   * Single-flight: while one refresh is in flight, concurrent
   * `refresh()` calls (and stale `refreshIfStale()` calls, which
   * delegate here) do not fetch again — they all await the same
   * in-flight promise, share its one atomic snapshot replacement on
   * success, and receive the same error on failure. Only overlapping
   * calls are merged: once the in-flight refresh settles, the next
   * `refresh()` performs a real fetch again, so a failure is never
   * cached and can be retried immediately. While a refresh is in
   * flight, `resolve` keeps serving the previous complete snapshot.
   *
   * Throws a descriptive configuration `Error` — and leaves the
   * previous snapshot and freshness timestamp untouched — when the
   * fetch itself fails, the response is not `ok`, the body is not
   * JSON, the document is not a `{ keys: [...] }` object, or any
   * `kid`-carrying entry is rejected by the JWK importers (wrong shape,
   * unsupported `kty`, or private `"d"` material), declares an `alg`
   * that disagrees with its key family, or carries an `exp` / `nbf`
   * outside its lifetime (expired, or not yet valid, against the
   * store's clock), when the injected clock does
   * not return a finite number (see {@link JwksKeyStore.readClock}),
   * or — with `requireHttps: true` — when the response's final `url`
   * shows the fetch was redirected to plaintext `http:`. Entries with a
   * missing or empty `kid` — and entries that declare a non-signing
   * purpose (`use` / `key_ops`, see class documentation) — are
   * skipped.
   *
   * Caller cancellation: `refresh({ signal })` lets the caller stop
   * a refresh it started — on shutdown, or when the endpoint is
   * being replaced. A signal already aborted when the call starts
   * throws `JwksKeyStore: JWKS refresh aborted` at once: no fetch
   * is attempted (not even joining a refresh already in flight),
   * the snapshot and freshness timestamp are untouched, and the
   * `stats()` counters do not move — no refresh was attempted, so
   * there is no failed refresh to count. An abort while the
   * refresh is running cancels the default fetch through the same
   * `AbortController` the `fetchTimeoutMs` deadline uses (the
   * caller's abort wins over the deadline, so the error is the
   * aborted one, not the timeout one), interrupts a retry backoff
   * wait at once, and starts no new attempt; the refresh throws
   * the same aborted error, the previous snapshot and freshness
   * timestamp stay untouched, and it counts once as a refresh
   * failure. Two honest limits: a custom `fetchImpl` never
   * receives the signal, so an in-flight custom fetch runs to
   * completion — the abort is honoured before the snapshot is
   * swapped (and before a `304` advances freshness), never by
   * interrupting the call — and a call that joins a refresh
   * already in flight shares that refresh's outcome, so its own
   * signal is ignored: cancelling a shared fetch would cancel
   * another caller's refresh. `refreshIfStale()` takes the same
   * options and passes the signal through (see
   * {@link JwksKeyStore.refreshIfStale}), except that a signal
   * already aborted when `refreshIfStale()` is called returns
   * `false` without fetching instead of throwing.
   * `startAutoRefresh()` ticks take no signal and never pass one
   * through: the timer itself has none.
   */
  refresh(opts?: JwksRefreshOptions): Promise<void> {
    const signal = refreshSignalOf(opts);
    // Fail fast on a pre-aborted signal: no fetch, no joining a
    // shared in-flight refresh, no stats change (see above).
    throwIfRefreshAborted(signal);
    if (this.inFlightRefresh !== null) return this.inFlightRefresh;
    let flight: Promise<void>;
    flight = this.performRefresh(signal).finally(() => {
      if (this.inFlightRefresh === flight) this.inFlightRefresh = null;
    });
    this.inFlightRefresh = flight;
    return flight;
  }

  /**
   * The actual fetch-and-swap behind {@link JwksKeyStore.refresh},
   * with the {@link JwksKeyStoreStats} counting applied here — inside
   * the single-flight body — so a refresh shared by any number of
   * concurrent waiters counts exactly once, as a success or as a
   * failure.
   */
  private async performRefresh(signal?: AbortSignal): Promise<void> {
    try {
      await this.fetchAndSwap(signal);
      this.refreshCount++;
    } catch (err) {
      this.refreshFailureCount++;
      throw err;
    }
  }

  /**
   * Whether an error is a `fetchTimeoutMs` abort. Timeout aborts are
   * terminal for retries (see {@link JwksKeyStoreOptions.fetchRetries}),
   * so the retry loop needs to tell them apart from ordinary network
   * failures. The timeout error carries no distinct type — it is
   * matched by its pinned message (see `fetchWithTimeout`), which the
   * timeout tests nail down verbatim.
   */
  private isFetchTimeoutError(err: unknown): boolean {
    return (
      err instanceof Error &&
      err.message.startsWith("JwksKeyStore: JWKS fetch timed out after ")
    );
  }

  /**
   * A single fetch attempt: no retry, no status handling. When the
   * store holds a remembered `ETag` (see `rememberedEtag`) the
   * attempt carries `If-None-Match: <etag>` — as the second argument
   * of a custom `fetchImpl`, or as request headers of the default
   * fetch — so the endpoint can answer `304 Not Modified` instead
   * of re-serving an unchanged key set. With no remembered `ETag`
   * the call is exactly the old unconditional one: a custom
   * `fetchImpl` receives no second argument, so a legacy
   * single-argument implementation keeps working untouched.
   */
  private async fetchOnce(signal?: AbortSignal): Promise<JwksFetchResponse> {
    const headers =
      this.rememberedEtag !== null
        ? { "If-None-Match": this.rememberedEtag }
        : undefined;
    if (headers !== undefined) this.sentConditionalRequest = true;
    if (
      this.usingDefaultFetch &&
      (this.fetchTimeoutMs !== undefined || signal !== undefined)
    ) {
      return this.fetchWithTimeout(headers, signal);
    }
    try {
      return await this.fetchImpl(
        this.url,
        headers !== undefined ? { headers } : undefined,
      );
    } catch (err) {
      throw new Error(
        `JwksKeyStore: failed to fetch JWKS from ${this.url}: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
  }

  /**
   * Fetch with the opt-in retry policy: up to `fetchRetries + 1`
   * attempts in total, sleeping between attempts. Only network
   * errors, HTTP 5xx responses, and HTTP 429 are retried; every
   * other 4xx response, a malformed response shape, and a
   * `fetchTimeoutMs` abort are terminal on the first attempt that
   * sees them. The pause before a retry is the `Retry-After`
   * delay when a 429 or 503 response carries a usable one (see
   * {@link JwksKeyStore.retryAfterDelayMs}), otherwise the fixed
   * `fetchBackoffMs`. A `304 Not Modified` is a success, not an
   * error: it is returned untouched (never retried, never thrown),
   * and `fetchAndSwap` keeps the previous snapshot on it. A
   * response that is not `ok` but carries no `json()` method is
   * passed through untouched — `fetchAndSwap`'s shape check, not
   * this loop, owns that contract violation, so the error ordering
   * for malformed responses is unchanged.
   *
   * On exhaustion the last attempt's error is thrown unchanged, so
   * a caller that distinguishes "HTTP 500" from "network down" from
   * "timed out" keeps seeing exactly the error the final attempt
   * produced. The old snapshot and freshness timestamp are
   * untouched throughout — this method only ever returns a
   * response (or throws); swapping happens in `fetchAndSwap`.
   * `resolve()` keeps serving the old snapshot while a retry is
   * waiting: the sleep happens between attempts, never under a
   * lock, and no state changes until `fetchAndSwap` swaps.
   *
   * A caller signal (see {@link JwksKeyStore.refresh}) is honoured
   * at every pause: the loop checks it before each attempt, a
   * failure while it is fired throws the aborted error instead of
   * retrying, and the sleep between attempts is raced against it —
   * an abort during the wait rejects at once and no new attempt is
   * started. A custom `fetchImpl` in flight cannot be interrupted
   * (it never receives the signal), so an abort noticed only after
   * that call returns is reported here, at the catch, before any
   * retry is considered.
   */
  private async fetchWithRetries(
    signal?: AbortSignal,
  ): Promise<JwksFetchResponse> {
    const maxAttempts = this.fetchRetries + 1;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      throwIfRefreshAborted(signal);
      let res: JwksFetchResponse;
      try {
        res = await this.fetchOnce(signal);
      } catch (err) {
        // A caller abort beats the retry policy: no new attempt is
        // started, whatever the failure was.
        throwIfRefreshAborted(signal);
        if (this.isFetchTimeoutError(err) || attempt === maxAttempts - 1)
          throw err;
        await this.sleepWithSignal(this.fetchBackoffMs, signal);
        continue;
      }
      if (
        typeof res === "object" &&
        res !== null &&
        typeof res.json === "function" &&
        !res.ok
      ) {
        // 304 Not Modified: the endpoint confirms the snapshot the
        // store already holds is current. A success, not an error —
        // returned to fetchAndSwap, never retried, never thrown.
        if (typeof res.status === "number" && res.status === 304)
          return res;
        if (
          typeof res.status === "number" &&
          attempt < maxAttempts - 1 &&
          (res.status === 429 || res.status >= 500)
        ) {
          // 429 Too Many Requests is retryable — the only 4xx that
          // is: a rate-limited endpoint says "try again later", and
          // when it names the wait in `Retry-After` the store
          // honours it (capped at `fetchMaxRetryDelayMs`); a 503
          // honours the same header. Every other 4xx falls through
          // to the throw below: the request itself is wrong and
          // will not heal by re-fetching.
          const delayMs = this.retryAfterDelayMs(res) ?? this.fetchBackoffMs;
          await this.sleepWithSignal(delayMs, signal);
          continue;
        }
        throw new Error(
          `JwksKeyStore: JWKS fetch failed: HTTP ${String(res.status)} from ${this.url}`,
        );
      }
      return res;
    }
    // Unreachable: every iteration returns, throws, or continues to
    // the next attempt, and the last attempt always returns or throws.
    throw new Error("JwksKeyStore: unreachable fetch retry state");
  }

  /**
   * Sleep between fetch retry attempts, unless the caller cancelled
   * the refresh first: an abort during the wait rejects at once
   * with the refresh-aborted error instead of sleeping out the
   * backoff and starting a new attempt. Without a signal this is
   * exactly `sleepImpl`. The abort listener is removed once the
   * sleep settles either way, so a completed refresh leaves no
   * listener behind — and the post-race check makes a signal that
   * fired in the same instant as the sleep elapsed win over
   * starting the next attempt.
   */
  private async sleepWithSignal(
    ms: number,
    signal?: AbortSignal,
  ): Promise<void> {
    if (signal === undefined) return this.sleepImpl(ms);
    throwIfRefreshAborted(signal);
    let onAbort: (() => void) | undefined;
    try {
      await Promise.race([
        this.sleepImpl(ms),
        new Promise<never>((_resolve, reject) => {
          onAbort = () => reject(new Error(REFRESH_ABORTED_MESSAGE));
          signal.addEventListener("abort", onAbort, { once: true });
        }),
      ]);
    } finally {
      if (onAbort !== undefined)
        signal.removeEventListener("abort", onAbort);
    }
    throwIfRefreshAborted(signal);
  }


  /**
   * Delay in milliseconds the endpoint asks `refresh()` to wait
   * before retrying, read from a `Retry-After` header (RFC 9110
   * §13.1.2) on a 429 or 503 response — or `null` when the
   * response carries no usable one. Two forms are accepted:
   * delay-seconds (`Retry-After: 2`) and an HTTP-date
   * (`Retry-After: Wed, 21 Oct 2015 07:28:00 GMT`), the latter
   * measured against the injected clock (`now`, unix seconds),
   * read through the validated {@link JwksKeyStore.readClock} so
   * a non-finite clock throws a configuration `Error` instead of
   * collapsing the backoff to an immediate retry.
   * The value is capped at `fetchMaxRetryDelayMs` — an endpoint
   * that asks for an hour of silence never stalls a refresh
   * longer than the caller allows. Unparseable values (a
   * non-numeric, non-date string, a past date, a negative delay)
   * return `null` so the caller falls back to the fixed
   * `fetchBackoffMs` instead of throwing: a broken header must
   * not turn a recoverable retry into a hard failure.
   */
  private retryAfterDelayMs(res: JwksFetchResponse): number | null {
    if (typeof res.headers?.get !== "function") return null;
    const raw = res.headers.get("retry-after");
    if (typeof raw !== "string") return null;
    const trimmed = raw.trim();
    if (trimmed === "") return null;
    if (/^\d+$/.test(trimmed)) {
      const seconds = Number.parseInt(trimmed, 10);
      if (!Number.isFinite(seconds) || seconds < 0) return null;
      return Math.min(seconds * 1000, this.fetchMaxRetryDelayMs);
    }
    const dateMs = Date.parse(trimmed);
    if (!Number.isFinite(dateMs)) return null;
    const delayMs = dateMs - this.readClock() * 1000;
    if (delayMs < 0) return null;
    return Math.min(delayMs, this.fetchMaxRetryDelayMs);
  }

  /**
   * Redirect interception (requireHttps only): the default fetch
   * follows redirects automatically, so an https endpoint that
   * redirects to http would otherwise downgrade the whole key set
   * to plaintext. Reject before parsing anything from the
   * downgraded response, so the old snapshot stays untouched. A
   * response with no final `url` (a custom fetchImpl that does not
   * report one) cannot be checked and is passed through — see the
   * requireHttps option documentation. Called for 200s and 304s
   * alike: a 304 installs no keys, but it advances freshness, and a
   * plaintext landing must not extend a requireHttps store's
   * freshness either.
   */
  private assertFinalUrlSecure(res: JwksFetchResponse): void {
    if (this.requireHttps && typeof res.url === "string" && res.url !== "") {
      let finalProtocol: string | null = null;
      try {
        finalProtocol = new URL(res.url).protocol;
      } catch {
        finalProtocol = null;
      }
      if (finalProtocol === "http:")
        throw new Error(
          `JwksKeyStore: JWKS fetch redirected to insecure http: ${res.url}`,
        );
    }
  }

  /** Fetch the JWKS document and build/swap the next snapshot. */
  private async fetchAndSwap(signal?: AbortSignal): Promise<void> {
    this.sentConditionalRequest = false;
    const res = await this.fetchWithRetries(signal);
    // The fetch returned but the caller cancelled while it was in
    // flight (a custom fetchImpl cannot be interrupted, so the abort
    // is only noticed here): honour it before any state changes —
    // no body is read and a 304 does not advance freshness.
    throwIfRefreshAborted(signal);
    // 304 Not Modified: the endpoint confirms the held snapshot is
    // current. No body is read and `json()` is never called — a 304
    // carries no representation, so a response without `json()` is a
    // valid 304 here — the snapshot is kept exactly as it was and
    // only the freshness timestamp advances to this fetch time.
    // The remembered `ETag` stays: the 304 just re-validated it.
    // The redirect check still applies (see
    // `assertFinalUrlSecure`): a 304 that landed over plaintext
    // http must not extend a requireHttps store's freshness.
    if (typeof res === "object" && res !== null && res.status === 304) {
      this.assertFinalUrlSecure(res);
      // Read the clock before touching any state: a non-finite
      // reading throws (see `readClock`) and the failed refresh
      // must leave the snapshot, the freshness timestamp, and the
      // counters exactly as they were (backlog #1291).
      const nowSec = this.readClock();
      if (this.sentConditionalRequest) this.conditionalRefreshCount++;
      this.notModifiedCount++;
      this.lastRefreshAtSec = nowSec;
      return;
    }
    if (
      typeof res !== "object" ||
      res === null ||
      typeof res.json !== "function"
    )
      throw new Error(
        `JwksKeyStore: fetch for ${this.url} did not return a response with a json() method`,
      );
    this.assertFinalUrlSecure(res);
    // Body-size limit (maxBodyBytes), enforced before any parse so a
    // hostile endpoint cannot make `refresh()` swallow an unbounded
    // body into memory: (1) a Content-Length precheck rejects an
    // over-limit body without reading it at all — best-effort, an
    // absent or unparseable header is skipped; (2) when the response
    // offers `text()`, the body is read as text and its UTF-8 byte
    // length is checked before `JSON.parse` — authoritative on that
    // path. A response with only `json()` (a custom fetchImpl that
    // does not expose `text()`) cannot be measured, so the limit is
    // not enforced there and the document is parsed via `json()`
    // exactly as before — see the maxBodyBytes option documentation.
    // Either rejection is terminal for retries (a too-large body
    // will not heal by re-fetching) and leaves the old snapshot
    // untouched, like every other failure below.
    let contentLength: number | null = null;
    if (typeof res.headers?.get === "function") {
      const raw = res.headers.get("content-length");
      if (typeof raw === "string") {
        const parsed = Number.parseInt(raw.trim(), 10);
        if (Number.isFinite(parsed) && parsed >= 0) contentLength = parsed;
      }
    }
    if (contentLength !== null && contentLength > this.maxBodyBytes)
      throw new Error(
        `JwksKeyStore: JWKS response from ${this.url} exceeds the ${this.maxBodyBytes} byte body limit (Content-Length: ${contentLength} bytes)`,
      );
    let doc: unknown;
    if (typeof res.text === "function") {
      let text: string;
      try {
        text = await res.text();
      } catch (err) {
        throw new Error(
          `JwksKeyStore: failed to read JWKS response body from ${this.url}: ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
      const receivedBytes = Buffer.byteLength(text, "utf8");
      if (receivedBytes > this.maxBodyBytes)
        throw new Error(
          `JwksKeyStore: JWKS response from ${this.url} exceeds the ${this.maxBodyBytes} byte body limit (received ${receivedBytes} bytes)`,
        );
      try {
        doc = JSON.parse(text);
      } catch (err) {
        throw new Error(
          `JwksKeyStore: JWKS response from ${this.url} is not valid JSON: ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
    } else {
      try {
        doc = await res.json();
      } catch (err) {
        throw new Error(
          `JwksKeyStore: JWKS response from ${this.url} is not valid JSON: ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
    }
    // Build the next snapshot fully before swapping it in: any failure
    // below must leave the previous snapshot untouched.
    const next = new Map<string, KeyObject>();
    // Repeated kids inside this document, counted locally and
    // committed at the swap point below, so a refresh that fails
    // anywhere above leaves the counter untouched, like the
    // snapshot and the other counters (see `JwksKeyStoreStats`).
    let duplicateKids = 0;
    if (typeof doc !== "object" || doc === null || Array.isArray(doc))
      throw new Error(
        `JwksKeyStore: invalid JWKS from ${this.url}: expected an object with a "keys" array`,
      );
    const keys = (doc as Record<string, unknown>)["keys"];
    if (!Array.isArray(keys))
      throw new Error(
        `JwksKeyStore: invalid JWKS from ${this.url}: "keys" must be an array`,
      );
    // Read the clock once, before the entry loop: the `exp` / `nbf`
    // lifetime check (see `assertJwkEntryLifetime`) and the freshness
    // timestamp at the swap point below both use this one reading,
    // so one refresh is judged against one instant. A non-finite
    // reading throws here (see `readClock`) before any key is
    // imported, and the failed refresh leaves the old snapshot
    // untouched (backlog #1291).
    const nowSec = this.readClock();
    for (const entry of keys) {
      if (typeof entry !== "object" || entry === null || Array.isArray(entry))
        throw new Error(
          `JwksKeyStore: invalid JWKS from ${this.url}: every entry in "keys" must be a JWK object`,
        );
      const o = entry as Record<string, unknown>;
      const kid = o["kid"];
      if (typeof kid !== "string" || kid.length === 0) continue; // skipped, not fatal
      if (isNonSigningJwkEntry(o)) continue; // non-signing purpose, skipped not fatal
      let key: KeyObject;
      try {
        assertJwkEntryAlg(o);
        assertJwkEntryLifetime(o, nowSec);
        key = importJwkEntry(entry);
      } catch (err) {
        throw new Error(
          `JwksKeyStore: invalid JWKS from ${this.url}: entry for kid ${JSON.stringify(kid)}: ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
      // Duplicate kids: the later entry wins (ordinary dictionary
      // semantics). A repeat counts once per re-listing (the same
      // kid twice counts 1, three times counts 2).
      if (next.has(kid)) duplicateKids++;
      next.set(kid, key);
    }
    // Effective TTL for the snapshot being installed: the fetched
    // response's Cache-Control max-age can only shorten the
    // configured ttlSec, never lengthen it (fail-closed direction —
    // a publisher may retire its keys early, but may not make this
    // store trust them longer than the operator configured). A
    // missing header, a missing max-age, or a malformed value
    // leaves ttlSec in force. Computed here, at the swap point, so
    // a refresh that fails anywhere above never moves it.
    let effectiveTtlSec = this.ttlSec;
    if (typeof res.headers?.get === "function") {
      const maxAge = parseCacheControlMaxAge(
        res.headers.get("cache-control"),
      );
      if (maxAge !== null) effectiveTtlSec = Math.min(this.ttlSec, maxAge);
    }
    // The clock was read once before the entry loop (see above) and
    // is reused here, so the freshness timestamp is the same instant
    // the lifetime checks were judged against; a failed refresh
    // anywhere above never moves it (backlog #1291).
    //
    // Last abort checkpoint before the swap: a signal that fired
    // while the body was being read or the keys imported must not
    // install a snapshot the caller has already cancelled.
    throwIfRefreshAborted(signal);
    this.keysByKid = next;
    this.duplicateKidCount += duplicateKids;
    this.lastRefreshAtSec = nowSec;
    this.snapshotTtlSec = effectiveTtlSec;
    // Remember the validator for this snapshot (see the class
    // documentation): the next refresh sends it as `If-None-Match`.
    // A 200 without an `ETag` clears the remembered one — the new
    // snapshot has no validator, so the next fetch is unconditional.
    // Only set here, at the swap point, so a failed refresh never
    // moves it.
    this.rememberedEtag = readEtag(res);
    if (this.sentConditionalRequest) this.conditionalRefreshCount++;
  }

  /**
   * The default fetch with an abort deadline applied: an
   * `AbortController` aborts the request when `fetchTimeoutMs`
   * elapses, and the resulting abort rejection becomes a descriptive
   * timeout `Error` (not the generic fetch-failure wrap), so callers
   * can tell a hung endpoint apart from any other fetch failure.
   *
   * Any other failure — network error, DNS failure, non-2xx handled
   * later in `fetchAndSwap` — keeps the existing error shapes, so the
   * timeout is purely additive. The timer is always cleared.
   *
   * A caller signal (see {@link JwksKeyStore.refresh}) is forwarded
   * into the same controller, so the same fetch is cancellable
   * without any timeout configured — and when both are present the
   * caller's abort wins over the deadline in the error reported.
   * The caller listener is removed once the fetch settles either
   * way.
   *
   * Deliberately separate from `fetchImpl`: only the default fetch is
   * constructed here with a `signal`, and only the default-fetch path
   * calls this method, so a custom `fetchImpl` is never timed out —
   * the timeout only applies to the default fetch, as documented on
   * {@link JwksKeyStoreOptions.fetchTimeoutMs}.
   */
  private async fetchWithTimeout(
    headers?: Record<string, string>,
    signal?: AbortSignal,
  ): Promise<JwksFetchResponse> {
    const timeoutMs = this.fetchTimeoutMs as number;
    const controller = new AbortController();
    // The deadline timer exists only when `fetchTimeoutMs` is set;
    // a caller signal alone still routes through this method, so
    // the default fetch is cancellable without a timeout configured.
    const timer =
      this.fetchTimeoutMs !== undefined
        ? setTimeout(() => controller.abort(), timeoutMs)
        : undefined;
    // Forward the caller's abort into the same controller: one
    // signal drives the fetch, whichever fires first. The listener
    // is removed in the finally below, so a settled fetch leaves
    // no listener behind.
    const onCallerAbort = () => controller.abort();
    if (signal !== undefined)
      signal.addEventListener("abort", onCallerAbort, { once: true });
    try {
      const res = await globalThis.fetch(this.url, {
        signal: controller.signal,
        // Forwarded verbatim when present: a remembered `ETag`
        // becomes `If-None-Match` on the default fetch exactly as
        // on a custom `fetchImpl` (see `fetchOnce`). Spread, not
        // `headers: undefined`: this project compiles with
        // `exactOptionalPropertyTypes`, and `RequestInit.headers`
        // does not accept an explicit `undefined`.
        ...(headers !== undefined ? { headers } : {}),
      });
      return res as unknown as JwksFetchResponse;
    } catch (err) {
      // The caller's abort wins over the timeout: both abort the
      // same controller, and a fired caller signal means the caller
      // asked for this refresh to stop, not that the endpoint hung.
      if (signal?.aborted) throw new Error(REFRESH_ABORTED_MESSAGE);
      if (err instanceof DOMException && err.name === "AbortError") {
        throw new Error(
          `JwksKeyStore: JWKS fetch timed out after ${timeoutMs}ms`,
        );
      }
      throw new Error(
        `JwksKeyStore: failed to fetch JWKS from ${this.url}: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      if (signal !== undefined)
        signal.removeEventListener("abort", onCallerAbort);
    }
  }

  /**
   * Export the current snapshot as detached, JSON-serializable data
   * (see {@link JwksKeyStoreSnapshot}): persist it before a restart
   * and restore it at startup so the new process can verify offline
   * with the last fetched keys instead of being unable to verify
   * until its first successful `refresh()`.
   *
   * Public key material is exported for the five asymmetric shapes,
   * and the shared secret itself for an `oct` entry — a snapshot
   * round-trip must preserve it, and the store holds nothing else —
   * each key re-exported through the same JWK exporter for its
   * `kty` and tagged with its `kid`. The returned object
   * (including every key) is a fresh copy: mutating it does not
   * affect this store.
   *
   * Throws when no `refresh()` has ever succeeded: there is no
   * meaningful `fetchedAtSec` for keys that were never fetched, and
   * exporting an empty placeholder would let a caller persist a
   * keyless snapshot that looks legitimate. (A store whose refresh
   * succeeded but imported zero keys — every entry was kid-less or
   * non-signing — exports a valid snapshot with `keys: []`.)
   */
  exportSnapshot(): JwksKeyStoreSnapshot {
    if (this.lastRefreshAtSec === null)
      throw new Error(
        "JwksKeyStore: cannot export a snapshot before a successful refresh() " +
          "(no keys have been fetched yet)",
      );
    const keys: JwksSnapshotKey[] = [];
    for (const [kid, key] of this.keysByKid) {
      if (key.type === "secret")
        keys.push({ ...exportSymmetricKeyJwk(key), kid });
      else if (key.asymmetricKeyType === "ed25519")
        keys.push({ ...exportPublicKeyJwk(key), kid });
      else if (key.asymmetricKeyType === "ec") {
        // The store imports P-256/P-384/P-521 by crv; export by the same
        // rule so a fetched P-384/P-521 key survives a snapshot round-trip.
        const curve = key.asymmetricKeyDetails?.namedCurve;
        if (curve === "prime256v1")
          keys.push({ ...exportPublicKeyJwkP256(key), kid });
        else if (curve === "secp384r1")
          keys.push({ ...exportPublicKeyJwkP384(key), kid });
        else if (curve === "secp521r1")
          keys.push({ ...exportPublicKeyJwkP521(key), kid });
        else
          throw new Error(
            `JwksKeyStore: cannot export key for kid ${JSON.stringify(kid)}: ` +
              `unsupported EC curve ${String(curve)} ` +
              `(expected one of prime256v1, secp384r1, secp521r1)`,
          );
      } else if (key.asymmetricKeyType === "rsa")
        keys.push({ ...exportPublicKeyJwkRsa(key), kid });
      else
        // Unreachable: refresh()/restore only import the five types
        // above. Fail loudly rather than silently dropping a key.
        throw new Error(
          `JwksKeyStore: cannot export key for kid ${JSON.stringify(kid)}: ` +
            `unsupported asymmetricKeyType ${String(key.asymmetricKeyType)}`,
        );
    }
    return { v: 1, fetchedAtSec: this.lastRefreshAtSec, keys };
  }

  /**
   * Atomically replace this store's snapshot with one produced by
   * `exportSnapshot()` (typically after a `JSON.parse` of the
   * persisted form), without any network access. On success the
   * store's endpoint, `fetchImpl`, TTL and clock are unchanged; only
   * the keys and the freshness timestamp are replaced, and the
   * timestamp is the snapshot's original `fetchedAtSec` — restoring
   * never renews freshness, so `isStale()` may immediately report
   * `true` and the caller's normal refresh loop takes it from there.
   * Restoring also does not reset the `stats()` counters: they are
   * not part of the snapshot and keep running across a restore.
   *
   * The input is untrusted data and is validated strictly (see
   * {@link JwksKeyStoreSnapshot} and the note on `parseJwksSnapshot`):
   * a malformed snapshot, an entry carrying private `"d"` material,
   * an unsupported `kty`/curve, or a kid-less entry throws a
   * descriptive `Error` and leaves the current snapshot and freshness
   * timestamp exactly as they were — restore is fail-closed and
   * never partially applied.
   *
   * The snapshot is not signed: treat it as trusted configuration
   * (see {@link JwksKeyStoreSnapshot}).
   */
  restoreSnapshot(snapshot: unknown): void {
    const { fetchedAtSec, keysByKid, duplicateKids } =
      parseJwksSnapshot(snapshot);
    this.keysByKid = keysByKid;
    this.duplicateKidCount += duplicateKids;
    this.lastRefreshAtSec = fetchedAtSec;
    // A restored snapshot carries no Cache-Control header (it is
    // this store's own export format), so its effective TTL falls
    // back to the configured ttlSec — restoring never inherits a
    // max-age from an earlier fetch.
    this.snapshotTtlSec = null;
    // A restored snapshot was never fetched with a validator, so
    // it carries no conditional-request context: the next refresh
    // after a restore is unconditional.
    this.rememberedEtag = null;
  }

  /**
   * Export the current snapshot wrapped in an HMAC-signed envelope
   * (see {@link JwksSignedSnapshotEnvelope}): `{ v: 1, snapshot,
   * mac }` where `mac` is HMAC-SHA256 over the canonical JSON of
   * the snapshot under `secret`. Persist the envelope (plain JSON)
   * before a restart and restore it with
   * {@link JwksKeyStore.restoreSignedSnapshot} — a process that
   * restarts during a JWKS outage can then still verify offline,
   * and anyone who rewrites the persisted keys without the secret
   * is caught at restore instead of silently trusted.
   *
   * `opts` optionally bounds the envelope's life (see
   * {@link JwksSignedSnapshotExportOptions}): `expiresAt` (an
   * absolute canonical ISO-8601 UTC timestamp) or `maxAgeMs`
   * (relative to `opts.now`, default `Date.now()`). The timestamp
   * is written into the envelope and covered by the MAC, so it
   * cannot be extended without the secret; an envelope exported
   * with neither option never expires, exactly as before.
   *
   * The secret is never written into the envelope, and the envelope
   * is integrity protection only, not encryption: the keys inside
   * are public keys, so the envelope itself needs no secrecy, but
   * the secret must be kept where the snapshot writer keeps its
   * other signing-side secrets. An empty secret is a
   * caller-configuration error. Exporting before any successful
   * `refresh()` throws exactly like `exportSnapshot()` — there is
   * no keyless envelope to sign. The unsigned `exportSnapshot()`
   * path is unchanged: this envelope is opt-in, and a caller that
   * never signs keeps the old trusted-configuration semantics.
   */
  exportSignedSnapshot(
    secret: string | Buffer,
    opts?: JwksSignedSnapshotExportOptions,
  ): JwksSignedSnapshotEnvelope {
    const secretBytes = signedSnapshotSecretBytes(secret);
    const snapshot = this.exportSnapshot();
    const expiresAt = resolveSignedSnapshotExpiresAt(opts);
    const mac = computeSnapshotMac(snapshot, secretBytes, expiresAt);
    return expiresAt === undefined
      ? { v: 1, snapshot, mac }
      : { v: 1, snapshot, expiresAt, mac };
  }

  /**
   * Atomically replace this store's snapshot with one from a signed
   * envelope produced by
   * {@link JwksKeyStore.exportSignedSnapshot}, without any network
   * access. On success the endpoint, `fetchImpl`, TTL, clock, and
   * `stats()` counters are unchanged — only the keys and the
   * freshness timestamp are replaced, with staleness still counted
   * from the snapshot's original `fetchedAtSec`, exactly like
   * {@link JwksKeyStore.restoreSnapshot}.
   *
   * Restore is fail-closed in the same order as the unsigned path,
   * with authenticity checked first: an envelope with an unknown
   * field (including a smuggled `secret`), a version other than
   * `1`, a malformed `mac`, or a MAC that does not match the
   * snapshot under `secret` throws a descriptive `Error` and
   * leaves the current snapshot and freshness timestamp exactly as
   * they were — a tampered key, a tampered `fetchedAtSec`, or a
   * wrong secret all fail here, before any snapshot parsing, so a
   * tampered envelope can never partially install. A MAC-valid
   * envelope whose snapshot is itself malformed then fails through
   * the same strict snapshot validation as `restoreSnapshot()`,
   * again without touching the current snapshot. The MAC comparison
   * is constant-time over equal-length hex digests; a wrong-length
   * `mac` is rejected as malformed before comparison.
   *
   * An envelope carrying `expiresAt` is additionally checked for
   * expiry after the MAC verifies and before any snapshot parsing:
   * when the restore clock (`opts.now`, default this store's own
   * clock) is past `expiresAt`, restore throws
   * `JwksKeyStore: signed snapshot envelope expired at …` and the
   * current snapshot stays exactly as it was; restoring at exactly
   * `expiresAt` still succeeds. A non-canonical `expiresAt` fails
   * the envelope before the MAC is even computed, so a forged expiry
   * can never smuggle itself past the MAC check by being
   * unparseable. An envelope without `expiresAt` never expires,
   * exactly as before.
   *
   * Like the unsigned path, this method never fetches. For a cold
   * start with no store yet, {@link JwksKeyStore.fromSignedSnapshot}
   * builds the store and restores into it in one call; this
   * instance form is for replacing a live store's snapshot.
   */
  restoreSignedSnapshot(
    envelope: unknown,
    secret: string | Buffer,
    opts: JwksSignedSnapshotRestoreOptions = {},
  ): void {
    const secretBytes = signedSnapshotSecretBytes(secret);
    if (
      typeof envelope !== "object" ||
      envelope === null ||
      Array.isArray(envelope)
    )
      throw new Error(
        "JwksKeyStore: invalid signed snapshot envelope: expected an object of the form { v: 1, snapshot, mac }",
      );
    const record = envelope as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      if (key !== "v" && key !== "snapshot" && key !== "expiresAt" && key !== "mac")
        throw new Error(
          `JwksKeyStore: invalid signed snapshot envelope: unknown field "${key}"`,
        );
    }
    if (record["v"] !== 1)
      throw new Error(
        `JwksKeyStore: invalid signed snapshot envelope: unsupported envelope version ${JSON.stringify(record["v"]) ?? String(record["v"])} (expected 1)`,
      );
    const mac = record["mac"];
    if (typeof mac !== "string" || !/^[0-9a-f]{64}$/.test(mac))
      throw new Error(
        "JwksKeyStore: invalid signed snapshot envelope: mac must be a 64-character lowercase hex HMAC-SHA256 digest",
      );
    const snapshot = record["snapshot"];
    if (typeof snapshot !== "object" || snapshot === null || Array.isArray(snapshot))
      throw new Error(
        'JwksKeyStore: invalid signed snapshot envelope: "snapshot" must be an object',
      );
    const fail = (detail: string): never => {
      throw new Error(
        `JwksKeyStore: invalid signed snapshot envelope: ${detail}`,
      );
    };
    const expiresAt = signedSnapshotExpiresAt(record, fail);
    const expectedMac = computeSnapshotMac(
      snapshot as JwksKeyStoreSnapshot,
      secretBytes,
      expiresAt,
    );
    const macBytes = Buffer.from(mac, "hex");
    const expectedBytes = Buffer.from(expectedMac, "hex");
    if (
      macBytes.length !== expectedBytes.length ||
      !timingSafeEqual(macBytes, expectedBytes)
    )
      throw new Error(
        "JwksKeyStore: signed snapshot MAC mismatch: the snapshot was tampered with or the secret is wrong",
      );
    // MAC verified — expiry next, before any snapshot parsing, so a
    // stolen envelope cannot resurrect retired keys.
    assertSignedSnapshotNotExpired(
      expiresAt,
      signedSnapshotRestoreNowSec(opts.now, () => this.readClock()),
    );
    const { fetchedAtSec, keysByKid, duplicateKids } =
      parseJwksSnapshot(snapshot);
    this.keysByKid = keysByKid;
    this.duplicateKidCount += duplicateKids;
    this.lastRefreshAtSec = fetchedAtSec;
    // Like restoreSnapshot(): a signed envelope's snapshot carries
    // no Cache-Control header, so the effective TTL falls back to
    // the configured ttlSec.
    this.snapshotTtlSec = null;
    // Like restoreSnapshot(): the envelope carries no validator,
    // so the next refresh after a signed restore is unconditional.
    this.rememberedEtag = null;
  }

  /**
   * Build a new store for `url` pre-loaded with a snapshot produced
   * by `exportSnapshot()` — the cold-start path: the returned store
   * resolves and verifies immediately, with no network access, and
   * its staleness counts from the snapshot's original `fetchedAtSec`.
   * `opts` configures the new store (`fetchImpl`/`ttlSec`/`now`) and
   * is validated exactly like the constructor's; the endpoint is
   * still needed because later `refresh()` calls fetch from it.
   *
   * Snapshot validation is identical to
   * {@link JwksKeyStore.restoreSnapshot}: any defect throws and no
   * store is produced.
   */
  static restore(
    snapshot: unknown,
    url: string,
    opts: JwksKeyStoreOptions = {},
  ): JwksKeyStore {
    const store = new JwksKeyStore(url, opts);
    store.restoreSnapshot(snapshot);
    return store;
  }

  /** Alias of {@link JwksKeyStore.restore} (snapshot naming). */
  static fromSnapshot(
    snapshot: unknown,
    url: string,
    opts: JwksKeyStoreOptions = {},
  ): JwksKeyStore {
    return JwksKeyStore.restore(snapshot, url, opts);
  }

  /**
   * Build a new store for `url` pre-loaded from a signed envelope
   * produced by {@link JwksKeyStore.exportSignedSnapshot} — the
   * signed cold-start path, counterpart to
   * {@link JwksKeyStore.fromSnapshot} for the unsigned form and to
   * `ReplayCache.fromSignedSnapshot` for the replay cache. The
   * returned store resolves and verifies immediately, with no
   * network access, and its staleness counts from the snapshot's
   * original `fetchedAtSec`; the endpoint is retained because later
   * `refresh()` calls fetch from it. Before this entry point a
   * process restarting from a persisted signed envelope first had
   * to construct an empty store purely as a restore target.
   *
   * `opts` configures the new store exactly like the constructor's
   * (`fetchImpl`/`ttlSec`/`maxStaleSec`/`now`/…, validated the same
   * way) and its `now` clock — the one field the store options and
   * {@link JwksSignedSnapshotRestoreOptions} share — also judges
   * the envelope's `expiresAt`, so the expiry check and the
   * returned store run on the same clock.
   *
   * Validation is identical to the instance
   * {@link JwksKeyStore.restoreSignedSnapshot}: authenticity first
   * (unknown envelope field, unsupported version, malformed or
   * mismatched MAC, wrong or empty secret), then envelope expiry,
   * then the strict snapshot validation — any defect throws a
   * descriptive `Error` and no store is produced, so a tampered or
   * expired envelope can never partially install. The envelope
   * format is unchanged; envelopes exported before this entry point
   * existed restore through it as-is.
   */
  static fromSignedSnapshot(
    envelope: unknown,
    secret: string | Buffer,
    url: string,
    opts: JwksFromSignedSnapshotOptions = {},
  ): JwksKeyStore {
    if (typeof opts !== "object" || opts === null || Array.isArray(opts))
      throw new Error(
        "JwksKeyStore: fromSignedSnapshot options must be an object",
      );
    const store = new JwksKeyStore(url, opts);
    store.restoreSignedSnapshot(
      envelope,
      secret,
      opts.now === undefined ? {} : { now: opts.now },
    );
    return store;
  }

  /**
   * Synchronously resolve a `keyid` against the fetched snapshot —
   * shaped exactly as `VerifyOptions.keyResolver`, and deliberately an
   * arrow-function property so it can be passed by reference
   * (`verifyRequest(req, { keyResolver: store.resolve })`, or wrapped
   * with `memoizeKeyResolver(store.resolve)`) without binding.
   *
   * Returns `undefined` for unknown keyids (and before the first
   * successful `refresh()`), which `verifyRequest` fails closed as
   * `KEY_RESOLUTION_FAILED`. Never throws and never performs I/O —
   * except that with the opt-in `maxStaleSec` cutoff set, a
   * non-finite clock reading throws a configuration `Error` (see
   * {@link JwksKeyStore.readClock}); with the cutoff unset the clock
   * is never read here. Every call is counted by
   * {@link JwksKeyStore.stats}: returning a key is a hit, returning
   * `undefined` (including for an invalid keyid) is a miss, and a
   * refusal under the `maxStaleSec` cutoff is additionally a
   * `staleResolutions`.
   *
   * With `maxStaleSec` set, a snapshot older than the bound is
   * refused outright: `resolve` returns `undefined` for every
   * `keyid` once `now - lastRefreshedAt` is strictly greater than
   * `maxStaleSec` (exactly at the bound still resolves). A restored
   * snapshot is judged from its `fetchedAtSec`, so a snapshot
   * carried across a restart cannot outlive the bound either. The
   * cutoff never triggers a refresh — it is the backstop for when
   * the caller's refresh stops happening, not a replacement for it.
   */
  resolve = (keyId: string): KeyObject | undefined => {
    if (typeof keyId !== "string" || keyId.length === 0) {
      this.missCount++;
      return undefined;
    }
    if (
      this.maxStaleSec !== undefined &&
      this.lastRefreshAtSec !== null &&
      this.readClock() - this.lastRefreshAtSec > this.maxStaleSec
    ) {
      this.missCount++;
      this.staleResolutionCount++;
      return undefined;
    }
    const key = this.keysByKid.get(keyId);
    if (key === undefined) this.missCount++;
    else this.hitCount++;
    return key;
  };

  /**
   * Return the single cached key when the snapshot holds exactly one
   * key, otherwise `undefined` (zero keys, or two or more). Never
   * throws and never performs I/O. This is the read half of the
   * opt-in single-key fallback in `verifyRequest` (see
   * `VerifyOptions.singleKeyFallback`): a keyid-less signature can
   * only be verified against a deployment the caller knows holds
   * exactly one key, so a rotation set can never silently collapse
   * to one of its members.
   *
   * Serves whatever snapshot is cached — including a stale one, the
   * same as `resolve` without `maxStaleSec` — and the opt-in
   * `maxStaleSec` cutoff does not apply here: this is the single-key
   * fallback for a deployment the caller knows holds exactly one
   * key, so it stays a pure snapshot read. Unlike `resolve`, it
   * touches neither the hit nor the miss counter: it is not a `keyid`
   * resolution, so it must not inflate the `stats()` resolution counts.
   */
  resolveOnlyKey(): KeyObject | undefined {
    if (this.keysByKid.size !== 1) return undefined;
    for (const key of this.keysByKid.values()) return key;
    return undefined;
  }
}
