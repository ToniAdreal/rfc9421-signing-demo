import type { KeyObject } from "node:crypto";
import type { RequestLike } from "./components.js";
import type { VerifyFailureCode } from "./errors.js";
import {
  signRequest,
  type SignedHttpRequest,
  type SignOptions,
} from "./sign.js";
import {
  verifyRequestAsync,
  type AsyncKeyResolver,
  type VerifyOptionsAsync,
  type VerifyResult,
} from "./verify.js";

/**
 * Release-grade signing client SDK surface (backlog #1825).
 *
 * `createSigningClient` wraps the low-level `signRequest` /
 * `verifyRequestAsync` pair behind one configured client: a key
 * resolver, signing defaults, verification defaults, and a retry
 * policy. The retry policy exists for exactly one failure class —
 * transient key-resolution infrastructure failures (a JWKS fetch
 * that throws, a KMS call that times out). Cryptographic and policy
 * verdicts (`SIGNATURE_MISMATCH`, `EXPIRED`, `NONCE_REPLAY`, …) are
 * answers, not infrastructure failures, and are never retried:
 * re-verifying a forged signature cannot make it genuine, and
 * retrying a replay verdict would only re-present the nonce.
 *
 * The transient/verdict split is drawn at the resolver boundary,
 * mirroring the containment contract of `verifyRequestAsync`:
 *
 * - A resolver that *throws or rejects* (or exceeds
 *   `resolverTimeoutMs`) is an infrastructure failure. The client
 *   retries it with exponential backoff plus jitter, up to
 *   `maxAttempts` total attempts. If every attempt fails, `verify`
 *   throws a `SigningClientError` (`KEY_RESOLVER_UNAVAILABLE`, or
 *   `KEY_RESOLVER_TIMEOUT` when the final failure was the deadline)
 *   instead of returning a misleading `VERIFICATION_ERROR` verdict:
 *   "we could not look the key up" is not "the signature is bad".
 * - A resolver that returns `undefined` has definitively answered
 *   "unknown keyid": the verdict is `KEY_RESOLUTION_FAILED`,
 *   returned with zero retries. Resolvers must throw only for
 *   infrastructure failures and return `undefined` for unknown
 *   kids — the same discipline `JwksKeyStore.resolve` follows.
 * - A resolver that returns a non-`KeyObject` value is contained by
 *   `verifyRequestAsync` to a `VERIFICATION_ERROR` verdict; the
 *   client returns that verdict unchanged, with zero retries (a
 *   resolver bug is deterministic, not transient).
 *
 * Signing never retries: `signRequest` is local cryptography with
 * no network or lookup step, so a signing failure is a caller
 * configuration error and surfaces immediately as a
 * `SigningClientError` with code `SIGNING_CONFIGURATION_ERROR`.
 */

/**
 * Every machine-readable code a `SigningClientError` can carry: the
 * full `VerifyFailureCode` verdict set (reused verbatim, so a code
 * learned from `verifyRequest` means the same thing here) plus the
 * four client-level codes for failures that are not verdicts.
 */
export const SIGNING_CLIENT_ERROR_CODES = [
  "MISSING_SIGNATURE_INPUT",
  "MISSING_SIGNATURE",
  "MALFORMED_SIGNATURE_INPUT",
  "SIGNATURE_BASE_BUILD_FAILED",
  "MALFORMED_SIGNATURE",
  "SIGNATURE_INPUT_TOO_LARGE",
  "SIGNATURE_TOO_LARGE",
  "UNSUPPORTED_ALG",
  "ALG_NOT_ALLOWED",
  "VERIFICATION_ERROR",
  "SIGNATURE_MISMATCH",
  "KEYID_MISMATCH",
  "TAG_MISMATCH",
  "KEY_RESOLUTION_FAILED",
  "MISSING_CONTENT_DIGEST",
  "BODY_DIGEST_MISMATCH",
  "EXPIRED",
  "CREATED_IN_FUTURE",
  "SIGNATURE_TOO_OLD",
  "MISSING_CREATED",
  "MISSING_EXPIRES",
  "INVALID_TIME_WINDOW",
  "NONCE_REPLAY",
  "NONCE_TOO_LONG",
  "MISSING_NONCE",
  "MISSING_TAG",
  "INVALID_SIGNATURE_AGENT",
  "SIGNATURE_AGENT_MISMATCH",
  "MISSING_REQUIRED_COMPONENT",
  "MISSING_STATUS",
  "EMPTY_COVERED_COMPONENTS",
  "MISSING_REQUIRED_LABEL",
  "KEY_RESOLVER_UNAVAILABLE",
  "KEY_RESOLVER_TIMEOUT",
  "SIGNING_CONFIGURATION_ERROR",
  "CLIENT_CONFIGURATION_ERROR",
] as const;

export type SigningClientErrorCode =
  | VerifyFailureCode
  | "KEY_RESOLVER_UNAVAILABLE"
  | "KEY_RESOLVER_TIMEOUT"
  | "SIGNING_CONFIGURATION_ERROR"
  | "CLIENT_CONFIGURATION_ERROR";

export interface SigningClientErrorOptions {
  /** Total resolver attempts made (1 for verdicts, 0 when no lookup ran). */
  attempts?: number;
  /** The underlying error, when one exists (resolver throw, config throw). */
  cause?: unknown;
  /** The full verdict, when the error came from `verifyOrThrow`. */
  verifyResult?: VerifyResult;
}

/**
 * Typed client failure. Extends `Error`, so generic `catch (e)`
 * handlers keep working; inspect `.code` for programmatic handling.
 * `.attempts` records how many resolver attempts were made before
 * the failure surfaced (for verdict errors thrown by
 * `verifyOrThrow`, the attempts behind that verdict).
 */
export class SigningClientError extends Error {
  readonly code: SigningClientErrorCode;
  readonly attempts: number;
  readonly verifyResult?: VerifyResult | undefined;

  constructor(
    code: SigningClientErrorCode,
    message: string,
    opts: SigningClientErrorOptions = {},
  ) {
    super(
      message,
      opts.cause === undefined ? undefined : { cause: opts.cause },
    );
    this.name = "SigningClientError";
    this.code = code;
    this.attempts = opts.attempts ?? 0;
    this.verifyResult = opts.verifyResult;
  }
}

/** Type guard for `SigningClientError`. */
export function isSigningClientError(
  e: unknown,
): e is SigningClientError {
  return e instanceof SigningClientError;
}

/** Injectable sleep, awaited between resolver retry attempts. */
export type SigningSleepImpl = (ms: number) => Promise<void>;

export interface SigningRetryOptions {
  /**
   * Total resolver attempts, including the first (default 3, so up
   * to two retries). Must be an integer between 1 and 10.
   */
  maxAttempts?: number;
  /**
   * Backoff base in milliseconds (default 100). The wait before
   * retry `n` (1-based) is `min(maxDelayMs, baseDelayMs * 2^(n-1))`
   * plus jitter. Must be a finite number >= 0.
   */
  baseDelayMs?: number;
  /**
   * Backoff ceiling in milliseconds (default 2000), applied to the
   * exponential term before jitter is added. Must be finite >= 0.
   */
  maxDelayMs?: number;
  /**
   * Jitter span in milliseconds (default 100): each wait grows by
   * `floor(randomImpl() * jitterMs)`, decorrelating concurrent
   * clients so a recovering key endpoint is not hit in lockstep.
   * Must be finite >= 0; 0 disables jitter.
   */
  jitterMs?: number;
  /**
   * Per-attempt resolver deadline in milliseconds (default 0 =
   * disabled). When positive, an attempt that has not settled
   * within the deadline counts as a transient failure and is
   * retried like a throw; exhausting the attempts on deadlines
   * surfaces `KEY_RESOLVER_TIMEOUT`. Must be finite >= 0.
   */
  resolverTimeoutMs?: number;
  /**
   * Sleep implementation awaited between attempts (default a
   * `setTimeout` promise). Inject a recording stub in tests to pin
   * the backoff sequence without waiting for it. A sleep that
   * throws is treated as an infrastructure failure: retries stop
   * and the failure surfaces as `KEY_RESOLVER_UNAVAILABLE`.
   */
  sleepImpl?: SigningSleepImpl;
  /**
   * Random source for jitter (default `Math.random`). Must return
   * a number in `[0, 1)`; out-of-range readings are clamped into
   * range so a sloppy source cannot produce a negative wait.
   */
  randomImpl?: () => number;
}

/** The resolved numeric retry policy, as frozen on the client. */
export interface SigningRetryPolicy {
  maxAttempts: number;
  baseDelayMs: number;
  maxDelayMs: number;
  jitterMs: number;
  resolverTimeoutMs: number;
}

/**
 * Verification options the client accepts (defaults at construction,
 * overrides per call): every `VerifyOptionsAsync` field except the
 * key-selection trio — the client always resolves through its own
 * `keyResolver`, so `key` / `candidateKeys` would contradict the
 * retry contract, and `singleKeyFallback` is excluded because its
 * identity check (`keyResolver` must be exactly `store.resolve`)
 * cannot see through the client's retrying wrapper. Callers who
 * need those shapes use `verifyRequestAsync` directly.
 */
type SigningClientVerifyBase = Omit<
  VerifyOptionsAsync,
  "key" | "keyResolver" | "candidateKeys" | "singleKeyFallback"
>;

/**
 * Every field may also be passed explicitly as `undefined`, which
 * the client's merge treats as absent (a per-call `undefined` never
 * clobbers a configured default).
 */
export type SigningClientVerifyOptions = {
  [K in keyof SigningClientVerifyBase]?: SigningClientVerifyBase[K] | undefined;
};

/**
 * Signing options for one `sign` call: every `SignOptions` field,
 * with `key` and `alg` optional per call when the client carries a
 * `signingKey` / `signDefaults.alg` to fall back to.
 */
export type SigningClientSignOptions = {
  [K in keyof SignOptions]?: SignOptions[K] | undefined;
};

export interface SigningClientOptions {
  /**
   * Async `keyid`→key resolver used by every verification. Omit
   * for a sign-only client; `verify` / `verifyOrThrow` on such a
   * client throw `CLIENT_CONFIGURATION_ERROR` without any lookup.
   */
  keyResolver?: AsyncKeyResolver;
  /**
   * Default signing key for `sign` calls that do not pass `key`
   * per call. Must be a `KeyObject` when given.
   */
  signingKey?: KeyObject;
  /** Signing defaults merged under every `sign` call's options. */
  signDefaults?: SigningClientSignOptions;
  /** Verification defaults merged under every `verify` call's options. */
  verifyDefaults?: SigningClientVerifyOptions;
  /** Resolver retry policy; see `SigningRetryOptions`. */
  retry?: SigningRetryOptions;
}

export interface SigningClient {
  /** The resolved retry policy (frozen). */
  readonly retryPolicy: Readonly<SigningRetryPolicy>;
  /**
   * Sign a request. Synchronous and never retried: a failure is a
   * caller configuration error and throws `SigningClientError`
   * (`SIGNING_CONFIGURATION_ERROR`, or `CLIENT_CONFIGURATION_ERROR`
   * when neither the call nor the client supplies `key` / `alg`).
   */
  sign(
    req: RequestLike,
    opts?: SigningClientSignOptions,
  ): SignedHttpRequest;
  /**
   * Verify a signed request through the client's resolver, with
   * transient resolver failures retried per the policy. Returns
   * the `VerifyResult` verdict for every cryptographic or policy
   * outcome (including `KEY_RESOLUTION_FAILED` for a definitively
   * unknown `keyid`, with zero retries). Throws
   * `SigningClientError` only for non-verdict failures: resolver
   * retries exhausted (`KEY_RESOLVER_UNAVAILABLE` /
   * `KEY_RESOLVER_TIMEOUT`) or a configuration error in the merged
   * options (`CLIENT_CONFIGURATION_ERROR`).
   */
  verify(
    req: RequestLike,
    opts?: SigningClientVerifyOptions,
  ): Promise<VerifyResult>;
  /**
   * Throwing twin of `verify`: returns the passing `VerifyResult`,
   * and throws `SigningClientError` carrying the verdict's stable
   * `VerifyFailureCode` (plus the full result as `.verifyResult`)
   * on any verdict failure. Non-verdict failures throw exactly as
   * `verify` throws them.
   */
  verifyOrThrow(
    req: RequestLike,
    opts?: SigningClientVerifyOptions,
  ): Promise<VerifyResult>;
}

class ResolverTimeoutError extends Error {
  constructor(ms: number) {
    super(`key resolver attempt timed out after ${ms}ms`);
    this.name = "ResolverTimeoutError";
  }
}

function configError(message: string, cause?: unknown): SigningClientError {
  return new SigningClientError("CLIENT_CONFIGURATION_ERROR", message, {
    attempts: 0,
    ...(cause === undefined ? {} : { cause }),
  });
}

function isKeyObject(value: unknown): value is KeyObject {
  if (typeof value !== "object" || value === null) return false;
  const kind = (value as { type?: unknown }).type;
  return kind === "secret" || kind === "private" || kind === "public";
}

function assertPlainOptions(
  caller: string,
  param: string,
  value: unknown,
): void {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw configError(`${caller}: ${param} must be an object`);
}

function resolveRetryPolicy(
  retry: SigningRetryOptions | undefined,
): {
  policy: SigningRetryPolicy;
  sleepImpl: SigningSleepImpl;
  randomImpl: () => number;
} {
  if (retry !== undefined)
    assertPlainOptions("createSigningClient", "retry", retry);
  const r = retry ?? {};
  const maxAttempts = r.maxAttempts ?? 3;
  if (
    !Number.isInteger(maxAttempts) ||
    maxAttempts < 1 ||
    maxAttempts > 10
  )
    throw configError(
      `createSigningClient: retry.maxAttempts must be an integer between 1 and 10, got ${String(maxAttempts)}`,
    );
  const numeric = (
    name: "baseDelayMs" | "maxDelayMs" | "jitterMs" | "resolverTimeoutMs",
    fallback: number,
  ): number => {
    const v = r[name] ?? fallback;
    if (typeof v !== "number" || !Number.isFinite(v) || v < 0)
      throw configError(
        `createSigningClient: retry.${name} must be a finite number >= 0, got ${String(v)}`,
      );
    return v;
  };
  const sleepImpl =
    r.sleepImpl ??
    ((ms: number) =>
      new Promise<void>((resolve) => setTimeout(resolve, ms)));
  if (typeof sleepImpl !== "function")
    throw configError(
      "createSigningClient: retry.sleepImpl must be a function",
    );
  const randomImpl = r.randomImpl ?? Math.random;
  if (typeof randomImpl !== "function")
    throw configError(
      "createSigningClient: retry.randomImpl must be a function",
    );
  return {
    policy: {
      maxAttempts,
      baseDelayMs: numeric("baseDelayMs", 100),
      maxDelayMs: numeric("maxDelayMs", 2000),
      jitterMs: numeric("jitterMs", 100),
      resolverTimeoutMs: numeric("resolverTimeoutMs", 0),
    },
    sleepImpl,
    randomImpl,
  };
}

function mergeDefined<T extends object>(
  defaults: T | undefined,
  overrides: T | undefined,
): T {
  const out: Record<string, unknown> = {};
  for (const src of [defaults, overrides]) {
    if (src === undefined) continue;
    for (const [k, v] of Object.entries(src)) {
      if (v !== undefined) out[k] = v;
    }
  }
  return out as T;
}

interface ResolverRunState {
  attempts: number;
  exhausted: boolean;
  lastError: unknown;
  lastWasTimeout: boolean;
}

export function createSigningClient(
  options: SigningClientOptions = {},
): SigningClient {
  assertPlainOptions("createSigningClient", "options", options);
  const { keyResolver, signingKey, signDefaults, verifyDefaults } = options;
  if (keyResolver !== undefined && typeof keyResolver !== "function")
    throw configError(
      "createSigningClient: keyResolver must be a function",
    );
  if (signingKey !== undefined && !isKeyObject(signingKey))
    throw configError(
      "createSigningClient: signingKey must be a KeyObject",
    );
  if (signDefaults !== undefined)
    assertPlainOptions("createSigningClient", "signDefaults", signDefaults);
  if (verifyDefaults !== undefined)
    assertPlainOptions(
      "createSigningClient",
      "verifyDefaults",
      verifyDefaults,
    );
  const { policy, sleepImpl, randomImpl } = resolveRetryPolicy(
    options.retry,
  );
  const frozenPolicy: Readonly<SigningRetryPolicy> = Object.freeze({
    ...policy,
  });

  const backoffMs = (failedAttempt: number): number => {
    const exponential = Math.min(
      policy.maxDelayMs,
      policy.baseDelayMs * 2 ** (failedAttempt - 1),
    );
    const raw = randomImpl();
    const unit =
      typeof raw === "number" && Number.isFinite(raw)
        ? Math.min(Math.max(raw, 0), 0.9999999999999999)
        : 0;
    return exponential + Math.floor(unit * policy.jitterMs);
  };

  const attemptOnce = async (keyId: string): Promise<KeyObject | undefined> => {
    const lookup = Promise.resolve().then(() => keyResolver!(keyId));
    if (policy.resolverTimeoutMs <= 0) return lookup;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(
        () => reject(new ResolverTimeoutError(policy.resolverTimeoutMs)),
        policy.resolverTimeoutMs,
      );
    });
    try {
      return await Promise.race([lookup, deadline]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  };

  const verifyInternal = async (
    req: RequestLike,
    opts: SigningClientVerifyOptions | undefined,
  ): Promise<{ result: VerifyResult; attempts: number }> => {
    if (keyResolver === undefined)
      throw configError(
        "signingClient.verify: no keyResolver configured on this client",
      );
    if (opts !== undefined)
      assertPlainOptions("signingClient.verify", "opts", opts);
    const state: ResolverRunState = {
      attempts: 0,
      exhausted: false,
      lastError: undefined,
      lastWasTimeout: false,
    };
    const retryingResolver: AsyncKeyResolver = async (keyId) => {
      for (let attempt = 1; attempt <= policy.maxAttempts; attempt++) {
        state.attempts = attempt;
        try {
          return await attemptOnce(keyId);
        } catch (e) {
          state.lastError = e;
          state.lastWasTimeout = e instanceof ResolverTimeoutError;
          if (attempt >= policy.maxAttempts) {
            state.exhausted = true;
            throw e;
          }
          try {
            await sleepImpl(backoffMs(attempt));
          } catch (sleepError) {
            state.lastError = sleepError;
            state.lastWasTimeout = false;
            state.exhausted = true;
            throw sleepError;
          }
        }
      }
      // Unreachable: the loop returns or throws on its final attempt.
      throw state.lastError;
    };
    const merged = mergeDefined(verifyDefaults, opts);
    let result: VerifyResult;
    try {
      result = await verifyRequestAsync(req, {
        ...(merged as SigningClientVerifyBase),
        keyResolver: retryingResolver,
      });
    } catch (e) {
      if (e instanceof SigningClientError) throw e;
      throw new SigningClientError(
        "CLIENT_CONFIGURATION_ERROR",
        e instanceof Error ? e.message : String(e),
        { attempts: state.attempts, cause: e },
      );
    }
    if (state.exhausted) {
      throw new SigningClientError(
        state.lastWasTimeout
          ? "KEY_RESOLVER_TIMEOUT"
          : "KEY_RESOLVER_UNAVAILABLE",
        state.lastWasTimeout
          ? `key resolver timed out on all ${state.attempts} attempt(s)`
          : `key resolver failed on all ${state.attempts} attempt(s)`,
        { attempts: state.attempts, cause: state.lastError },
      );
    }
    return { result, attempts: state.attempts };
  };

  return {
    retryPolicy: frozenPolicy,

    sign(req, opts) {
      if (opts !== undefined)
        assertPlainOptions("signingClient.sign", "opts", opts);
      const merged = mergeDefined(signDefaults, opts);
      const key = merged.key ?? signingKey;
      if (key === undefined)
        throw configError(
          "signingClient.sign: no signing key — pass opts.key or configure signingKey",
        );
      if (merged.alg === undefined)
        throw configError(
          "signingClient.sign: no alg — pass opts.alg or configure signDefaults.alg",
        );
      try {
        return signRequest(req, {
          ...(merged as Partial<SignOptions>),
          key,
          alg: merged.alg,
        });
      } catch (e) {
        if (e instanceof SigningClientError) throw e;
        throw new SigningClientError(
          "SIGNING_CONFIGURATION_ERROR",
          e instanceof Error ? e.message : String(e),
          { attempts: 1, cause: e },
        );
      }
    },

    async verify(req, opts) {
      const { result } = await verifyInternal(req, opts);
      return result;
    },

    async verifyOrThrow(req, opts) {
      const { result, attempts } = await verifyInternal(req, opts);
      if (result.ok) return result;
      throw new SigningClientError(
        result.code ?? "VERIFICATION_ERROR",
        result.reason ?? "signature verification failed",
        { attempts, verifyResult: result },
      );
    },
  };
}
