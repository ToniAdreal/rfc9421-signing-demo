/**
 * Client-side one-call helper: sign a request, fetch it, and verify
 * the signed response — the client twin of `createVerifiedHandler`
 * (backlog #1087).
 *
 * The server side already had the four-step receive path in one place
 * (`createVerifiedHandler`: buffer → adapt → verify → 401), but the
 * client side had no equivalent: a caller that wanted a signed
 * request and a verified response had to hand-roll `signRequest` +
 * `fetch` + `fromFetchResponse` + `verifyResponse` itself — the same
 * "four hand-written steps, easy to skip one" shape #1016 removed on
 * the server. `verifiedFetch` is that missing call: it signs the
 * request, performs the fetch, reads the response body under a cap,
 * adapts it with `fromFetchResponse`, and verifies it with
 * `verifyResponse`, in that order, so a missed step cannot let an
 * unverified response into the caller.
 *
 * What it returns, and what it throws:
 * - Success is `{ response, body, verifyResult, finalUrl }`: the raw fetch
 *   response (its body stream is already consumed — read `body`
 *   instead), the response body decoded as a UTF-8 string, and the
 *   `VerifyResult` (label / keyId / alg / nonce / tag / created /
 *   coveredComponents for audit), plus `finalUrl` — the URL the
 *   response was actually fetched from, after any redirects (the
 *   requested URL when no redirect was followed). A non-2xx response is still
 *   verified and returned, never rejected on status alone: the
 *   signature is what decides trust, not the status code.
 * - A failed response verification throws `VerifyError` (same code /
 *   reason / label fields as `verifyRequestOrThrow`), so the caller
 *   never has to remember to check `verifyResult.ok`. This is a
 *   deliberate, documented split from the response API itself, which
 *   returns wire failures instead of throwing them: `verifiedFetch`
 *   is the caller's explicit opt-in to the throwing entry point.
 *   In multi-label mode (`verify.verifyAllLabels`, backlog #1105)
 *   the thrown error carries the first failing label's code /
 *   reason / label, with the full per-label array attached as
 *   `verifyResults` — a bad gateway signature never hides the
 *   merchant signature that verified — and a successful call
 *   returns the same array as `verifyResults`, with `verifyResult`
 *   as the aggregate (`ok: true`, empty `label`, `perLabelResults`),
 *   exactly as `createVerifiedHandler` reports it.
 * - Caller configuration errors throw before any network happens:
 *   an invalid sign configuration (via `signRequest`), an invalid
 *   verify configuration (via the pre-flight dry run below), a bad
 *   `maxBodyBytes`, or a `verify.request` the caller tried to supply
 *   (the helper anchors `;req` to the request it just signed). In
 *   multi-label mode, an illegal label policy — an empty,
 *   duplicate, or non-string `requiredLabels` entry, no key source
 *   at all, or a verification option left on the outer `verify`
 *   object — likewise throws before any network happens.
 * - Fetch-layer errors (DNS, connection refused, TLS, a GET with a
 *   body) pass through untouched, unwrapped.
 * - Cancellation: pass an `AbortSignal` as `init.signal` — the same
 *   signal the request is sent with and the body is read under. A
 *   signal already aborted throws `verifiedFetch: request aborted`
 *   before any network happens (the `verifiedFetch` wording of the
 *   `webhook delivery aborted` shape `deliverSettlementWebhook`
 *   uses, backlog #112); an abort while the fetch is in flight
 *   passes the fetch's own abort error through untouched, never
 *   wrapped as a verification failure; an abort while the response
 *   body is streaming cancels the reader and throws the signal's
 *   abort reason. A non-`AbortSignal` value is a configuration
 *   error, thrown before any network happens. Without a signal,
 *   `opts.timeoutMs` (backlog #1460) bounds the fetch instead:
 *   once the deadline elapses the fetch is aborted and the call
 *   rejects with `verifiedFetch: request timed out after
 *   <timeoutMs>ms`; with both, whichever fires first ends the
 *   fetch, and a caller abort is reported as the fetch's own abort
 *   error, never as a timeout. The deadline bounds the fetch only
 *   (time to first response), not the body read, and the timer is
 *   cleared as soon as the fetch settles.
 *
 * Honest scope limits (see also SECURITY.md):
 * - The body is returned as a UTF-8 string by default
 *   (`responseBody: "text"`): pass `responseBody: "bytes"` when the
 *   peer answers with binary (a PDF statement, a protobuf
 *   settlement receipt) and the raw `Buffer` is returned instead,
 *   byte-for-byte, with no decode at all. Verification runs over
 *   the exact raw bytes in both modes (the `content-digest` check
 *   recomputes over them), so a lossy UTF-8 decode can never make
 *   an unverified body look verified — but in text mode a binary
 *   payload is still mangled on the way out, so callers that need
 *   the bytes must ask for `"bytes"`.
 * - `maxBodyBytes` (default `DEFAULT_MAX_BODY_BYTES`, 1 MiB, the
 *   same value and semantics as `createVerifiedHandler`) bounds the
 *   response body before any verification runs: an over-long body is
 *   rejected, never truncated into a digest check. Over the stream
 *   path the reader is cancelled as soon as the cap is passed, so
 *   the peer cannot make the client buffer an unbounded body; the
 *   `arrayBuffer()` fallback (for doubles that expose no stream)
 *   reads fully and then enforces the cap, so it bounds what is
 *   verified but not what is buffered — prefer a real `Response`.
 * - This helper does not replace TLS, and the signing key stays the
 *   caller's: the key is never sent, logged, or stored here.
 * - A fetch `Response` carries no trailers, so a covered `;tr`
 *   component cannot verify through this helper, exactly as through
 *   `fromFetchResponse` — use `fromNodeResponse` when trailers
 *   matter.
 * - Redirects are not followed by default (backlog #1413):
 *   `opts.redirect` defaults to `"error"`, so a 3xx response makes
 *   the underlying fetch reject — a fetch-layer error, passed
 *   through untouched — instead of silently carrying the signed
 *   request headers to another origin and verifying the stranger's
 *   response against the original request. Pass `"follow"` to allow
 *   following (the policy is forwarded to the fetch implementation,
 *   default or injected), `"manual"` to receive the 3xx response
 *   itself for verification, and `allowCrossOriginRedirect: true`
 *   to also accept a followed redirect that lands on a different
 *   origin — without it, a response whose final URL (the native
 *   `Response.url`, exposed as `finalUrl` on the result) has a
 *   different origin than the requested URL is refused before any
 *   verification runs. Pass `maxRedirects` with `"follow"` to cap
 *   how many hops the helper follows itself (backlog #1617): it
 *   passes `"manual"` to the fetch implementation and walks the
 *   chain hop by hop, rejecting with a pinned message instead of
 *   silently truncating once the cap is hit — a cap passed with
 *   `"error"` or `"manual"` is a configuration error, and omitting
 *   it keeps the implementation's own limit (the default fetch
 *   follows up to 20). A caller-supplied `init.redirect` is a
 *   configuration error: the redirect policy lives on `opts`,
 *   never in `init`, so it can never be silently dropped again.
 *   The response signature is still verified against the request
 *   this call signed: a `;req` component binds to the original
 *   URL, so a peer that covered `;req` components over the
 *   redirected request fails verification when the redirect
 *   changed what was requested — the failure is loud, never a
 *   silent pass. Honest limit: with `"follow"` the signed request
 *   headers have already been sent to the redirect target by the
 *   underlying fetch, so the cross-origin refusal protects which
 *   response is trusted, not which hosts see the signature
 *   headers — the default `"error"` never sends them anywhere but
 *   the requested URL.
 */

import {
  joinHeaderValues,
  type RequestLike,
} from "./components.js";
import { VerifyError } from "./errors.js";
import {
  DEFAULT_MAX_BODY_BYTES,
  fromFetchResponse,
  type FetchResponseLike,
} from "./nodeHttp.js";
import {
  verifyAllResponseLabels,
  verifyAllResponseLabelsAsync,
  verifyResponse,
  verifyResponseAsync,
  type VerifyAllResponseOptions,
  type VerifyAllResponseOptionsAsync,
  type VerifyResponseOptions,
  type VerifyResponseOptionsAsync,
} from "./response.js";
import { assertNoUnknownOptions, signRequest, type SignOptions } from "./sign.js";
import type { VerifyResult } from "./verify.js";

/**
 * The `VerifiedFetchOptions` field names (backlog #1251). The
 * nested `sign` / `verify` objects are scanned where they are
 * consumed — `signRequest` / `verifyResponse` /
 * `verifyAllResponseLabels` run their own unknown-option check, and
 * the pre-flight dry runs below run them before any network
 * happens — so this list only guards the helper's own boundary.
 */
const VERIFIED_FETCH_OPTION_KEYS: readonly string[] = [
  "sign",
  "verify",
  "fetchImpl",
  "timeoutMs",
  "maxBodyBytes",
  "responseBody",
  "redirect",
  "allowCrossOriginRedirect",
  "maxRedirects",
];

/**
 * Signing options for `verifiedFetch`: exactly the options
 * `signRequest` takes (`key` / `alg` / `label` / `keyId` /
 * `coveredComponents` / `created` / `expires` / `nonce` / `tag` /
 * `contentDigestAlg` / `structuredFieldTypes`), passed through
 * unchanged, so the request signature follows exactly the rules
 * `signRequest` documents — including its default covered components
 * (`@method`, `@authority`, `@path`, plus `content-digest` when the
 * request has a body).
 */
export type VerifiedFetchSignOptions = SignOptions;

/**
 * Verification options for `verifiedFetch`: exactly the options
 * `verifyResponse` takes, minus `request` — the helper supplies the
 * request it just signed, so callers never pass one (and a
 * caller-supplied request could bind the response signature to a
 * request nobody sent). Everything else (`key` / `keyResolver` /
 * `candidateKeys` / `expectedKeyId` / `expectedTag` / freshness
 * windows / `replayCache` / …) is passed through unchanged, so the
 * response verification follows exactly the rules `verifyResponse`
 * documents. To bind the response to the triggering request, the
 * peer covers a `;req` component (e.g. `"@method";req`); it resolves
 * against the request this call sent.
 *
 * Multi-label responses (backlog #1105): set `verifyAllLabels` to
 * verify every signature on the response with
 * `verifyAllResponseLabels` instead — the client-side mirror of the
 * `createVerifiedHandler` multi-label mode (#1090), for the
 * merchant-ed25519-signs / gateway-hmac-appends settlement flow.
 * The value is exactly the `VerifyAllResponseOptions` the response
 * API takes, minus `request` (anchored by this helper as above):
 * per-label keys / resolvers / candidate lists (`keys` /
 * `keyResolvers` / `candidateKeysByLabel`), per-label freshness
 * windows and pins, and `requiredLabels` — the label list: every
 * label named there that never appears on the wire is a synthetic
 * `MISSING_REQUIRED_LABEL` failure, so a stripped co-signature can
 * never pass. The mode is fail-closed: every label must pass, and
 * the first failing label's code / reason / label is thrown as the
 * `VerifyError`, with the full per-label array attached to the error
 * as `verifyResults` (and to a successful result as `verifyResults`)
 * so a bad gateway signature never hides the merchant signature
 * that verified. An unsigned response in this mode yields no results
 * at all, which must not pass vacuously — it throws
 * `MISSING_SIGNATURE_INPUT` like the single-label path. A caller
 * that sets `verifyAllLabels` must put *every* verification option
 * inside it: any other field on the outer `verify` object (`key`,
 * `now`, …) is rejected as a configuration error before any network
 * happens, because it would otherwise be silently ignored — the
 * multi-label options object is self-contained, exactly as in
 * `createVerifiedHandler`.
 */
export type VerifiedFetchVerifyOptions = Omit<
  VerifyResponseOptions,
  "request"
> & {
  /**
   * Multi-label verification options. When present, the response is
   * verified with `verifyAllResponseLabels` (see the
   * `VerifiedFetchVerifyOptions` documentation); when absent, the
   * existing single-label `verifyResponse` behavior is unchanged.
   */
  verifyAllLabels?: Omit<VerifyAllResponseOptions, "request">;
  /**
   * Async verification options (backlog #1475). When present, the
   * response is verified with `verifyResponseAsync` — or, when
   * `verifyAllLabels` is set inside it, with
   * `verifyAllResponseLabelsAsync` — so the `keyResolver` (and, in
   * multi-label mode, the per-label `keyResolvers`) may be
   * asynchronous: a JWKS endpoint fetched on demand, a Vault, a
   * KMS. A synchronous resolver keeps working here too
   * (`AsyncKeyResolver` accepts a sync return), exactly as through
   * `verifyResponseAsync` itself. This is the client-side mirror of
   * the `createVerifiedFetchHandlerAsync` split (#1466): the async
   * entry points are the superset, the sync ones stay untouched.
   *
   * Fail-closed shape, mirroring the multi-label rule: setting
   * `verifyAsync` means *every* verification option goes inside
   * it — any other field left on the outer `verify` object is
   * rejected before any network happens, because the sync path
   * never reads it — and `verifyAsync` and the sync
   * `verifyAllLabels` are mutually exclusive (multi-label async
   * options go in `verifyAsync.verifyAllLabels`, never both). The
   * pre-flight dry run is awaited the same way the live call is:
   * the single-label dry run is over the synthetic unsigned
   * response and never calls the resolver; the multi-label dry run
   * may consult the dry-run label's resolver once for the bogus
   * signature, as the sync multi-label dry run may.
   */
  verifyAsync?: Omit<VerifyResponseOptionsAsync, "request"> & {
    /**
     * Multi-label async verification options. When present, the
     * response is verified with `verifyAllResponseLabelsAsync`
     * instead — the async mirror of `verifyAllLabels` above, with
     * the same fail-closed rules: every verification option goes
     * inside it, and any other field left on the `verifyAsync`
     * object is rejected before any network happens.
     */
    verifyAllLabels?: Omit<VerifyAllResponseOptionsAsync, "request">;
  };
};

/**
 * The redirect policy `verifiedFetch` forwards to the fetch
 * implementation (backlog #1413): the same three values the global
 * `fetch` accepts. `"error"` (the default) makes the fetch reject
 * on a redirect instead of following it; `"manual"` returns the 3xx
 * response itself, unverified until `verifyResponse` runs over it;
 * `"follow"` follows the redirect, subject to the cross-origin
 * refusal below. The policy is an `opts` field, never an `init`
 * field: `init.redirect` is a configuration error.
 */
export type VerifiedFetchRedirect = "follow" | "error" | "manual";

/**
 * The `fetch()` `Response` fields `verifiedFetch` actually reads.
 * The global `fetch` (Node ≥ 20) returns objects satisfying this
 * shape; plain test doubles do too. `status` is required here (a
 * missing status is a fetch-layer defect, not a verifiable response),
 * and `body` is the web stream the cap is enforced over — a double
 * that exposes no stream falls back to `arrayBuffer()` (see
 * `readResponseBodyCapped`).
 */
export interface VerifiedFetchResponse extends FetchResponseLike {
  /** The response status code — the field a covered `@status` binds. */
  status: number;
  /** Read the whole body as bytes (fallback when `body` is absent). */
  arrayBuffer(): Promise<ArrayBuffer>;
  /**
   * The final URL the response was fetched from, after any
   * redirects — the native `Response.url` (backlog #1413). The
   * default fetch always reports it; a double that reports none
   * leaves `verifiedFetch` to fall back to the requested URL, and
   * the cross-origin refusal cannot be checked on that path. Only
   * read when `redirect` is `"follow"` (or a custom `fetchImpl`
   * followed one on its own): with the default `"error"` the fetch
   * rejects before any response exists to report a URL.
   */
  url?: string;
  /**
   * The response body stream, when the implementation exposes one
   * (a real `fetch` `Response` always does, except for responses
   * with no body, where it is `null`). Typed as `Response["body"]`
   * — the same stream type the global `fetch` returns — so a real
   * `Response` always satisfies this interface and no structural
   * re-declaration can drift from it. Read through a reader so the
   * cap can stop the peer mid-body; `null` / absent means "no body
   * stream", and the helper falls back to `arrayBuffer()`.
   */
  body?: Response["body"];
}

/**
 * The `fetch()` implementation `verifiedFetch` calls. The global
 * `fetch` (Node ≥ 20) satisfies this shape; pass a double to test
 * without a network, or to point the call at a non-global transport.
 * Called as `fetchImpl(url, { method, headers, body, signal, redirect })` with the
 * signed request's method, headers (including `signature-input` /
 * `signature` / `content-digest`), and body. `body` is omitted when
 * the request has none; `signal` is the caller's `init.signal` when
 * one was passed — or, when `timeoutMs` is set, the merged signal of
 * the deadline controller the helper builds (the caller's abort and
 * the deadline both fire it, so either can end a hung fetch) — so an
 * implementation that honors it can stop a hung request; an
 * implementation that ignores its signal cannot be force-stopped by
 * the caller, but a configured `timeoutMs` still ends the call on
 * the helper side (the deadline races the fetch promise itself).
 * `redirect` is the resolved redirect policy (`opts.redirect`, default `"error"`): an implementation
 * that follows redirects on its own must honor it, and one that
 * reports the final URL on the response (`Response.url`) lets the
 * cross-origin refusal run.
 */
export type VerifiedFetchFn = (
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string | Buffer | Uint8Array; signal?: AbortSignal; redirect?: VerifiedFetchRedirect },
) => Promise<VerifiedFetchResponse>;

/** The `fetch()` request `verifiedFetch` builds and signs. */
export interface VerifiedFetchInit {
  /**
   * HTTP method. Defaults to `"GET"`.
   *
   * There is deliberately no `redirect` field here (backlog
   * #1413): the redirect policy lives on `opts.redirect`, and a
   * `redirect` passed in `init` (the fetch-init spelling) is a
   * configuration error, thrown before any network happens — the
   * old shape silently dropped it while the default fetch followed
   * the redirect anyway.
   */
  method?: string;
  /**
   * Request headers: a `Headers` instance or a record (same
   * conventions as `RequestLike.headers`). Signature headers are
   * added by the signing step; a caller-supplied `signature-input`
   * / `signature` header is overwritten, never merged.
   */
  headers?: Headers | Record<string, string | string[] | undefined>;
  /** Request body. Defaults to none. A `Uint8Array` body is signed
   * over its exact bytes, like a string (UTF-8) or a `Buffer`
   * (backlog #1397). */
  body?: string | Buffer | Uint8Array;
  /**
   * Abort signal for the whole call (backlog #1112): forwarded to
   * the fetch implementation — the default global `fetch` and any
   * injected `fetchImpl` receive it — and watched while the
   * response body streams. A signal already aborted throws
   * `verifiedFetch: request aborted` before any network happens; an
   * abort in flight passes the fetch's abort error through
   * untouched; an abort while the body streams cancels the reader
   * and throws the signal's abort reason. Must be an `AbortSignal`
   * when present; anything else is a configuration error, thrown
   * before any network happens.
   */
  signal?: AbortSignal;
}

export interface VerifiedFetchOptions {
  /**
   * Signing options for the outgoing request (required — a
   * `verifiedFetch` call that does not sign is a plain `fetch`).
   */
  sign: VerifiedFetchSignOptions;
  /**
   * Verification options for the response (required — a
   * `verifiedFetch` call that does not verify is a plain `fetch`).
   */
  verify: VerifiedFetchVerifyOptions;
  /**
   * The fetch implementation to call. Defaults to the global
   * `fetch`. Inject a double to test without a network.
   */
  fetchImpl?: VerifiedFetchFn;
  /**
   * Maximum time in milliseconds the fetch may take (backlog
   * #1460). A hung gateway peer must not hold the call forever
   * when the caller passed no `init.signal`: once the deadline
   * elapses the fetch is aborted and the call rejects with
   * `verifiedFetch: request timed out after <timeoutMs>ms`. A
   * caller signal still works alongside it — whichever fires first
   * ends the fetch, and a caller abort is reported as the fetch's
   * own abort error, never as a timeout. The deadline bounds the
   * fetch only (time to first response): a slow body read after a
   * fast first response is still governed by the caller's signal
   * alone, and the timer is cleared as soon as the fetch settles,
   * so a settled call leaves no handle behind. This is a
   * client-side bound only: it does not extend the server's
   * verification window (`created` / `expires` / freshness options
   * still apply to the response once it arrives). Must be a
   * positive integer when present; anything else throws a
   * configuration `Error` at call time, before any network happens.
   */
  timeoutMs?: number;
  /**
   * Maximum response body size in bytes. A body larger than this is
   * rejected before any verification runs — the digest is never
   * computed over a truncated body. Defaults to
   * `DEFAULT_MAX_BODY_BYTES` (1 MiB, the same value as
   * `createVerifiedHandler`). Must be a positive integer; anything
   * else throws a configuration `Error` at call time, before any
   * network happens. A body exactly at the cap still verifies.
   */
  maxBodyBytes?: number;
  /**
   * How the response body is returned (backlog #1141). `"text"`
   * (default) decodes the verified bytes as UTF-8, exactly as
   * before — a binary payload decoded this way is mangled, so
   * callers that need the bytes must ask for `"bytes"`, which
   * returns the raw `Buffer` byte-for-byte with no decode at all.
   * The content-digest verification runs over the exact raw bytes
   * in both modes, so the choice only changes what the caller
   * receives, never what is verified. The `maxBodyBytes` cap is
   * enforced on the raw byte count in both modes. Anything other
   * than `"text"` / `"bytes"` throws a configuration `Error` at
   * call time, before any network happens.
   */
  responseBody?: "text" | "bytes";
  /**
   * The redirect policy for the fetch (backlog #1413). `"error"`
   * (the default) makes the fetch reject on a 3xx instead of
   * following it — the fail-closed default, so a signed request
   * is never silently carried to another origin. `"manual"`
   * returns the 3xx response itself for verification (an unsigned
   * one fails with `MISSING_SIGNATURE_INPUT`, like any unsigned
   * response). `"follow"` follows redirects, subject to the
   * cross-origin refusal below; the policy is forwarded to the
   * fetch implementation, default or injected. Anything else
   * throws a configuration `Error` at call time, before any
   * network happens.
   */
  redirect?: VerifiedFetchRedirect;
  /**
   * Whether a followed redirect may land on a different origin
   * than the requested URL (backlog #1413). Defaults to `false`:
   * a response whose final URL (`Response.url`, exposed as
   * `finalUrl` on the result) has a different origin than the
   * requested URL is refused with a configuration-style `Error`
   * before any verification runs. Pass `true` only when the
   * caller genuinely trusts the redirect target to answer for the
   * requested URL. Must be a boolean when present; anything else
   * throws a configuration `Error` at call time, before any
   * network happens. Only consulted when the final URL differs
   * from the requested URL — same-origin redirects never reach
   * this check.
   */
  allowCrossOriginRedirect?: boolean;
  /**
   * Maximum number of redirects to follow (backlog #1617). Only
   * meaningful with `redirect: "follow"`: with `"error"` or
   * `"manual"` it is a configuration error, thrown before any
   * network happens — a cap on a policy that never follows is a
   * caller contradiction, not a silent no-op. Must be a
   * non-negative integer when present (`0` refuses the first
   * 3xx); anything else throws a configuration `Error` at call
   * time, before any network happens. Omitted, the cap is the
   * implementation's own: the default fetch follows up to 20
   * (undici's default) and a custom `fetchImpl` follows whatever
   * it follows. When set, this helper takes over following
   * itself — it passes `"manual"` to the fetch implementation
   * and walks the chain hop by hop, counting each 3xx with a
   * usable `location` header, so the count is exact and the call
   * rejects with `verifiedFetch: redirect limit exceeded after
   * <n> redirect(s) — …` instead of silently truncating the
   * chain. The same signed request (method, headers, body) is
   * re-sent unchanged to each hop — exactly what the default
   * fetch does when it follows on its own — and verification
   * still anchors on the request this call signed. A 3xx with no
   * `location` header, or one whose `location` cannot be parsed
   * as a URL, ends the chain and is verified as the final
   * response, the same as `"manual"` would hand it back. A
   * configured `timeoutMs` bounds the whole chain, not each hop,
   * and each hop's body is read under the `maxBodyBytes` cap and
   * discarded. Honest limit: the cap counts only hops this
   * helper itself follows — a `fetchImpl` that follows redirects
   * on its own, ignoring the `"manual"` it is passed, bypasses
   * the count, exactly as it bypasses the cross-origin refusal
   * when it never reports a final URL.
   */
  maxRedirects?: number;
}

/**
 * What a successful `verifiedFetch` call returns. `Body` is the
 * response-body type for the requested `responseBody` mode:
 * `string` in the default text mode, `Buffer` in bytes mode.
 */
export interface VerifiedFetchResult<Body extends string | Buffer = string> {
  /**
   * The raw fetch response, for status / headers access. Its body
   * stream is already consumed by the helper — read `body` below,
   * do not call `arrayBuffer()` / `text()` on it again.
   */
  response: VerifiedFetchResponse;
  /**
   * The final URL the response was fetched from, after any
   * redirects (backlog #1413): the native `Response.url` when the
   * implementation reports one, else the URL of the final hop
   * (the requested URL when no redirect was followed).
   * With the default `redirect: "error"` this is always the
   * requested URL, since no redirect is ever followed; with
   * `"follow"` it is where the response actually came from, so
   * the caller can audit the landing origin before trusting the
   * body.
   */
  finalUrl: string;
  /**
   * The response body: decoded as a UTF-8 string in the default
   * text mode, the raw bytes as a `Buffer` in bytes mode (see
   * `VerifiedFetchOptions.responseBody`). Verification always runs
   * over the exact raw bytes, in both modes.
   */
  body: Body;
  /**
   * The response verification result. `ok` is always `true` here —
   * a failed verification throws `VerifyError` instead of returning
   * (see the module docstring). `label` / `keyId` / `alg` /
   * `nonce` / `tag` / `created` / `coveredComponents` are available
   * for logging and audit. In multi-label mode (`verify.verifyAllLabels`)
   * this is the aggregate result — `ok: true`, an empty `label` (no
   * single label owns it), and `perLabelResults` carrying each
   * label's own result, exactly as `createVerifiedHandler` reports
   * it; read `verifyResults` for the per-label array directly.
   */
  verifyResult: VerifyResult;
  /**
   * Per-label verification results, in wire order — set only in
   * multi-label mode (`verify.verifyAllLabels`). Each entry is one
   * label's own `VerifyResult` (`label` / `keyId` / `alg` /
   * `nonce` / `tag` / `created` / `coveredComponents`), so the
   * caller can audit every signer (merchant and gateway) without
   * re-parsing the `signature-input` header. Absent in single-label
   * mode, where `verifyResult` alone carries the one result.
   */
  verifyResults?: VerifyResult[];
}

/**
 * Synthetic unsigned response the verify pre-flight checks against.
 * It is never sent anywhere and carries no signature headers: it
 * only exists so `verifyResponse` runs every configuration
 * assertion it would run for a real response (key selection,
 * candidate lists, freshness windows, header limits, required
 * components, allowed algorithms, Structured Field types, clock
 * options) before returning `MISSING_SIGNATURE_INPUT` — without
 * touching the key resolver or the replay cache, which are only
 * consulted once a signature header parses. Mirrors
 * `VERIFY_OPTIONS_VALIDATION_REQUEST` in `nodeHttp.ts`, on the
 * response side.
 */
const VERIFY_OPTIONS_VALIDATION_RESPONSE = {
  status: 200,
  headers: {},
} as const;

/**
 * Validate `opts.verify` at call time, before any network happens —
 * the same level as the `maxBodyBytes` check and the `signRequest`
 * call that precedes the fetch: a misconfigured verifier must fail
 * here, never after the peer has already answered (where it would
 * surface as a `VerifyError` on a response the caller already paid
 * to fetch, or — worse — as a verification that never ran). The
 * exact verify path the helper will use is dry-run once — a
 * `verifyResponse` over the synthetic unsigned response above, with
 * the request this call just signed attached as `request` — so every
 * configuration check `verifyResponse` runs is exercised here, and
 * the expected `MISSING_SIGNATURE_INPUT` result is swallowed.
 *
 * One check cannot ride the dry run: `verifyRequest` only throws
 * "one of `key`, `keyResolver`, or `candidateKeys` must be provided"
 * after a signature header parses, so an unsigned response never
 * reaches it — a verifier with no key source at all is checked
 * explicitly here, with the same wording `verifyRequest` uses, so it
 * still fails at call time.
 *
 * The dry run has no side effects: it never calls the key resolver
 * and never touches the replay cache.
 */
function assertVerifyOptionsPreflight(
  verifyOpts: VerifiedFetchVerifyOptions,
  request: RequestLike,
): void {
  try {
    if (
      verifyOpts.key === undefined &&
      verifyOpts.keyResolver === undefined &&
      verifyOpts.candidateKeys === undefined
    )
      throw new Error(
        "verifyRequest: one of `key`, `keyResolver`, or `candidateKeys` must be provided",
      );
    const result = verifyResponse(
      {
        status: VERIFY_OPTIONS_VALIDATION_RESPONSE.status,
        headers: { ...VERIFY_OPTIONS_VALIDATION_RESPONSE.headers },
      },
      { ...verifyOpts, request },
    );
    if (result.ok || result.code !== "MISSING_SIGNATURE_INPUT")
      throw new Error(
        `dry-run verification returned unexpected result: ${result.ok ? "ok" : result.code ?? "no code"}`,
      );
  } catch (e) {
    if (
      e instanceof Error &&
      e.message.startsWith("verifiedFetch: invalid verify options:")
    )
      throw e;
    throw new Error(
      `verifiedFetch: invalid verify options: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
}

/**
 * Synthetic signed response the multi-label verify pre-flight checks
 * against. It is never sent anywhere: it only exists so
 * `verifyAllResponseLabels` runs every configuration assertion it
 * would run for a real response (per-label key selection, candidate
 * lists, freshness windows, header limits, required components,
 * Structured Field types, clock options) before returning failure
 * results for the bogus all-zero signature — without touching the
 * replay cache, which is only consulted for a signature carrying a
 * nonce. Mirrors `VERIFY_ALL_OPTIONS_VALIDATION_SIGNATURE_INPUT` /
 * `VERIFY_ALL_OPTIONS_VALIDATION_SIGNATURE` in `nodeHttp.ts`, on the
 * response side: the canned `signature-input` covers `@status` only
 * (no `;req`, so no triggering request is needed for the dry run),
 * and the label is swapped for the dry-run label below.
 */
const VERIFY_ALL_OPTIONS_VALIDATION_SIGNATURE_INPUT =
  'dryrun=("@status");created=1700000000';
const VERIFY_ALL_OPTIONS_VALIDATION_SIGNATURE =
  "dryrun=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:";

/**
 * Pick the label the multi-label dry run signs as: the first
 * required label when one is named (a required label with no key
 * source must fail the pre-flight, not the first live call), else
 * the first label named in a per-label key map, else `"dryrun"`.
 * Mirrors `dryRunLabelForVerifyAll` in `nodeHttp.ts`. The parameter
 * is the structural shape both the sync and the async multi-label
 * options satisfy — only the map keys are read, never the values —
 * so one function serves both pre-flights (backlog #1475).
 */
function dryRunLabelForVerifyAllResponse(
  allOpts: {
    requiredLabels?: readonly string[];
    keys?: Record<string, unknown>;
    keyResolvers?: Record<string, unknown>;
    candidateKeysByLabel?: Record<string, unknown>;
  },
): string {
  if (allOpts.requiredLabels !== undefined && allOpts.requiredLabels.length > 0)
    return allOpts.requiredLabels[0] as string;
  for (const map of [
    allOpts.keys,
    allOpts.keyResolvers,
    allOpts.candidateKeysByLabel,
  ]) {
    if (map !== undefined) {
      const first = Object.keys(map)[0];
      if (first !== undefined) return first;
    }
  }
  return "dryrun";
}

/**
 * Validate `opts.verify.verifyAllLabels` at call time, before any
 * network happens — the multi-label twin of
 * `assertVerifyOptionsPreflight`, mirroring `assertVerifyAllOptions`
 * in `nodeHttp.ts` for the client side. A misconfigured multi-label
 * verifier must fail here, never after the peer has already answered
 * (where it would surface as a `VerifyError` on a response the
 * caller already paid to fetch, or — worse — as a verification that
 * never ran). The exact verify path the helper will use is dry-run
 * once — a `verifyAllResponseLabels` over the synthetic signed
 * response above, with the request this call just signed attached
 * as `request` — so every configuration check
 * `verifyAllResponseLabels` / `verifyRequest` runs is exercised
 * here, and the expected failure results are swallowed.
 *
 * Three checks cannot ride the dry run and are explicit, with the
 * same wording the response / handler side uses: a verifier with no
 * key source at all; an empty `requiredLabels` (omit it to require
 * every label present on the wire); and any verification option left
 * on the outer `verify` object, which the multi-label path never
 * reads — silently ignoring a caller's `key` or `now` would be worse
 * than rejecting it.
 *
 * The dry run has one accepted side effect: a `keyResolver` for the
 * dry-run label may be consulted once for the bogus signature, as in
 * the handler's dry run. It never touches the replay cache (the
 * canned signature carries no nonce).
 */
function assertVerifyAllOptionsPreflight(
  verifyOpts: VerifiedFetchVerifyOptions,
  request: RequestLike,
): void {
  try {
    const allOpts = verifyOpts.verifyAllLabels;
    if (allOpts === null || typeof allOpts !== "object")
      throw new Error(
        `verifyAllLabels must be an object, got ${allOpts === null ? "null" : typeof allOpts}`,
      );
    const outerKeys = Object.keys(verifyOpts).filter(
      (k) => k !== "verifyAllLabels",
    );
    if (outerKeys.length > 0)
      throw new Error(
        `verifyAllLabels is set: pass every verification option inside verifyAllLabels — ` +
          `outer verify option${outerKeys.length === 1 ? "" : "s"} ${outerKeys.map((k) => `"${k}"`).join(", ")} ${outerKeys.length === 1 ? "is" : "are"} never read in multi-label mode`,
      );
    if (
      allOpts.key === undefined &&
      allOpts.keyResolver === undefined &&
      allOpts.candidateKeys === undefined &&
      allOpts.keys === undefined &&
      allOpts.keyResolvers === undefined &&
      allOpts.candidateKeysByLabel === undefined
    )
      throw new Error(
        "verifyRequest: one of `key`, `keyResolver`, or `candidateKeys` must be provided",
      );
    if (
      allOpts.requiredLabels !== undefined &&
      allOpts.requiredLabels.length === 0
    )
      throw new Error(
        "verifyAllLabels: `requiredLabels` must not be empty — omit it to require every label present on the wire",
      );
    const label = dryRunLabelForVerifyAllResponse(allOpts);
    const results = verifyAllResponseLabels(
      {
        status: VERIFY_OPTIONS_VALIDATION_RESPONSE.status,
        headers: {
          "signature-input":
            VERIFY_ALL_OPTIONS_VALIDATION_SIGNATURE_INPUT.replace(
              "dryrun",
              label,
            ),
          signature: VERIFY_ALL_OPTIONS_VALIDATION_SIGNATURE.replace(
            "dryrun",
            label,
          ),
        },
        body: "",
      },
      { ...allOpts, request },
    );
    if (results.length > 0 && results.every((r) => r.ok))
      throw new Error(
        "dry-run verification returned unexpected result: ok",
      );
  } catch (e) {
    if (
      e instanceof Error &&
      e.message.startsWith("verifiedFetch: invalid verify options:")
    )
      throw e;
    throw new Error(
      `verifiedFetch: invalid verify options: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
}

/**
 * Validate `opts.verify.verifyAsync` at call time, before any
 * network happens — the async twin of `assertVerifyOptionsPreflight`
 * (backlog #1475), mirroring it step for step with
 * `verifyResponseAsync` in place of `verifyResponse`. A
 * misconfigured async verifier must fail here, never after the peer
 * has already answered. When `verifyAllLabels` is set inside
 * `verifyAsync` this delegates to
 * `assertVerifyAllOptionsPreflightAsync` and returns — the
 * multi-label async mode has its own pre-flight, exactly as the
 * sync dispatch routes on `verifyAllLabels`.
 *
 * The same two checks cannot ride the dry run and are explicit,
 * with the same wording the sync side uses: a verifier with no key
 * source at all, and any verification option left on the outer
 * `verify` object, which the async path never reads — silently
 * ignoring a caller's `key` or `now` would be worse than rejecting
 * it. The dry run has no side effects: it never calls the key
 * resolver and never touches the replay cache.
 */
async function assertVerifyOptionsPreflightAsync(
  verifyOpts: VerifiedFetchVerifyOptions,
  request: RequestLike,
): Promise<void> {
  try {
    const asyncOpts = verifyOpts.verifyAsync;
    if (asyncOpts === null || typeof asyncOpts !== "object")
      throw new Error(
        `verifyAsync must be an object, got ${asyncOpts === null ? "null" : typeof asyncOpts}`,
      );
    const outerKeys = Object.keys(verifyOpts).filter(
      (k) => k !== "verifyAsync",
    );
    if (outerKeys.length > 0)
      throw new Error(
        `verifyAsync is set: pass every verification option inside verifyAsync — ` +
          `outer verify option${outerKeys.length === 1 ? "" : "s"} ${outerKeys.map((k) => `"${k}"`).join(", ")} ${outerKeys.length === 1 ? "is" : "are"} never read in async mode`,
      );
    if (asyncOpts.verifyAllLabels !== undefined) {
      await assertVerifyAllOptionsPreflightAsync(verifyOpts, request);
      return;
    }
    if (
      asyncOpts.key === undefined &&
      asyncOpts.keyResolver === undefined &&
      asyncOpts.candidateKeys === undefined
    )
      throw new Error(
        "verifyRequest: one of `key`, `keyResolver`, or `candidateKeys` must be provided",
      );
    // `verifyAllLabels` is not a `verifyResponseAsync` option: it is
    // stripped here so an explicitly-`undefined` value cannot trip
    // the unknown-option check the dry run runs (the multi-label
    // branch above already handled a set value).
    const { verifyAllLabels: _verifyAllLabels, ...singleOpts } = asyncOpts;
    void _verifyAllLabels;
    const result = await verifyResponseAsync(
      {
        status: VERIFY_OPTIONS_VALIDATION_RESPONSE.status,
        headers: { ...VERIFY_OPTIONS_VALIDATION_RESPONSE.headers },
      },
      { ...singleOpts, request },
    );
    if (result.ok || result.code !== "MISSING_SIGNATURE_INPUT")
      throw new Error(
        `dry-run verification returned unexpected result: ${result.ok ? "ok" : result.code ?? "no code"}`,
      );
  } catch (e) {
    if (
      e instanceof Error &&
      e.message.startsWith("verifiedFetch: invalid verify options:")
    )
      throw e;
    throw new Error(
      `verifiedFetch: invalid verify options: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
}

/**
 * Validate `opts.verify.verifyAsync.verifyAllLabels` at call time,
 * before any network happens — the async twin of
 * `assertVerifyAllOptionsPreflight` (backlog #1475), mirroring it
 * step for step with `verifyAllResponseLabelsAsync` in place of
 * `verifyAllResponseLabels`. A misconfigured multi-label async
 * verifier must fail here, never after the peer has already
 * answered.
 *
 * Four checks cannot ride the dry run and are explicit, with the
 * same wording the sync side uses: a verifier with no key source at
 * all; an empty `requiredLabels` (omit it to require every label
 * present on the wire); any verification option left on the outer
 * `verify` object, which the async path never reads; and any
 * verification option left on the `verifyAsync` object outside
 * `verifyAllLabels`, which the multi-label async path never reads.
 *
 * The dry run has one accepted side effect: a `keyResolver` for the
 * dry-run label may be consulted once for the bogus signature, as in
 * the sync multi-label dry run — awaited here, so a slow resolver
 * cannot leave the pre-flight hanging. It never touches the replay
 * cache (the canned signature carries no nonce).
 */
async function assertVerifyAllOptionsPreflightAsync(
  verifyOpts: VerifiedFetchVerifyOptions,
  request: RequestLike,
): Promise<void> {
  try {
    const asyncOpts = verifyOpts.verifyAsync;
    if (asyncOpts === null || typeof asyncOpts !== "object")
      throw new Error(
        `verifyAsync must be an object, got ${asyncOpts === null ? "null" : typeof asyncOpts}`,
      );
    const outerKeys = Object.keys(verifyOpts).filter(
      (k) => k !== "verifyAsync",
    );
    if (outerKeys.length > 0)
      throw new Error(
        `verifyAsync is set: pass every verification option inside verifyAsync — ` +
          `outer verify option${outerKeys.length === 1 ? "" : "s"} ${outerKeys.map((k) => `"${k}"`).join(", ")} ${outerKeys.length === 1 ? "is" : "are"} never read in async mode`,
      );
    const allOpts = asyncOpts.verifyAllLabels;
    if (allOpts === null || typeof allOpts !== "object")
      throw new Error(
        `verifyAllLabels must be an object, got ${allOpts === null ? "null" : typeof allOpts}`,
      );
    const asyncOuterKeys = Object.keys(asyncOpts).filter(
      (k) => k !== "verifyAllLabels",
    );
    if (asyncOuterKeys.length > 0)
      throw new Error(
        `verifyAllLabels is set: pass every verification option inside verifyAllLabels — ` +
          `async verify option${asyncOuterKeys.length === 1 ? "" : "s"} ${asyncOuterKeys.map((k) => `"${k}"`).join(", ")} ${asyncOuterKeys.length === 1 ? "is" : "are"} never read in multi-label mode`,
      );
    if (
      allOpts.key === undefined &&
      allOpts.keyResolver === undefined &&
      allOpts.candidateKeys === undefined &&
      allOpts.keys === undefined &&
      allOpts.keyResolvers === undefined &&
      allOpts.candidateKeysByLabel === undefined
    )
      throw new Error(
        "verifyRequest: one of `key`, `keyResolver`, or `candidateKeys` must be provided",
      );
    if (
      allOpts.requiredLabels !== undefined &&
      allOpts.requiredLabels.length === 0
    )
      throw new Error(
        "verifyAllLabels: `requiredLabels` must not be empty — omit it to require every label present on the wire",
      );
    const label = dryRunLabelForVerifyAllResponse(allOpts);
    const results = await verifyAllResponseLabelsAsync(
      {
        status: VERIFY_OPTIONS_VALIDATION_RESPONSE.status,
        headers: {
          "signature-input":
            VERIFY_ALL_OPTIONS_VALIDATION_SIGNATURE_INPUT.replace(
              "dryrun",
              label,
            ),
          signature: VERIFY_ALL_OPTIONS_VALIDATION_SIGNATURE.replace(
            "dryrun",
            label,
          ),
        },
        body: "",
      },
      { ...allOpts, request },
    );
    if (results.length > 0 && results.every((r) => r.ok))
      throw new Error(
        "dry-run verification returned unexpected result: ok",
      );
  } catch (e) {
    if (
      e instanceof Error &&
      e.message.startsWith("verifiedFetch: invalid verify options:")
    )
      throw e;
    throw new Error(
      `verifiedFetch: invalid verify options: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
}

/**
 * Resolve `opts.redirect` (backlog #1413): the default is
 * `"error"` — fail-closed, so a caller that never thought about
 * redirects gets no silent following — and anything outside the
 * three fetch values is a configuration error, thrown before any
 * network happens, like the other `opts` guards.
 */
function assertRedirect(value: unknown): VerifiedFetchRedirect {
  if (value === undefined) return "error";
  if (value === "follow" || value === "error" || value === "manual")
    return value;
  throw new Error(
    `verifiedFetch: opts.redirect must be "follow", "error", or "manual", got ${JSON.stringify(value) ?? String(value)}`,
  );
}

/**
 * Resolve `opts.allowCrossOriginRedirect` (backlog #1413): the
 * default is `false` — a followed redirect that lands on a
 * different origin is refused — and a non-boolean value is a
 * configuration error, thrown before any network happens.
 */
function assertAllowCrossOriginRedirect(value: unknown): boolean {
  if (value === undefined) return false;
  if (typeof value === "boolean") return value;
  throw new Error(
    `verifiedFetch: opts.allowCrossOriginRedirect must be a boolean, got ${typeof value}`,
  );
}

/**
 * Resolve `opts.maxRedirects` (backlog #1617): only meaningful
 * with `redirect: "follow"` — with `"error"` or `"manual"` a cap
 * is a caller contradiction and a configuration error, like the
 * other `opts` guards. A non-negative integer when present;
 * anything else is a configuration error, thrown before any
 * network happens.
 */
function assertMaxRedirects(
  value: unknown,
  redirect: VerifiedFetchRedirect,
): number | undefined {
  if (value === undefined) return undefined;
  if (!Number.isInteger(value) || (value as number) < 0)
    throw new Error(
      `verifiedFetch: opts.maxRedirects must be a non-negative integer, got ${String(value)}`,
    );
  if (redirect !== "follow")
    throw new Error(
      `verifiedFetch: opts.maxRedirects only applies with opts.redirect "follow", got redirect ${JSON.stringify(redirect)} — pass "follow" to cap the redirects, or drop maxRedirects`,
    );
  return value as number;
}

/**
 * Whether a status is a redirect the fetch spec follows (backlog
 * #1617): 301, 302, 303, 307, 308. Any other 3xx is not followed
 * even under `redirect: "follow"` — it is verified as the final
 * response, the same as `"manual"` would hand it back.
 */
function isRedirectStatus(status: number): boolean {
  return (
    status === 301 ||
    status === 302 ||
    status === 303 ||
    status === 307 ||
    status === 308
  );
}

/**
 * The `location` header of a fetch response (backlog #1617): the
 * first `location` entry, case-insensitive, over the `[name,
 * value]` pairs `FetchResponseLike.headers` exposes — a real
 * `Headers` instance and a plain pair list both work, and no
 * `.get()` is assumed. `undefined` when the response carries no
 * `location` header, which ends the redirect chain.
 */
function redirectLocation(res: VerifiedFetchResponse): string | undefined {
  for (const [name, value] of res.headers) {
    if (name.toLowerCase() === "location") return value;
  }
  return undefined;
}

/**
 * Resolve a redirect target against the URL it was fetched from
 * (backlog #1617): relative targets resolve against the current
 * hop, absolute ones stand on their own — the `URL`
 * constructor's own rule. `undefined` when the target cannot be
 * parsed, which ends the chain (the 3xx is verified as the final
 * response) instead of failing the call on a peer's malformed
 * header.
 */
function resolveRedirectTarget(
  currentUrl: string,
  location: string,
): string | undefined {
  try {
    return new URL(location, currentUrl).toString();
  } catch {
    return undefined;
  }
}

/**
 * Whether two URLs sit on different origins (backlog #1413): the
 * `URL.origin` comparison, so a different port or scheme counts as
 * cross-origin, exactly as the fetch spec treats it. An
 * unparseable URL fails closed — treated as a different origin —
 * so a response whose final URL cannot even be parsed is refused
 * rather than trusted on a guess.
 */
function redirectTargetOriginDiffers(
  requestedUrl: string,
  finalUrl: string,
): boolean {
  try {
    return new URL(finalUrl).origin !== new URL(requestedUrl).origin;
  } catch {
    return true;
  }
}

/**
 * Normalize an init `Headers` instance into the `RequestLike.headers`
 * record shape: names lowercased, entries grouped by name, each group
 * combined via `joinHeaderValues` — the exact convention
 * `fromFetchResponse` applies to a `Response`'s headers, so a header
 * the caller passes as a `Headers` instance and the same header as
 * the peer returns it can never diverge on multi-value fields.
 */
function normalizeInitHeaders(
  headers: Headers | Record<string, string | string[] | undefined>,
): Record<string, string | string[] | undefined> {
  if (headers instanceof Headers) {
    const grouped = new Map<string, string[]>();
    for (const [name, value] of headers.entries()) {
      const lower = name.toLowerCase();
      const list = grouped.get(lower);
      if (list) list.push(value);
      else grouped.set(lower, [value]);
    }
    const out: Record<string, string> = {};
    for (const [name, values] of grouped) {
      out[name] = joinHeaderValues(values);
    }
    return out;
  }
  return headers as Record<string, string | string[] | undefined>;
}

/**
 * The abort error for a signal that fired while the response body
 * was streaming: the signal's own reason when it is an `Error`
 * (a plain `controller.abort()` yields the standard `AbortError`
 * `DOMException`), else a fresh `AbortError` — so the caller sees
 * the abort the way the fetch itself would have reported it, never
 * wrapped as a verification failure.
 */
function abortError(signal: AbortSignal): Error {
  return signal.reason instanceof Error
    ? signal.reason
    : new DOMException("The operation was aborted", "AbortError");
}

/**
 * Await one `reader.read()` unless the signal aborts first: on
 * abort the reader is cancelled — so the pending read settles and
 * the peer stops streaming — and the signal's abort reason is
 * thrown. The listener is removed once the read settles either way,
 * so a completed call leaves no listener behind.
 *
 * A cancelled read resolves `done: true` as the cancel settles it,
 * so the race can settle with that resolved read instead of the
 * abort rejection: the post-race `signal.aborted` check makes the
 * caller's abort win either way — a body that only arrived because
 * the reader was cancelled must never verify.
 */
async function readWithAbort(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  signal: AbortSignal,
): Promise<ReadableStreamReadResult<Uint8Array>> {
  let onAbort: (() => void) | undefined;
  try {
    const result = await Promise.race([
      reader.read(),
      new Promise<never>((_resolve, reject) => {
        onAbort = () => {
          // Cancel first so the pending read settles; the rejection
          // below is what the caller sees, whether the cancel
          // itself succeeds or not.
          void reader.cancel().then(
            () => reject(abortError(signal)),
            () => reject(abortError(signal)),
          );
        };
        signal.addEventListener("abort", onAbort, { once: true });
      }),
    ]);
    if (signal.aborted) throw abortError(signal);
    return result;
  } finally {
    if (onAbort !== undefined) signal.removeEventListener("abort", onAbort);
  }
}

/**
 * Read the response body under the cap, as exact raw bytes.
 *
 * Over the stream path the reader is cancelled as soon as the
 * accumulated size passes `maxBodyBytes`, so the peer cannot make
 * the client buffer an unbounded body — the buffered prefix is
 * discarded and the cap error thrown, before any verification runs.
 * When the response exposes no body stream (`body` null or absent —
 * a bodyless response, or a double that only implements
 * `arrayBuffer()`), the whole body is read and the cap enforced
 * after: the cap still bounds what is verified, never what is
 * buffered, so a real `Response` is preferred for untrusted peers.
 * A body exactly at the cap is accepted.
 *
 * When `signal` is passed, each stream read races against it: an
 * abort while waiting cancels the reader and throws the signal's
 * abort reason (see `readWithAbort`), and an abort noticed between
 * reads does the same — so a hung peer cannot hold the call past
 * the caller's cancellation. The `arrayBuffer()` fallback has no
 * stream to cancel, so it is not raced; it still runs under the
 * cap, and the pre-abort fail-fast in `verifiedFetch` already
 * rejects a signal that was aborted before the fetch.
 */
async function readResponseBodyCapped(
  res: VerifiedFetchResponse,
  maxBodyBytes: number,
  signal?: AbortSignal,
): Promise<Buffer> {
  const stream = res.body;
  if (stream !== undefined && stream !== null) {
    const reader = stream.getReader();
    const chunks: Buffer[] = [];
    let size = 0;
    try {
      for (;;) {
        if (signal?.aborted) {
          await reader.cancel();
          throw abortError(signal);
        }
        const { done, value } =
          signal === undefined
            ? await reader.read()
            : await readWithAbort(reader, signal);
        if (done) break;
        if (value === undefined) continue;
        const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
        size += buf.length;
        if (size > maxBodyBytes) {
          await reader.cancel();
          throw new Error(
            `verifiedFetch: response body exceeds maxBodyBytes (${maxBodyBytes} bytes); the body is rejected before verification, not truncated`,
          );
        }
        chunks.push(buf);
      }
    } finally {
      // `releaseLock` throws when a read is still pending — which is
      // exactly the state an abort rejection can leave behind if it
      // won the race before the cancelled read settled. Swallow
      // that, so the abort error surfaces, not a lock error; the
      // reader and its stream are discarded with the call either way.
      try {
        reader.releaseLock();
      } catch {
        // Pending read already rejected by the abort; nothing to do.
      }
    }
    return Buffer.concat(chunks);
  }
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > maxBodyBytes)
    throw new Error(
      `verifiedFetch: response body exceeds maxBodyBytes (${maxBodyBytes} bytes); the body is rejected before verification, not truncated`,
    );
  return buf;
}

/**
 * Sign a request, fetch it, and verify the signed response — one
 * call for the whole client round-trip.
 *
 * Steps, in order: build the request from `input` + `init`; sign it
 * with `signRequest` (`opts.sign`); validate the verifier with the
 * pre-flight dry run (`opts.verify` — or, when
 * `opts.verify.verifyAllLabels` is set, the multi-label pre-flight
 * over `verifyAllResponseLabels`); fetch it (`opts.fetchImpl`,
 * defaulting to the global `fetch`); read the response body under
 * `opts.maxBodyBytes`; adapt it with `fromFetchResponse` (the request
 * just signed attached as `request`, so covered `;req` components
 * bind the response signature to it); verify it with
 * `verifyResponse` — or, in multi-label mode, with
 * `verifyAllResponseLabels`, requiring every label to pass. Returns
 * `{ response, body, verifyResult, finalUrl }` on a verified response (plus
 * `verifyResults` in multi-label mode); `body` is a UTF-8 string by
 * default, or the raw `Buffer` when `opts.responseBody` is
 * `"bytes"`. Throws `VerifyError` on a
 * failed verification — in multi-label mode the first failing
 * label's code / reason / label, with the full per-label array
 * attached to the error as `verifyResults`.
 *
 * Fail-fast configuration errors (thrown, before any network):
 * a non-string/non-`URL` `input` (`verifiedFetch: input must be a
 * string or URL, got …` — checked first, before the `opts` guards,
 * so a caller bug in the first argument is reported first and never
 * escapes as the bare `TypeError` `input.toString()` used to throw),
 * plus everything `signRequest` already rejects, plus an unknown option
 * key on `opts` itself (`invalid verifiedFetch options: unknown
 * option "…"` — the nested `sign` / `verify` objects are scanned by
 * their own entry points, in the pre-flight dry runs below, before
 * any network happens), a verifier with no key source, a
 * non-positive-integer `maxBodyBytes` or `timeoutMs`, an illegal `responseBody`
 * value, an illegal `redirect` value, a non-boolean
 * `allowCrossOriginRedirect`, or an illegal `maxRedirects`
 * value — or a `maxRedirects` passed without `redirect:
 * "follow"` — a caller-supplied `init.redirect`
 * (the policy lives on `opts.redirect` — pass it there, not in
 * `init`), a caller-supplied
 * `verify.request` (managed by this helper — pass no `request`),
 * and a non-`AbortSignal` `init.signal`. A signal already aborted
 * likewise throws before any network — `verifiedFetch: request
 * aborted` — so a cancelled call never signs, never fetches, and
 * never verifies. Fetch-layer errors pass through untouched. See the module
 * docstring for the full contract (non-2xx, binary bodies, the body
 * cap, trailers, cancellation). Asynchronous key resolution
 * (backlog #1475): pass `verify.verifyAsync` (exactly the
 * `verifyResponseAsync` options, minus `request`, with an optional
 * `verifyAllLabels` inside it for the multi-label async path) when
 * the response key comes from an async lookup — a JWKS endpoint
 * fetched on demand, a Vault, a KMS. A synchronous resolver keeps
 * working there too. Setting `verifyAsync` means every verification
 * option goes inside it: any other field on the outer `verify`
 * object, and `verifyAllLabels` beside `verifyAsync`, are
 * configuration errors thrown before any network happens.
 *
 * The overloads pin the returned body type to the requested mode:
 * `responseBody: "bytes"` returns a `Buffer`, anything else a
 * `string` — so a caller that asks for bytes never has to cast.
 */
export async function verifiedFetch(
  input: string | URL,
  init: VerifiedFetchInit | undefined,
  opts: VerifiedFetchOptions & { responseBody: "bytes" },
): Promise<VerifiedFetchResult<Buffer>>;
export async function verifiedFetch(
  input: string | URL,
  init: VerifiedFetchInit | undefined,
  opts: VerifiedFetchOptions,
): Promise<VerifiedFetchResult<string>>;
export async function verifiedFetch(
  input: string | URL,
  init: VerifiedFetchInit | undefined,
  opts: VerifiedFetchOptions,
): Promise<VerifiedFetchResult<string | Buffer>> {
  // A non-string/non-URL input is a caller bug, and it must fail as
  // a plain named Error here — `input.toString()` below used to let
  // a `null` escape as a bare `TypeError`. Checked first, before the
  // `opts` guards, because it is the first argument. (Backlog #1355.)
  if (typeof input !== "string" && !(input instanceof URL))
    throw new Error(
      `verifiedFetch: input must be a string or URL, got ${input === null ? "null" : typeof input}`,
    );
  if (opts === null || typeof opts !== "object")
    throw new Error(
      `verifiedFetch: opts must be an object, got ${opts === null ? "null" : typeof opts}`,
    );
  assertNoUnknownOptions(opts, VERIFIED_FETCH_OPTION_KEYS, "verifiedFetch");
  if (opts.sign === null || typeof opts.sign !== "object")
    throw new Error(
      `verifiedFetch: opts.sign (SignOptions) is required, got ${opts.sign === null ? "null" : typeof opts.sign}`,
    );
  if (opts.verify === null || typeof opts.verify !== "object")
    throw new Error(
      `verifiedFetch: opts.verify (VerifyResponseOptions) is required, got ${opts.verify === null ? "null" : typeof opts.verify}`,
    );
  if (opts.fetchImpl !== undefined && typeof opts.fetchImpl !== "function")
    throw new Error(
      `verifiedFetch: opts.fetchImpl must be a function, got ${typeof opts.fetchImpl}`,
    );
  // A non-AbortSignal `signal` is a configuration error, like a bad
  // `maxBodyBytes` — and a signal already aborted fails fast here,
  // before signing or fetching, so a cancelled call costs no work
  // and no network. The message shape mirrors #112's
  // `webhook delivery aborted` (`deliverSettlementWebhook`).
  const signal = init?.signal;
  if (signal !== undefined && !(signal instanceof AbortSignal))
    throw new Error(
      `verifiedFetch: init.signal must be an AbortSignal, got ${String(signal)}`,
    );
  if (signal?.aborted)
    throw new Error("verifiedFetch: request aborted");
  const maxBodyBytes = opts.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes <= 0)
    throw new Error(
      `verifiedFetch: maxBodyBytes must be a positive integer number of bytes, got ${String(opts.maxBodyBytes)}`,
    );
  // `timeoutMs` bounds the fetch (backlog #1460): a hung gateway
  // peer must not hold the call forever when the caller passed no
  // signal. A non-positive-integer value is a configuration error,
  // like a bad `maxBodyBytes` — it must fail here, before any
  // network happens, never after the peer has already been waited on.
  const timeoutMs = opts.timeoutMs;
  if (
    timeoutMs !== undefined &&
    (!Number.isInteger(timeoutMs) || timeoutMs <= 0)
  )
    throw new Error(
      `verifiedFetch: timeoutMs must be a positive integer number of milliseconds, got ${String(opts.timeoutMs)}`,
    );
  // An illegal `responseBody` is a configuration error, like a bad
  // `maxBodyBytes` — it must fail here, before any network happens,
  // never after the peer has answered with a body the caller cannot
  // read in the mode they asked for.
  const responseBody = opts.responseBody ?? "text";
  if (responseBody !== "text" && responseBody !== "bytes")
    throw new Error(
      `verifiedFetch: responseBody must be "text" or "bytes", got ${String(opts.responseBody)}`,
    );
  // `verify.request` is managed by this helper: the response is
  // anchored to the request this call just signed. A caller-supplied
  // request could bind the signature to a request nobody sent, so
  // it is a configuration error, not a silent override — the type
  // already omits it (`VerifiedFetchVerifyOptions`), this guard is
  // for JavaScript callers.
  if (
    (opts.verify as VerifyResponseOptions).request !== undefined
  )
    throw new Error(
      'verifiedFetch: "verify.request" is managed by verifiedFetch — the response is anchored to the request this call just signed; pass no request',
    );
  // The same guard for the async form (backlog #1475): the type
  // already omits `request` from `verifyAsync` (and from
  // `verifyAsync.verifyAllLabels`), this is for JavaScript callers.
  // The `verifyAllLabels` case needs no separate guard: like the
  // sync multi-label path, the live call spreads the label options
  // with `request: signed` last, so a caller-supplied request there
  // is overwritten, never honored.
  if (
    (opts.verify.verifyAsync as VerifyResponseOptionsAsync | undefined)
      ?.request !== undefined
  )
    throw new Error(
      'verifiedFetch: "verify.verifyAsync.request" is managed by verifiedFetch — the response is anchored to the request this call just signed; pass no request',
    );
  // The redirect policy lives on `opts`, never in `init`: a caller
  // that passes `init.redirect` (the fetch-init spelling) used to
  // have it silently dropped while the default fetch followed the
  // redirect anyway — now it is a configuration error, thrown
  // before any network happens, pointing at `opts.redirect`. The
  // type already omits it (`VerifiedFetchInit`), this guard is for
  // JavaScript callers.
  if (
    (init as { redirect?: unknown } | undefined)?.redirect !== undefined
  )
    throw new Error(
      'verifiedFetch: init.redirect is managed by opts.redirect — pass "follow", "error", or "manual" as opts.redirect, not in init',
    );
  const redirect = assertRedirect(opts.redirect);
  const allowCrossOriginRedirect = assertAllowCrossOriginRedirect(
    opts.allowCrossOriginRedirect,
  );
  const maxRedirects = assertMaxRedirects(opts.maxRedirects, redirect);

  const url = input.toString();
  const method = init?.method ?? "GET";
  const headers: Record<string, string | string[] | undefined> =
    init?.headers !== undefined
      ? normalizeInitHeaders(init.headers)
      : {};
  const request: RequestLike = {
    method,
    url,
    headers,
    ...(init?.body !== undefined ? { body: init.body } : {}),
  };

  // Signs first, so an invalid sign configuration throws before any
  // network happens — and the signed request is what the response
  // verification anchors `;req` components to.
  const signed = signRequest(request, opts.sign);

  // Verifier pre-flight, also before any network: a misconfigured
  // verifier throws here, never after the peer has answered. The
  // multi-label pre-flight runs when `verifyAllLabels` is set; the
  // async pre-flight runs when `verifyAsync` is set (backlog #1475),
  // awaited so a slow resolver in the multi-label dry run cannot
  // leave the pre-flight hanging.
  if (opts.verify.verifyAsync !== undefined)
    await assertVerifyOptionsPreflightAsync(opts.verify, signed);
  else if (opts.verify.verifyAllLabels !== undefined)
    assertVerifyAllOptionsPreflight(opts.verify, signed);
  else assertVerifyOptionsPreflight(opts.verify, signed);

  const fetchImpl: VerifiedFetchFn =
    opts.fetchImpl ??
    (async (url, init) => {
      // The global fetch's `BodyInit` does not accept a `Buffer`
      // directly under this project's `ArrayBuffer` generics, so a
      // Buffer body is copied into a plain `Uint8Array` over a fresh
      // `ArrayBuffer` — the same bytes, a type the fetch init
      // accepts.
      const body =
        init.body === undefined
          ? undefined
          : typeof init.body === "string"
            ? init.body
            : new Uint8Array(init.body);
      return fetch(url, {
        method: init.method,
        headers: init.headers,
        ...(body !== undefined ? { body } : {}),
        ...(init.signal !== undefined ? { signal: init.signal } : {}),
        ...(init.redirect !== undefined ? { redirect: init.redirect } : {}),
      });
    });
  // The signal the fetch runs under, and the deadline that bounds
  // it (backlog #1460). Without `timeoutMs` the caller's signal
  // passes through by identity — an implementation that keys on it
  // sees the very signal the caller passed, exactly as before. With
  // `timeoutMs` a dedicated controller merges the caller's abort and
  // the deadline into one signal, so either can end a hung fetch;
  // the deadline also races the fetch promise itself, so an
  // implementation that ignores its signal still cannot hold the
  // call past the deadline — the race reports the timeout error,
  // never the fetch's own AbortError. The timer is cleared as soon
  // as the fetch settles either way, so a settled call leaves no
  // handle behind, and the deadline bounds the fetch only: a slow
  // body read after a fast first response is still governed by the
  // caller's signal alone (see `readResponseBodyCapped`).
  const timeoutController =
    timeoutMs !== undefined ? new AbortController() : undefined;
  const fetchSignal =
    timeoutController !== undefined ? timeoutController.signal : signal;
  let timeoutTimer: ReturnType<typeof setTimeout> | undefined;
  let timeoutReject: ((err: Error) => void) | undefined;
  const timeoutPromise =
    timeoutController !== undefined
      ? new Promise<never>((_resolve, reject) => {
          timeoutReject = reject;
        })
      : undefined;
  // Forward the caller's abort into the merged controller: one
  // signal drives the fetch, whichever fires first. The listener is
  // removed once the fetch settles either way.
  const onCallerAbort = () => timeoutController?.abort();
  if (timeoutController !== undefined) {
    if (signal !== undefined)
      signal.addEventListener("abort", onCallerAbort, { once: true });
    timeoutTimer = setTimeout(() => {
      // Reject first, then abort: the rejection is queued before
      // the fetch's own AbortError, so the race below reports the
      // timeout, never the fetch's abort error — while the abort
      // still reaches the implementation so it can stop its work.
      timeoutReject?.(
        new Error(
          `verifiedFetch: request timed out after ${timeoutMs as number}ms`,
        ),
      );
      timeoutController.abort();
    }, timeoutMs as number);
  }
  // With `maxRedirects` set (backlog #1617) the helper takes over
  // following itself: it passes `"manual"` to the fetch
  // implementation and walks the chain hop by hop, so the count is
  // exact — the default fetch would follow up to its own 20 and
  // report only the final URL, which cannot price a tighter cap.
  // Without it, the resolved policy is forwarded unchanged, exactly
  // as before, and the loop below runs exactly once.
  const effectiveRedirect =
    maxRedirects !== undefined ? "manual" : redirect;
  let res: VerifiedFetchResponse;
  let bodyBuf: Buffer;
  let currentUrl = url;
  let redirectsFollowed = 0;
  try {
    for (;;) {
      const fetchPromise = fetchImpl(currentUrl, {
        method: signed.method,
        headers: signed.headers,
        ...(signed.body !== undefined ? { body: signed.body } : {}),
        ...(fetchSignal !== undefined ? { signal: fetchSignal } : {}),
        redirect: effectiveRedirect,
      });
      // The caller's signal rides along, so the fetch itself can be
      // cancelled in flight: an abort here rejects with the fetch's own
      // abort error, passed through untouched — never wrapped as a
      // verification failure. With a deadline configured the timer
      // races the fetch as well, so a hung peer cannot hold the call
      // past `timeoutMs` even when the implementation ignores its
      // signal. The timer spans the whole redirect chain: it is
      // created once above and cleared in the `finally` below, so a
      // configured `timeoutMs` bounds the chain, not each hop — and
      // a slow body read after a fast first response is still
      // governed by the caller's signal alone (see
      // `readResponseBodyCapped`).
      res =
        timeoutPromise !== undefined
          ? await Promise.race([fetchPromise, timeoutPromise])
          : await fetchPromise;
      // The hop's body is read under the cap and kept only when
      // this is the final response: an intermediate 3xx body is
      // discarded, but it is still drained under the cap, so the
      // peer cannot make the client buffer an unbounded body on a
      // hop nobody verifies.
      bodyBuf = await readResponseBodyCapped(res, maxBodyBytes, signal);
      // The chain continues only when a cap is set, the response is
      // a redirect status, and it carries a usable `location`: a
      // 3xx with no `location`, or one whose target cannot be
      // parsed, ends the chain and is verified as the final
      // response, the same as `"manual"` would hand it back.
      if (maxRedirects === undefined) break;
      const location = redirectLocation(res);
      if (location === undefined || !isRedirectStatus(res.status)) break;
      const nextUrl = resolveRedirectTarget(currentUrl, location);
      if (nextUrl === undefined) break;
      if (redirectsFollowed >= maxRedirects)
        throw new Error(
          `verifiedFetch: redirect limit exceeded after ${maxRedirects} redirect(s) — the response at ${currentUrl} redirects to ${nextUrl}; raise opts.maxRedirects to follow further`,
        );
      redirectsFollowed++;
      currentUrl = nextUrl;
    }
  } finally {
    if (timeoutTimer !== undefined) clearTimeout(timeoutTimer);
    if (signal !== undefined)
      signal.removeEventListener("abort", onCallerAbort);
  }

  // The final URL the response was fetched from: the native
  // `Response.url` when the implementation reports one (the default
  // fetch always does), else the URL of the final hop — a double
  // that reports no final URL cannot be checked on this path, and
  // the result says so by echoing the last hop. With no redirect
  // followed that is the requested URL.
  const finalUrl =
    typeof res.url === "string" && res.url !== "" ? res.url : currentUrl;
  // A response that claims a different origin than the requested
  // URL is refused before any verification runs, unless the caller
  // explicitly opted into cross-origin redirects. Same-origin
  // redirects pass: the origin is unchanged, so the trust domain
  // is the same, and the signature is still verified against the
  // request this call signed. Honest limit: with `redirect:
  // "follow"` the signed request headers have already been sent to
  // the redirect target by the underlying fetch, so this refusal
  // protects which response is trusted, not which hosts see the
  // signature headers — the default `"error"` never sends them
  // anywhere but the requested URL.
  if (
    finalUrl !== url &&
    !allowCrossOriginRedirect &&
    redirectTargetOriginDiffers(url, finalUrl)
  )
    throw new Error(
      `verifiedFetch: cross-origin redirect to ${finalUrl} refused — the signed request was for ${url}; pass opts.allowCrossOriginRedirect: true to accept responses from a different origin`,
    );

  // `fromFetchResponse` normalizes the fetch headers and binds the
  // signed request as the triggering request; `verifyResponse` gets
  // the same request as its `request` option, so a covered `;req`
  // component resolves against what this call actually sent. The
  // spread pins a definite status (the adapter validated it is an
  // integer 100-599) for the `HttpResponseLike` shape.
  const resLike = fromFetchResponse(res, bodyBuf, {
    request: signed,
    finalUrl,
  });
  const asyncOpts = opts.verify.verifyAsync;
  if (asyncOpts !== undefined) {
    // Async mode (backlog #1475): the response is verified with the
    // async entry points, so the key resolver may be asynchronous
    // (JWKS fetched on demand, Vault, KMS). The handling below is
    // the sync handling's twin, duplicated rather than shared so
    // the sync path stays byte-for-byte what the existing tests pin:
    // every label must pass, the first failing label's code is the
    // thrown code, and the full per-label array rides on the error
    // (and on a successful multi-label result).
    const asyncAllOpts = asyncOpts.verifyAllLabels;
    if (asyncAllOpts !== undefined) {
      const results = await verifyAllResponseLabelsAsync(
        { ...resLike, status: res.status },
        { ...asyncAllOpts, request: signed },
      );
      if (results.length === 0)
        throw new VerifyError(
          "MISSING_SIGNATURE_INPUT",
          "response carries no signature-input header",
          { label: "", verifyResults: results },
        );
      const failed = results.find((r) => !r.ok);
      if (failed !== undefined)
        throw new VerifyError(
          failed.code ?? "VERIFICATION_ERROR",
          failed.reason ?? "verification failed",
          {
            label: failed.label,
            keyId: failed.keyId,
            alg: failed.alg,
            nonce: failed.nonce,
            tag: failed.tag,
            signatureAgent: failed.signatureAgent,
            created: failed.created,
            expires: failed.expires,
            verifyResults: results,
          },
        );
      return {
        response: res,
        body: responseBody === "bytes" ? bodyBuf : bodyBuf.toString("utf8"),
        verifyResult: { ok: true, label: "", perLabelResults: results },
        verifyResults: results,
        finalUrl,
      };
    }
    // `verifyAllLabels` is not a `verifyResponseAsync` option: it is
    // stripped here so an explicitly-`undefined` value cannot trip
    // the unknown-option check (a set value took the multi-label
    // branch above).
    const { verifyAllLabels: _verifyAllLabels, ...asyncSingleOpts } =
      asyncOpts;
    void _verifyAllLabels;
    const asyncVerifyResult = await verifyResponseAsync(
      { ...resLike, status: res.status },
      { ...asyncSingleOpts, request: signed },
    );
    if (!asyncVerifyResult.ok)
      throw new VerifyError(
        asyncVerifyResult.code ?? "VERIFICATION_ERROR",
        asyncVerifyResult.reason ?? "verification failed",
        {
          label: asyncVerifyResult.label,
          keyId: asyncVerifyResult.keyId,
          alg: asyncVerifyResult.alg,
          nonce: asyncVerifyResult.nonce,
          tag: asyncVerifyResult.tag,
          signatureAgent: asyncVerifyResult.signatureAgent,
          created: asyncVerifyResult.created,
          expires: asyncVerifyResult.expires,
        },
      );
    return {
      response: res,
      body: responseBody === "bytes" ? bodyBuf : bodyBuf.toString("utf8"),
      verifyResult: asyncVerifyResult,
      finalUrl,
    };
  }
  const allOpts = opts.verify.verifyAllLabels;
  if (allOpts !== undefined) {
    // Multi-label mode: every label must pass before the response is
    // returned. An unsigned response yields no results at all (unless
    // requiredLabels synthesizes failures), and an empty result set
    // must not pass an `every` check vacuously — it is a missing
    // signature, thrown like the single-label path. The first failing
    // label's code is the thrown code, so a stripped co-signature
    // (`MISSING_REQUIRED_LABEL`) and a tampered one
    // (`SIGNATURE_MISMATCH`) stay distinguishable — and the full
    // per-label array rides on the error, so the label that did
    // verify stays visible to the caller.
    const results = verifyAllResponseLabels(
      { ...resLike, status: res.status },
      { ...allOpts, request: signed },
    );
    if (results.length === 0)
      throw new VerifyError(
        "MISSING_SIGNATURE_INPUT",
        "response carries no signature-input header",
        { label: "", verifyResults: results },
      );
    const failed = results.find((r) => !r.ok);
    if (failed !== undefined)
      throw new VerifyError(
        failed.code ?? "VERIFICATION_ERROR",
        failed.reason ?? "verification failed",
        {
          label: failed.label,
          keyId: failed.keyId,
          alg: failed.alg,
          nonce: failed.nonce,
          tag: failed.tag,
          signatureAgent: failed.signatureAgent,
          created: failed.created,
          expires: failed.expires,
          verifyResults: results,
        },
      );
    return {
      response: res,
      body: responseBody === "bytes" ? bodyBuf : bodyBuf.toString("utf8"),
      verifyResult: { ok: true, label: "", perLabelResults: results },
      verifyResults: results,
      finalUrl,
    };
  }
  const verifyResult = verifyResponse(
    { ...resLike, status: res.status },
    { ...opts.verify, request: signed },
  );
  if (!verifyResult.ok)
    throw new VerifyError(
      verifyResult.code ?? "VERIFICATION_ERROR",
      verifyResult.reason ?? "verification failed",
      {
        label: verifyResult.label,
        keyId: verifyResult.keyId,
        alg: verifyResult.alg,
        nonce: verifyResult.nonce,
        tag: verifyResult.tag,
        signatureAgent: verifyResult.signatureAgent,
        created: verifyResult.created,
        expires: verifyResult.expires,
      },
    );

  return {
    response: res,
    body: responseBody === "bytes" ? bodyBuf : bodyBuf.toString("utf8"),
    verifyResult,
    finalUrl,
  };
}
