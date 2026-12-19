import {
  constants,
  createHash,
  createHmac,
  createVerify,
  KeyObject,
  timingSafeEqual,
  verify as edVerify,
} from "node:crypto";
import {
  assertObjectParam,
  buildSignatureBase,
  getHeader,
  listSignatureLabels,
  parseSignatureField,
  parseSignatureInput,
  type ParsedSignatureInput,
  type RequestLike,
} from "./components.js";
import { VerifyError, type VerifyFailureCode } from "./errors.js";
import { bodyToBuffer } from "./digest.js";
import { assertHmacSecretLength, assertRsaModulusLength, algMatchesKeyShape, describeKey, inferAlgFromKeyShape as inferAlgFromKey } from "./keys.js";
import type { JwksKeyStore } from "./jwks.js";
import { assertNoUnknownOptions, MAX_NONCE_LENGTH, type SignAlg } from "./sign.js";
import type { NonceStore } from "./replay.js";
import {
  assertStructuredFieldTypes,
  type StructuredFieldType,
} from "./structuredFields.js";
import {
  extractSignatureAgent,
  isHttpsUri,
  isSignatureAgentCovered,
  type ParsedSignatureAgent,
} from "./signatureAgent.js";

/**
 * Default cap on the `signature-input` header, in UTF-8 bytes
 * (see `VerifyOptions.maxSignatureInputLength`). Calibrated on
 * measured headers (2026-11-08, fixture: POST
 * `https://api.example.com/v1/payments`, body `{"amount":100}`,
 * keyId `"k"`, created `1700000000`): a single-label ed25519
 * signature over four components is 97 bytes, seven components 138
 * bytes, a two-label ed25519 header 197 bytes, and an RSA-PSS
 * signature value 351 bytes — a 64 KiB default leaves more than
 * 180x headroom over the largest realistic single header while
 * bounding parser work at a fixed size.
 */
export const DEFAULT_MAX_SIGNATURE_INPUT_LENGTH = 65_536;

/**
 * Default cap on the `signature` header, in UTF-8 bytes (see
 * `VerifyOptions.maxSignatureLength`). Same calibration as
 * `DEFAULT_MAX_SIGNATURE_INPUT_LENGTH`: the largest realistic
 * signature value this library emits (RSA-PSS, 351 bytes) is more
 * than 180x below the default.
 */
export const DEFAULT_MAX_SIGNATURE_LENGTH = 65_536;

export interface VerifyOptions {
  /**
   * ed25519: the signer's public KeyObject.
   * ecdsa-p256-sha256: the signer's P-256 public KeyObject.
   * ecdsa-p384-sha384: the signer's P-384 public KeyObject.
   * ecdsa-p521-sha512: the signer's P-521 public KeyObject.
   * rsa-pss-sha512: the signer's RSA public KeyObject (verified with
   * RSASSA-PSS, SHA-512, MGF1 with SHA-512, 64-byte salt — RFC 9421
   * §3.3.1).
   * rsa-v1_5-sha256: the signer's RSA public KeyObject (verified with
   * RSASSA-PKCS1-v1_5, SHA-256 — RFC 9421 §3.3.2). Dispatch is driven
   * by the signature's declared `alg`, never by the key's shape, so a
   * PSS signature can never verify as v1.5 or vice versa. A non-RSA
   * key (or a sub-2048-bit modulus) paired with this `alg` throws a
   * caller configuration `Error`, symmetric with the sign side.
   * hmac-sha256: the shared secret KeyObject (≥ 32 bytes).
   * hmac-sha512: the shared secret KeyObject (≥ 64 bytes).
   *
   * Required unless `keyResolver` or `candidateKeys` is set; mutually
   * exclusive with both. A `null` key is rejected with a named
   * configuration error (`verifyRequest: \`key\` must be a KeyObject,
   * got null`) rather than a bare `TypeError` (backlog #1382).
   */
  key?: KeyObject;
  /**
   * Optional `keyid`→key resolution (key discovery / rotation support).
   * Called with the `keyid` claimed in the signature-input *after* the
   * header parses and *before* the cryptographic check; the returned
   * KeyObject is the key the signature is checked against. A signature
   * with no `keyid`, or a `keyid` the resolver cannot map, fails with
   * `KEY_RESOLUTION_FAILED` (never a silent fallback to another key —
   * unless `singleKeyFallback` below opts in, for exactly one key).
   * Mutually exclusive with `key` and `candidateKeys`: passing more
   * than one of the three throws a configuration `Error`. Composes with
   * `expectedKeyId` (checked after the crypto
   * step) and with `verifyAllLabels` (resolved independently per label).
   */
  keyResolver?: (keyId: string) => KeyObject | undefined;
  /**
   * Opt-in single-key fallback for keyid-less signatures, via a
   * `JwksKeyStore`. RFC 9421 leaves `keyid` optional, and this
   * library's own `signRequest` omits it when no `keyId` is given —
   * so a single-key deployment (a JWKS document holding exactly one
   * key) cannot otherwise verify signatures that carry no `keyid`:
   * the resolver has nothing to resolve. When this is set, a
   * signature with no `keyid` is tried against the store's only key
   * (`JwksKeyStore.resolveOnlyKey()`); when the snapshot holds zero
   * keys, or two or more, there is no fallback and the signature
   * still fails with `KEY_RESOLUTION_FAILED`. A signature that
   * *does* carry a `keyid` is never affected — it resolves (or
   * fails) through `keyResolver` exactly as before.
   *
   * Configuration rule, enforced fail-fast: `keyResolver` must be
   * exactly that store's `resolve` — pass `store.resolve` itself,
   * not a wrapper such as `memoizeKeyResolver(store.resolve)`
   * (the identity check cannot see through wrappers). Any other
   * resolver, a static `key`, or `candidateKeys` alongside this
   * option throws a configuration `Error`. In `verifyAllLabels`
   * the same rule applies per label: a label whose effective
   * resolver is not this store's `resolve` throws.
   *
   * Only enable this when the caller knows the deployment holds
   * exactly one key: the fallback trusts the store's snapshot as
   * the deployment's whole key set, so a store that later grows a
   * second key silently stops falling back (fail-closed, never
   * ambiguous). Defaults to unset (backwards compatible): no
   * fallback is attempted unless the caller opts in.
   */
  singleKeyFallback?: JwksKeyStore;
  /**
   * Ordered candidate keys for key-rotation verification (a key ring).
   * When set, the signature is tried against each key in order and the
   * first full pass wins: only `SIGNATURE_MISMATCH` advances to the next
   * candidate — policy verdicts (`EXPIRED`, `NONCE_REPLAY`, `MISSING_*`,
   * ...) are about the signature itself, not the key, so they return
   * immediately instead of widening the walk. When every candidate
   * mismatches, the *last* candidate's `SIGNATURE_MISMATCH` result is
   * returned.
   *
   * This covers rotation windows where a signature may have been minted
   * by either the old or the new secret — e.g. HMAC webhook receivers
   * (Stripe-style) where in-flight webhooks still carry the old secret.
   * Mutually exclusive with `key` and `keyResolver`: passing more than
   * one of the three throws a configuration `Error`. An empty array, or
   * an entry that is not a KeyObject, is likewise a caller configuration
   * error (throw).
   *
   * Failed cryptographic attempts never touch `replayCache`: the cache
   * is consulted only after a full pass, so a rotating signature can
   * never pollute it. Composes with `verifyAllLabels` (each label walks
   * its own candidate list) and with `algFallback: "infer"` (each
   * candidate infers from its own shape — the way to rotate *across*
   * algorithms with an alg-less wire).
   *
   * Security note (timing): the *number* of candidates tried is
   * observable through verification latency — an observer can learn
   * which candidate (old vs new secret) a request used. If that must
   * stay hidden, wrap the call so it always runs all candidates (or pad
   * the latency) in your own layer; this library intentionally does the
   * honest early-exit instead of pretending to be constant-time.
   */
  candidateKeys?: KeyObject[];
  /** Signature label to verify. Defaults to "sig1". */
  label?: string;
  /**
   * Unix seconds. Defaults to now. Must be a non-negative integer
   * number of Unix seconds — the same integer discipline the signing
   * side enforces on `created`/`expires` (`assertTimestamp`): a
   * fractional `now` would compare against integer wire timestamps,
   * and a NaN `now` would silently disable every freshness check
   * (all comparisons against NaN are false), so a bogus value throws
   * a configuration `Error` before any header is read.
   */
  now?: number;
  /**
   * Accept signatures created up to this many seconds in the future
   * (clock skew between signer and verifier). Defaults to 60.
   * Must be a positive finite number — the same rule the per-label
   * map enforces — so a zero, negative, NaN or infinite tolerance
   * throws a configuration `Error` instead of silently rejecting
   * (or never rejecting) future-dated signatures.
   * In `verifyAllLabels` the same tolerance applies to every label,
   * unless overridden per label via
   * `VerifyAllOptions.clockSkewToleranceSecByLabel`.
   */
  clockSkewToleranceSec?: number;
  /**
   * Accept signatures whose `expires` timestamp is up to this many
   * seconds in the past. Defaults to 0: expiry is enforced strictly,
   * with no grace period. Set a small positive value to tolerate
   * verifier clock lag during deployments and key rollovers. Must be
   * a non-negative finite number — the same rule the per-label map
   * enforces — so a negative, NaN or infinite tolerance throws a
   * configuration `Error` instead of silently disabling the expiry
   * check. In `verifyAllLabels` the same tolerance applies to every
   * label, unless overridden per label via
   * `VerifyAllOptions.expiredToleranceSecByLabel`.
   */
  expiredToleranceSec?: number;
  /**
   * Reject signatures that carry no `created` parameter. RFC 9421 leaves
   * `created` optional and this library's `signRequest` always sends it,
   * but a hand-rolled or third-party signature may omit it — an omitted
   * timestamp is a signature with no bounded age, which some verifiers
   * must not accept. Defaults to false (backwards compatible): no check
   * is made unless you opt in. Fails with `MISSING_CREATED`, checked
   * only *after* the cryptographic check, so forgeries are still
   * reported as `SIGNATURE_MISMATCH`. In `verifyAllLabels` a label in
   * `VerifyAllOptions.requireCreatedByLabel` overrides this value for
   * that label; any other label falls back to it.
   */
  requireCreated?: boolean;
  /**
   * Reject signatures that carry no `expires` parameter. Same rationale
   * as `requireCreated`, but for bounded lifetimes. Defaults to false.
   * Fails with `MISSING_EXPIRES`, checked only *after* the cryptographic
   * check. In `verifyAllLabels` a label in
   * `VerifyAllOptions.requireExpiresByLabel` overrides this value for
   * that label; any other label falls back to it.
   */
  requireExpires?: boolean;
  /**
   * Reject signatures that carry no (non-empty) `nonce` parameter.
   * Same rationale as `requireCreated`, but for replay protection: the
   * `replayCache` is only consulted when a signature actually carries a
   * nonce, so configuring a cache alone silently leaves nonce-less
   * signatures unprotected — a signer (or its misconfiguration) that
   * omits the nonce disables the defense without any signal. Defaults
   * to false (backwards compatible): no check is made unless you opt
   * in. An empty-string nonce counts as missing (the signing side
   * rejects empty nonces, so one on the wire can only come from a
   * third party). Fails with `MISSING_NONCE`, checked only *after*
   * the cryptographic check and *before* the replay store, so
   * forgeries are still reported as `SIGNATURE_MISMATCH`.
   * In `verifyAllLabels` a label in
   * `VerifyAllOptions.requireNonceByLabel` overrides this value for
   * that label; any other label falls back to it.
   */
  requireNonce?: boolean;
  /**
   * Reject signatures that carry no (non-empty) `tag` parameter.
   * Same rationale as `requireCreated`, but for cross-protocol replay
   * protection: a verifier that binds signatures to one application
   * protocol (via `expectedTag`) still accepts a tag-less signature
   * when no tag is pinned — a tag-less signature is protocol-agnostic
   * by construction and can be replayed into any verifier that shares
   * the key. Defaults to false (backwards compatible): no check is
   * made unless you opt in. An empty-string tag counts as missing
   * (the signing side rejects empty tags, so one on the wire can only
   * come from a third party). Fails with `MISSING_TAG`, checked only
   * *after* the cryptographic check and alongside
   * `requireCreated`/`requireExpires` (before the window checks), so
   * forgeries are still reported as `SIGNATURE_MISMATCH`. In
   * `verifyAllLabels` a label in
   * `VerifyAllOptions.requireTagByLabel` overrides this value for
   * that label; any other label falls back to it.
   * A signature that also fails a pinned `expectedTag` reports
   * `TAG_MISMATCH` instead: the pinning check runs first.
   */
  requireTag?: boolean;
  /**
   * Reject a request that carries a non-empty body but no
   * `content-digest` header. The body-digest check below only runs
   * when the header is present, so without this option a signed
   * request with a body and no digest at all verifies against
   * headers alone — the body can be swapped freely and the
   * signature still passes. A verifier that must never accept an
   * unbound body (a payment gateway that requires the signer to
   * bind the payload, even when the signer is a third party whose
   * covered-component list the verifier does not control — unlike
   * `requiredComponents: ["content-digest"]`, which additionally
   * forces the signer to cover the header) sets this instead.
   * Defaults to false (backwards compatible): no check is made
   * unless you opt in. An empty or absent body passes (there is
   * nothing to bind); a legacy RFC 3230 `Digest` header does not
   * satisfy the requirement — only `content-digest` does. Fails
   * with `MISSING_CONTENT_DIGEST`, checked *before* the signature
   * base is rebuilt and before any crypto work, like the
   * `allowedAlgs` policy gate: it is a policy violation, not an
   * authenticity verdict, so a forged signature on a digest-less
   * body reports this code rather than `SIGNATURE_MISMATCH`. When
   * the header is present, the existing digest check runs
   * unchanged (a mismatched body still reports
   * `BODY_DIGEST_MISMATCH`). In `verifyAllLabels` a label in
   * `VerifyAllOptions.requireContentDigestByLabel` overrides this
   * value for that label; any other label falls back to it.
   * Responses inherit the check through `verifyResponse` /
   * `verifyAllResponseLabels`, which delegate to these same
   * functions.
   */
  requireContentDigest?: boolean;
  /**
   * Maximum acceptable signature age, in seconds (opt-in). When set, a
   * signature whose `created` timestamp is older than this is rejected
   * with `SIGNATURE_TOO_OLD` — even when it carries no `expires` (an old
   * signature that would otherwise be accepted indefinitely). This is
   * the webhook-timestamp-window analog (cf. Stripe's few-minutes
   * tolerance): it bounds replayability of long-lived signed messages
   * without requiring a nonce replay cache. Must be a non-negative
   * finite number — anything else throws a caller configuration `Error`.
   *
   * Defaults to unset (backwards compatible): no age check is made.
   * Checked *after* the cryptographic check and the `expires`/`created`
   * window checks, so forgeries still report `SIGNATURE_MISMATCH`, and
   * *before* the nonce replay cache. A signature that carries no
   * `created` parameter never triggers this check — orthogonal to
   * `requireCreated`: combine the two when an undated signature must be
   * rejected rather than passed through.
   * In `verifyAllLabels` the same window applies to every label,
   * unless overridden per label via
   * `VerifyAllOptions.maxSignatureAgeSecByLabel`.
   *
   * Replay-lifetime consistency (backlog #1411): when a `replayCache`
   * is also configured, this window (or the signature's `expires`,
   * whichever is tighter) must fit inside the cache's TTL — a
   * signature that outlives the window remembering its nonce becomes
   * replayable once the nonce is forgotten. `verifyRequest` throws a
   * caller configuration `Error` for a nonce-carrying signature whose
   * lifetime is unbounded (no `expires` and no window set here) or
   * longer than the cache TTL; set this window no larger than the
   * cache TTL to keep replay protection sound.
   */
  maxSignatureAgeSec?: number;
  /**
   * Maximum accepted `signature-input` header length, in UTF-8 bytes
   * (default 65,536, see `DEFAULT_MAX_SIGNATURE_INPUT_LENGTH`). A
   * header longer than this is rejected with
   * `SIGNATURE_INPUT_TOO_LARGE` *before* any parsing runs — a hostile
   * peer cannot make the verifier chew through megabytes of header
   * before failing. The length is measured on the joined header value
   * (multi-value fields joined the way `getHeader` joins them), which
   * is the value the parser would see; a non-ASCII header is measured
   * in bytes, not characters. Must be a positive integer — anything
   * else throws a caller configuration `Error`. Unlike
   * `maxSignatureAgeSec` this limit is always on: there is no opt-out,
   * only a larger (or smaller) explicit value. In `verifyAllLabels`
   * the same limit applies to every label, unless overridden per
   * label via `VerifyAllOptions.maxSignatureInputLengthByLabel` —
   * with one layering note: the pre-parse gate in `verifyAllLabels`
   * enforces the global/default bound before the header is split
   * into labels, and a tighter per-label limit is then enforced per
   * label inside `verifyRequest`, so parser work is always bounded
   * by the global value even when a label demands less.
   */
  maxSignatureInputLength?: number;
  /**
   * Maximum accepted `signature` header length, in UTF-8 bytes
   * (default 65,536, see `DEFAULT_MAX_SIGNATURE_LENGTH`). A header
   * longer than this is rejected with `SIGNATURE_TOO_LARGE` *before*
   * any parsing runs, in the same position as
   * `maxSignatureInputLength`. Must be a positive integer — anything
   * else throws a caller configuration `Error`. In `verifyAllLabels`
   * the same limit applies to every label, unless overridden per
   * label via `VerifyAllOptions.maxSignatureLengthByLabel`, with the
   * same pre-parse layering as `maxSignatureInputLength`.
   */
  maxSignatureLength?: number;
  /**
   * Optional `keyid` pinning (key-confusion protection): after the
   * cryptographic check passes, the `keyid` claimed in the
   * signature-input must equal this value, otherwise verification
   * fails with `KEYID_MISMATCH`. A signature that carries no `keyid`
   * also fails when this is set. Defaults to unset: no check is made.
   * In `verifyAllLabels` the same expectation applies to every label,
   * unless overridden per label via `VerifyAllOptions.expectedKeyIds`.
   */
  expectedKeyId?: string;
  /**
   * Optional application-tag pinning (cross-protocol replay
   * protection, RFC 9421 §2.3): after the cryptographic check passes,
   * the `tag` claimed in the signature-input must equal this value,
   * otherwise verification fails with `TAG_MISMATCH`. A signature
   * that carries no `tag` also fails when this is set. This binds a
   * signature to the application protocol it was minted for — e.g. a
   * payment webhook verifier sets `expectedTag: "payment-webhook-v1"`
   * so a signature minted for a different protocol that happens to
   * share the same key cannot be replayed into it. Defaults to unset:
   * no check is made (backwards compatible). In `verifyAllLabels`
   * the same expectation applies to every label, unless overridden per
   * label via `VerifyAllOptions.expectedTags`.
   */
  expectedTag?: string;
  /**
   * Optional `Signature-Agent` pinning (Web Bot Auth draft §5.2):
   * after the cryptographic check passes, the agent member
   * attributed to this signature — the member the signature binds
   * as this label's agent member (bare `signature-agent`, or
   * `signature-agent;key="<label>"`) — must equal this `https` URI,
   * otherwise verification fails with `SIGNATURE_AGENT_MISMATCH`.
   * A signature with no member, or with a member it never bound
   * that way (an unattributed member is not the signer's claim),
   * also fails when this is set. This binds a signature to the
   * agent directory the verifier expects keys to live under — the
   * identity counterpart to `expectedKeyId`'s key pin and
   * `expectedTag`'s protocol pin. The expected value itself must
   * be an absolute `https` URI; anything else is a caller
   * configuration `Error`, thrown before any header is read.
   * Defaults to unset: no check is made (backwards compatible).
   * In `verifyAllLabels` the same expectation applies to every
   * label, unless overridden per label via
   * `VerifyAllOptions.expectedSignatureAgentByLabel`.
   */
  expectedSignatureAgent?: string;
  /**
   * Fallback strategy when the `signature-input` carries no `alg`
   * parameter. RFC 9421 leaves `alg` optional (Appendix B.2.5's
   * hmac-sha256 vector omits it), while this library historically
   * defaults a missing `alg` to `"ed25519"` — so a spec-conformant
   * foreign signature without `alg` could not previously be verified
   * end-to-end.
   *
   * - `"infer"` (explicit opt-in): when `alg` is absent, the verifier
   *   infers the algorithm from the *resolved* key's shape — a `secret`
   *   key implies `hmac-sha256`, an ed25519 key implies `ed25519`, a
   *   P-256 (`prime256v1`) EC key implies `ecdsa-p256-sha256`, a
   *   P-384 (`secp384r1`) EC key implies `ecdsa-p384-sha384`, a
   *   P-521 (`secp521r1`) EC key implies `ecdsa-p521-sha512`, and an
   *   RSA key implies `rsa-pss-sha512`; an unmappable key shape throws
   *   a caller configuration `Error`. (An RSA key is never inferred as
   *   `rsa-v1_5-sha256`: the key shape cannot distinguish the two RSA
   *   paddings, so v1.5 signatures must declare their `alg`.) When
   *   the wire *does* carry `alg`, the key's shape is checked against
   *   it and a mismatch (e.g. wire `alg="ed25519"` with a `secret`
   *   key) throws a caller configuration `Error` instead of surfacing
   *   as a confusing `VERIFICATION_ERROR` from the crypto layer.
   * - unset or `false` (default): legacy behavior — a missing `alg`
   *   defaults to `"ed25519"` and no key-shape inference is done.
   *   The wire-`alg` shape check still runs without the opt-in, as an
   *   `ALG_NOT_ALLOWED` verdict (backlog #1410) for the algorithms
   *   without their own dedicated pre-crypto check; only the alg-less
   *   inference is opt-in.
   *
   * Automatic detection is opt-in only: the default path is untouched
   * (a missing `alg` without this option keeps meaning `"ed25519"`).
   * In `verifyAllLabels` the same strategy applies to every label,
   * unless overridden per label via
   * `VerifyAllOptions.algFallbackByLabel`.
   */
  algFallback?: "infer" | false;
  /**
   * Optional algorithm whitelist (opt-in policy): when set, only
   * signatures whose algorithm is in this list verify — any other
   * algorithm fails with `ALG_NOT_ALLOWED`, checked *before* any
   * cryptographic work. A gateway that only accepts ed25519, for
   * example, sets `allowedAlgs: ["ed25519"]` instead of hand-rolling
   * a pre-check whose answer for a missing or misspelled `alg`
   * varies by caller. The check applies to the *effective*
   * algorithm: the wire `alg` when present, the legacy `"ed25519"`
   * default when `alg` is absent (without `algFallback: "infer"`),
   * or the key-shape inference when `algFallback: "infer"` is set —
   * so an alg-less signature is judged by the algorithm it would
   * actually verify under, not by the absence of the parameter.
   * An empty array, a non-array, or an entry naming an algorithm
   * this library does not implement is a caller configuration error
   * (throw). Defaults to unset: every implemented algorithm is
   * accepted (backwards compatible). In `verifyAllLabels` a label
   * in `VerifyAllOptions.allowedAlgsByLabel` is checked against its
   * own list; any other label falls back to this global list.
   */
  allowedAlgs?: SignAlg[];
  /**
   * Optional nonce replay store (see `NonceStore`). When set and the
   * signature carries a non-empty `nonce`, the store is consulted *after*
   * every other check has passed: a nonce already seen fails with
   * `NONCE_REPLAY`, otherwise the nonce is recorded. Failed
   * verifications never record anything, so forgeries cannot pollute the
   * store. A signature without a nonce bypasses the store entirely —
   * set `requireNonce` as well when nonce-less signatures must be
   * rejected (`MISSING_NONCE`) instead of bypassing.
   * Defaults to unset: no replay detection (backwards compatible).
   *
   * `ReplayCache` is the built-in in-memory implementation; implement
   * `NonceStore` over shared storage (e.g. Redis) for multi-instance
   * deployments — see SECURITY.md for an example. The call is
   * synchronous, so an async backend must be checked in the caller's own
   * layer, not inside `check`.
   *
   * Note: the store is shared across `verifyAllLabels` labels and across
   * calls, so re-verifying the *same* request with the same store is
   * itself reported as a replay — one store per verifier lifetime is the
   * intended usage. To partition the namespace per label instead, pass
   * `VerifyAllOptions.replayCacheByLabel`: a label in that map is
   * checked against its own store, and only unmapped labels fall back
   * to this global store.
   *
   * Nonces are scoped by the signature's wire `keyid` (backlog #1412):
   * `verifyRequest` passes that `keyid` as the store's scope ("" when
   * the signature carries none), so two signers sharing one cache no
   * longer collide on the same nonce string — a tenant's nonce cannot
   * be consumed by another tenant's signature, and an attacker cannot
   * plant a victim's nonce with their own key. The same nonce under
   * the *same* `keyid` still replays, and a keyid-less signature
   * shares the "" scope with every other keyid-less signature. A
   * custom `NonceStore` must incorporate the scope into its own key
   * (see `NonceStore`): a store that ignores it silently keeps the
   * old bare-nonce behavior.
   *
   * Replay-lifetime consistency (backlog #1411): a store only protects
   * a signature while it still remembers the nonce. A nonce-carrying
   * signature verified with a store must have a lifetime bounded
   * within the store's TTL — `maxSignatureAgeSec` no larger than the
   * TTL, or an `expires` no more than the TTL past `created` — and a
   * `created` to anchor that lifetime at all. Otherwise
   * `verifyRequest` throws a caller configuration `Error` (after the
   * cryptographic check, before the nonce is recorded): an unbounded
   * or over-long lifetime, or a signature with no `created`, cannot be
   * replay-protected by this store. `ReplayCache` exposes its TTL for
   * the comparison; a custom store that does not expose one is only
   * checked for the unbounded cases.
   */
  replayCache?: NonceStore;
  /**
   * Require the signature to cover specific components (opt-in component
   * coverage policy). A signature covering only `"@method"` is
   * cryptographically valid, but it protects nothing — a payment-gateway
   * verifier typically wants `content-digest` (so the body cannot be
   * swapped) and/or `@path` (so the URL target cannot be changed)
   * covered. When set and non-empty, every listed component must appear
   * in the signature's covered component list, otherwise verification
   * fails with `MISSING_REQUIRED_COMPONENT`. The check compares by
   * component base name, case-insensitively (matching the
   * `cid.toLowerCase()` convention of `resolveComponent`): value
   * parameters (`;bs`, `;sf`, `;key="…"`, `;tr`) do not affect the
   * decision, so a signature covering `"content-digest";bs` satisfies
   * a `content-digest` requirement. The one exception is `;req`
   * (backlog #1267): it redirects the binding to the associated
   * request, so it must match exactly — a signature covering only
   * `"content-digest";req` does not satisfy a plain `content-digest`
   * requirement (this message's body would be unbound), and a plain
   * `content-digest` coverage does not satisfy an explicit
   * `content-digest;req` requirement. The check happens *before* any
   * cryptographic work: a missing component is a policy violation,
   * not an authenticity verdict. An empty array disables the check.
   * Defaults to unset: no check is made (backwards compatible).
   * Composes with `verifyAllLabels` (checked independently per
   * label; see `VerifyAllOptions.requiredComponentsByLabel` for a
   * per-label list that replaces this global list for the labels it
   * maps).
   *
   * A malformed value (non-array, or a non-string / empty-string entry)
   * is a caller configuration error (throw), in the same style as
   * `expectedKeyIds`.
   */
  requiredComponents?: string[];
  /**
   * Opt-in escape hatch for the empty covered-component rejection
   * (backlog #1409). By default a signature covering no components
   * at all (`sig1=();…`) fails with `EMPTY_COVERED_COMPONENTS`:
   * the signature base is just the `"@signature-params"` line, so a
   * cryptographically valid empty signature would verify as `ok: true`
   * while binding nothing — no method, no path, no body — and the
   * signing side already refuses to mint one. Set this to `true`
   * only when interop with a signer that legitimately signs nothing
   * requires it. In `verifyAllLabels` a label in
   * `VerifyAllOptions.allowEmptyCoveredComponentsByLabel` overrides
   * this value for that label only, so tolerating one legacy label's
   * empty coverage never weakens the rejection for the others; it
   * flows into `verifyResponse` through the shared `VerifyOptions`
   * scan. A non-boolean value is a caller configuration error
   * (throw).
   */
  allowEmptyCoveredComponents?: boolean;
  /**
   * Per-field Structured Field type registry for `;sf` and `;key`
   * covered components (RFC 9421 §2.1.1) — the verify-side twin of
   * `SignOptions.structuredFieldTypes`: maps a header field name to
   * `"dictionary"`, `"list"`, or `"item"`, and a registered field is
   * parsed only as its registered type. A value that only parses as
   * another type fails with `SIGNATURE_BASE_BUILD_FAILED` (the base
   * cannot be rebuilt under the registered type), never by falling
   * back to the trial order — so a signer and a verifier that agree
   * on the registry agree on the base, and a signer that serialized
   * under the wrong type is rejected rather than rescued. Under
   * `;key`, a field registered as a List or an Item fails the same
   * way (a field registered as a Dictionary behaves as before).
   * Field names match case-insensitively; an empty field name, a
   * case-duplicate key, or an unknown type name is a caller
   * configuration error (throw, before any crypto runs). Fields
   * absent from the map keep the default Dictionary → List → Item
   * trial order. In `verifyAllLabels` the same registry applies to
   * every label unless that label is mapped in
   * `VerifyAllOptions.structuredFieldTypesByLabel`, whose registry
   * replaces this global one for that label (it is not merged with
   * it). It does not affect `;bs` components, exactly as on the
   * sign side.
   */
  structuredFieldTypes?: Record<string, StructuredFieldType>;
}

/**
 * An asynchronous `keyid`→key resolver for `verifyRequestAsync` /
 * `verifyAllLabelsAsync`: the same contract as the synchronous
 * `VerifyOptions.keyResolver`, except the lookup may be asynchronous —
 * a key fetched on demand from a JWKS endpoint, a Vault, or a KMS —
 * so it may return the key directly or a `Promise` of it. A
 * synchronous resolver is still assignable here: a function returning
 * `KeyObject | undefined` satisfies this type, so existing resolvers
 * keep working through the async entry points unchanged.
 *
 * Containment is the same as on the sync path: an unknown `keyid`
 * resolves to `undefined` and fails with `KEY_RESOLUTION_FAILED`, a
 * resolver that throws — or that resolves to a value that is not a
 * `KeyObject` — is contained to `VERIFICATION_ERROR`, and the
 * resolver's own error (or the offending value) is never copied into
 * the result, so a backend outage cannot leak its internals into a
 * verification verdict.
 */
export type AsyncKeyResolver = (
  keyId: string,
) => KeyObject | undefined | Promise<KeyObject | undefined>;

/**
 * Options for `verifyRequestAsync`: exactly `VerifyOptions`, except
 * `keyResolver` may be asynchronous (see `AsyncKeyResolver`). Every
 * other option — `key`, `candidateKeys`, freshness windows, pinning,
 * `replayCache`, and the rest — keeps its sync meaning and its sync
 * validation: the async entry point accepts no new option key, so the
 * unknown-option check runs against the same `VERIFY_OPTION_KEYS`
 * table as `verifyRequest` (backlog #1439: no key-table sync was
 * needed). The `replayCache` / `NonceStore` is reused as-is: its
 * `check` stays synchronous and is consulted only after the
 * cryptographic check passes, so a failed verification never records
 * a nonce — the same rule `verifyRequest` enforces (backlog #1444).
 */
export interface VerifyOptionsAsync
  extends Omit<VerifyOptions, "keyResolver"> {
  keyResolver?: AsyncKeyResolver;
}

export interface VerifyResult {
  ok: boolean;
  reason?: string;
  /**
   * Machine-readable failure code. Present on every failure; stable
   * across versions (the human `reason` strings may be reworded).
   */
  code?: VerifyFailureCode;
  label: string;
  keyId?: string | undefined;
  alg?: string | undefined;
  /**
   * The `nonce` signature-input parameter parsed from the request, as
   * seen on the wire (i.e. *before* signature verification establishes
   * its authenticity). Absent when the signer did not send one.
   */
  nonce?: string | undefined;
  /**
   * The `tag` signature-input parameter parsed from the request, as
   * seen on the wire (i.e. *before* signature verification establishes
   * its authenticity). Absent when the signer did not send one.
   */
  tag?: string | undefined;
  /**
   * The `Signature-Agent` member for this signature's label (IETF Web
   * Bot Auth draft §5.2.1): the `https` URI the signer pointed at as
   * the place its key material can be found. Parsed from the
   * `Signature-Agent` header — the dictionary member keyed by this
   * label, or the legacy bare-String form, which is treated as a
   * single member keyed by this label. Like `nonce` / `tag`, it is
   * the wire value even on failure results, so a caller auditing a
   * rejection sees what was claimed. Absent (`undefined`) when the
   * request carries no `Signature-Agent` header, when the header has
   * no member for this label, or when the member carries parameters
   * (the draft says a verifier MUST ignore such a member — see
   * `src/signatureAgent.ts` for the -00 `type`-parameter history).
   * On an `INVALID_SIGNATURE_AGENT` failure it carries the rejected
   * member string. Never fetched: the URI only names where keys live.
   * Attribution on a *successful* result follows the draft's §5.2.2
   * rule: the member is reported here only when the signature
   * actually covers it (`"signature-agent";key="<label>"`, or the
   * bare `signature-agent` field, which binds the whole header
   * value). A well-formed member the signature never covered is not
   * attributed — it stays `undefined` on `ok: true` even though the
   * header is on the wire. On failure results the field is the wire
   * claim (see `extractSignatureAgent`), so a rejection stays
   * auditable; a failed verification attributes nothing. The
   * `INVALID_SIGNATURE_AGENT` rejection itself applies only under
   * the same coverage rule: a header the signature never bound as
   * this label's agent member (not covered, or covered only via a
   * serialization form such as `;sf`) is ignored, not rejected.
   */
  signatureAgent?: string | undefined;
  /**
   * The `created` signature-input parameter parsed from the request,
   * as seen on the wire (i.e. *before* signature verification
   * establishes its authenticity), in Unix seconds. Absent when the
   * signer did not send one. Callers that need the raw signing
   * instant for logging, metrics, or a custom age window read it
   * here instead of re-parsing the `signature-input` header — a
   * second parse could disagree with this library's parsing.
   */
  created?: number | undefined;
  /**
   * The `expires` signature-input parameter parsed from the request,
   * as seen on the wire (i.e. *before* signature verification
   * establishes its authenticity), in Unix seconds. Absent when the
   * signer did not send one. Like `created`, it is the wire value
   * even on failure results: a tampered timestamp still reports the
   * tampered value, because the failure is about authenticity, not
   * about what was sent.
   */
  expires?: number | undefined;
  /**
   * The covered component identifiers parsed from the request's
   * `signature-input` header, as seen on the wire (i.e. *before*
   * signature verification establishes their authenticity), in
   * signature-input order — the same order the signer declared them.
   * Like `nonce` / `tag` / `created` / `expires`, it is the wire
   * value even on failure results, so a webhook receiver can audit
   * exactly which components a (possibly tampered) signature claimed
   * to cover without re-parsing the header — a second parse could
   * disagree with this library's parsing. Absent when the component
   * list could not be parsed at all (missing or malformed
   * `signature-input`): this field is never fabricated. Always a
   * detached copy: mutating it never affects a later verification.
   */
  coveredComponents?: string[] | undefined;
  /**
   * Per-label results, in wire order. Set only on the aggregate
   * result `createVerifiedHandler` passes to the business handler
   * when it verifies with `verifyAllLabels` (`CreateVerifiedHandlerOptions.verifyAllLabels`):
   * the aggregate itself has `ok: true` and an empty `label` (no
   * single label owns it), and this field carries each label's own
   * `VerifyResult` so the handler can log or audit per signer
   * (`keyId` / `alg` / `nonce` / `created` per label). `verifyRequest`
   * and `verifyAllLabels` never set it — they return one result per
   * label directly.
   */
  perLabelResults?: VerifyResult[] | undefined;
}

/**
 * Validate the `key` / `keyResolver` / `candidateKeys` selection of a
 * verify call. This is a caller configuration error, not a verification
 * failure, so it throws rather than returning `{ ok: false }`.
 */
function assertKeyConfig(
  opts: Pick<VerifyOptions, "key" | "keyResolver" | "candidateKeys">,
): void {
  // A `null` key is a caller mistake, not a missing key: without this
  // guard the `key === undefined` check below misses it and
  // `verifyWithKey` dereferences it in `assertHmacSecretLength`
  // (`key.symmetricKeySize`), throwing a bare TypeError instead of a
  // configuration error in this entry point's own words. Runs before
  // the mutual-exclusion count, so a `null` key is named as `key`
  // even alongside a resolver. (Backlog #1382.)
  if (opts.key === null)
    throw new Error(
      "verifyRequest: `key` must be a KeyObject, got null",
    );
  const set =
    (opts.key !== undefined ? 1 : 0) +
    (opts.keyResolver !== undefined ? 1 : 0) +
    (opts.candidateKeys !== undefined ? 1 : 0);
  if (set > 1)
    throw new Error(
      "verifyRequest: `key`, `keyResolver`, and `candidateKeys` are mutually exclusive — pass exactly one",
    );
}

/**
 * Validate the shape of the opt-in single-key fallback store: it must
 * look like a `JwksKeyStore` (a `resolve` and a `resolveOnlyKey`
 * function). A duck-type check, not `instanceof` — the store may come
 * from a second copy of the module. This is a caller configuration
 * error, not a verification failure, so it throws rather than
 * returning `{ ok: false }`. `caller` names the entry point for the
 * message (`verifyRequest` / `verifyAllLabels`).
 */
function assertSingleKeyFallbackStore(
  store: JwksKeyStore | undefined,
  caller:
    | "verifyRequest"
    | "verifyAllLabels"
    | "verifyRequestAsync"
    | "verifyAllLabelsAsync",
): void {
  if (store === undefined) return;
  const shape = store as unknown as {
    resolve?: unknown;
    resolveOnlyKey?: unknown;
  };
  if (
    typeof store !== "object" ||
    store === null ||
    typeof shape.resolve !== "function" ||
    typeof shape.resolveOnlyKey !== "function"
  )
    throw new Error(
      `${caller}: \`singleKeyFallback\` must be a JwksKeyStore`,
    );
}

/**
 * Validate the opt-in single-key fallback pairing: the store must be
 * store-shaped (see `assertSingleKeyFallbackStore`), and the
 * `keyResolver` in play must be exactly that store's `resolve`. A
 * non-JWKS resolver — or a static `key` / `candidateKeys` with no
 * resolver at all — cannot fall back to the store's only key, so
 * pairing the opt-in with anything else is a caller configuration
 * error (throw), not a verification failure. `caller` names the entry
 * point for the message.
 */
function assertSingleKeyFallback(
  opts: Pick<VerifyOptions, "keyResolver" | "singleKeyFallback">,
  caller:
    | "verifyRequest"
    | "verifyAllLabels"
    | "verifyRequestAsync"
    | "verifyAllLabelsAsync",
): void {
  assertSingleKeyFallbackStore(opts.singleKeyFallback, caller);
  const store = opts.singleKeyFallback;
  if (store === undefined) return;
  if (opts.keyResolver !== store.resolve)
    throw new Error(
      `${caller}: \`singleKeyFallback\` requires \`keyResolver\` to be that store's \`resolve\` — a non-JWKS resolver cannot fall back to the store's only key`,
    );
}

/**
 * Validate the `candidateKeys` rotation list. An empty list, a
 * non-array, or an entry that is not a KeyObject is a caller
 * configuration error (throw), not a verification failure.
 */
function assertCandidateKeys(keys: KeyObject[] | undefined): void {
  if (keys === undefined) return;
  if (!Array.isArray(keys) || keys.length === 0)
    throw new Error(
      "verifyRequest: `candidateKeys` must be a non-empty array of KeyObjects",
    );
  for (let i = 0; i < keys.length; i++) {
    const entry = keys[i] as KeyObject | null | undefined;
    if (!isKeyObject(entry))
      throw new Error(
        `verifyRequest: \`candidateKeys[${i}]\` must be a KeyObject, got ${
          entry === null
            ? "null"
            : Array.isArray(entry)
              ? "an array"
              : typeof entry
        }`,
      );
  }
}

/**
 * Validate the `maxSignatureAgeSec` option. A bogus window is a caller
 * configuration error (throw), not a verification failure.
 */
function assertMaxSignatureAgeSec(value: number | undefined): void {
  if (value === undefined) return;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0)
    throw new Error(
      `verifyRequest: \`maxSignatureAgeSec\` must be a non-negative finite number, got ${typeof value === "number" ? String(value) : typeof value}`,
    );
}

/**
 * Replay-lifetime consistency (backlog #1411): a replay cache only
 * protects a signature while it still remembers the nonce. A signature
 * whose lifetime runs past the cache's tracking window can be replayed
 * once the nonce is forgotten — the crypto, freshness and nonce checks
 * all still pass, because the forgotten nonce looks never-seen. The
 * check below is therefore a caller configuration error (throw), not a
 * verification verdict, and it runs after the cryptographic check (so a
 * forgery still reports `SIGNATURE_MISMATCH`) and after the
 * freshness/`SIGNATURE_TOO_OLD` checks (so an already-dead signature
 * keeps its clean verdict) — but before the nonce is recorded, so a
 * rejected verification never pollutes the cache.
 *
 * The signature's lifetime is bounded from its `created` (the earliest
 * moment it could first have been seen) to the last moment it stays
 * acceptable: the tighter of `expires - created` and `maxSignatureAgeSec`
 * when both exist. A store that exposes a numeric `ttlSec`
 * (`ReplayCache` does, via a read-only accessor) is compared against
 * that lifetime; a custom `NonceStore` without one cannot be compared
 * (its window is unknown) and is skipped for the length comparison —
 * but an unbounded lifetime is rejected for every store, with or without
 * an exposed TTL.
 *
 * Cases, for a nonce-carrying signature with a store configured:
 * - no `created`: the lifetime cannot be anchored at all (and
 *   `maxSignatureAgeSec` cannot apply without one) — throw. Callers
 *   that set `requireCreated` never reach this: undated signatures are
 *   rejected earlier with `MISSING_CREATED`.
 * - no bound at all (no `expires`, no `maxSignatureAgeSec`): throw.
 * - bound longer than the store's TTL: throw.
 * - bound within the TTL: pass.
 * A signature without a nonce never consults the store, so this check
 * does not apply to it (use `requireNonce` to reject those instead).
 * `verifyAllLabels` delegates per label to `verifyRequest`, so each
 * label is checked against its own store/TTL and its own
 * `maxSignatureAgeSec` — a throw out of one label propagates out of
 * `verifyAllLabels` as a caller configuration error.
 */
function assertReplayLifetimeConsistency(
  cache: NonceStore | undefined,
  nonce: string | undefined,
  created: number | undefined,
  expires: number | undefined,
  maxAge: number | undefined,
): void {
  if (cache === undefined) return;
  if (nonce === undefined || nonce === "") return;
  if (created === undefined)
    throw new Error(
      "verifyRequest: `replayCache` is configured but the signature carries no `created`, so its lifetime cannot be bounded against the cache TTL — set `requireCreated` to reject undated signatures, or have the signer include `created` (with `maxSignatureAgeSec` or a short `expires`)",
    );
  const bounds: number[] = [];
  if (expires !== undefined) bounds.push(expires - created);
  if (maxAge !== undefined) bounds.push(maxAge);
  if (bounds.length === 0)
    throw new Error(
      "verifyRequest: `replayCache` is configured but the signature lifetime is unbounded (no `expires` and `maxSignatureAgeSec` is unset): the nonce would be forgotten after the cache TTL while the signature still verifies — set `maxSignatureAgeSec` (no larger than the cache TTL) or require the signer to send a short `expires`",
    );
  // A custom store may not expose its tracking window; only
  // `ReplayCache` is required to (read-only `ttlSec` accessor). An
  // unexposed window cannot be compared, so the length check is
  // skipped for it — the unbounded cases above already threw.
  const ttlSec = (cache as { ttlSec?: unknown }).ttlSec;
  if (typeof ttlSec !== "number") return;
  const lifetime = Math.min(...bounds);
  if (lifetime > ttlSec)
    throw new Error(
      `verifyRequest: \`replayCache\` TTL (${ttlSec}s) is shorter than the signature lifetime (${lifetime}s): a replay after the nonce is forgotten would still verify — set \`maxSignatureAgeSec\` no larger than ${ttlSec} or shorten the signature's \`expires\``,
    );
}

/**
 * Validate the global clock options (`now` / `clockSkewToleranceSec` /
 * `expiredToleranceSec`). A bogus value is a caller configuration error
 * (throw), not a verification failure — the same fail-fast rule as the
 * per-label maps (`assertClockSkewToleranceSecByLabel` /
 * `assertExpiredToleranceSecByLabel`), which this mirrors: `now` must
 * be a non-negative integer number of Unix seconds (the signing side's
 * `assertTimestamp` requires integer `created`/`expires`, and a
 * fractional `now` would compare against integer wire timestamps);
 * `clockSkewToleranceSec` must be a positive finite number; and
 * `expiredToleranceSec` must be a non-negative finite number. A NaN
 * `now` would silently disable every freshness check (all comparisons
 * against NaN are false, so EXPIRED / CREATED_IN_FUTURE /
 * SIGNATURE_TOO_OLD / NONCE_REPLAY could never trigger), and a NaN
 * tolerance would disable its own check the same way — so both are
 * rejected here, before any header is read and before any crypto runs.
 * `caller` names the entry point for the message; the response-side
 * entry points (`verifyResponse` / `verifyAllResponseLabels`) inherit
 * this check through their delegation to `verifyRequest` /
 * `verifyAllLabels`.
 */
function assertVerifyClockOptions(
  now: number,
  skew: number,
  expiredTolerance: number,
  caller:
    | "verifyRequest"
    | "verifyAllLabels"
    | "verifyRequestAsync"
    | "verifyAllLabelsAsync",
): void {
  if (typeof now !== "number" || !Number.isInteger(now) || now < 0)
    throw new Error(
      `${caller}: \`now\` must be a non-negative integer number of Unix seconds, got ${typeof now === "number" ? String(now) : typeof now}`,
    );
  if (typeof skew !== "number" || !Number.isFinite(skew) || skew <= 0)
    throw new Error(
      `${caller}: \`clockSkewToleranceSec\` must be a positive finite number, got ${typeof skew === "number" ? String(skew) : typeof skew}`,
    );
  if (
    typeof expiredTolerance !== "number" ||
    !Number.isFinite(expiredTolerance) ||
    expiredTolerance < 0
  )
    throw new Error(
      `${caller}: \`expiredToleranceSec\` must be a non-negative finite number, got ${typeof expiredTolerance === "number" ? String(expiredTolerance) : typeof expiredTolerance}`,
    );
}

/**
 * Validate one signature-header length limit
 * (`maxSignatureInputLength` / `maxSignatureLength`). A bogus limit is
 * a caller configuration error (throw), not a verification failure —
 * the same fail-fast rule as `maxBodyBytes` on the JWKS side: a
 * zero or negative limit would reject every signature, and a
 * fractional one has no meaning in bytes, so both are caller bugs,
 * never policy. `caller` names the entry point for the message
 * (`verifyRequest` / `verifyAllLabels`).
 */
function assertHeaderLengthLimit(
  value: number | undefined,
  name: "maxSignatureInputLength" | "maxSignatureLength",
  caller:
    | "verifyRequest"
    | "verifyAllLabels"
    | "verifyResponse"
    | "verifyAllResponseLabels"
    | "verifyRequestAsync"
    | "verifyAllLabelsAsync"
    | "verifyResponseAsync"
    | "verifyAllResponseLabelsAsync",
): void {
  if (value === undefined) return;
  if (typeof value !== "number" || !Number.isInteger(value) || value <= 0)
    throw new Error(
      `${caller}: \`${name}\` must be a positive integer (bytes), got ${typeof value === "number" ? String(value) : typeof value}`,
    );
}

/**
 * Enforce the signature-header length limits on the raw header values,
 * before any parsing runs. Returns the fail-closed `VerifyResult`
 * when either header exceeds its limit, or `undefined` when both are
 * within bounds. Length is measured in UTF-8 bytes
 * (`Buffer.byteLength`), on the joined header value the parser would
 * see — so a multi-value field is measured after joining, and a
 * non-ASCII header is measured in bytes, not characters. The
 * `signature-input` limit is checked first: the input header is the
 * one the parser touches first. Missing headers (`undefined`) are
 * skipped here — their absence is reported by the caller's own
 * `MISSING_*` checks, not by this gate. `opts` itself is shape-guarded
 * first (backlog #1394): a `null` / non-object / array `opts` throws a
 * plain named `Error` instead of a bare `TypeError` from the first
 * `opts.maxSignatureInputLength` dereference.
 */
export function checkSignatureHeaderLengths(
  sigInput: string | undefined,
  sigField: string | undefined,
  opts: Pick<VerifyOptions, "maxSignatureInputLength" | "maxSignatureLength">,
  label: string,
  caller:
    | "verifyRequest"
    | "verifyResponse"
    | "verifyAllLabels"
    | "verifyAllResponseLabels"
    | "verifyRequestAsync"
    | "verifyAllLabelsAsync"
    | "verifyResponseAsync"
    | "verifyAllResponseLabelsAsync" = "verifyRequest",
): VerifyResult | undefined {
  assertObjectParam("checkSignatureHeaderLengths", "opts", opts);
  // A bogus limit is a caller configuration error, not a verification
  // failure — validated here as well as in `verifyRequest`, because
  // the response-side and multi-label entry points gate on this
  // helper before `verifyRequest`'s own asserts run.
  assertHeaderLengthLimit(opts.maxSignatureInputLength, "maxSignatureInputLength", caller);
  assertHeaderLengthLimit(opts.maxSignatureLength, "maxSignatureLength", caller);
  const inputLimit =
    opts.maxSignatureInputLength ?? DEFAULT_MAX_SIGNATURE_INPUT_LENGTH;
  if (sigInput !== undefined) {
    const bytes = Buffer.byteLength(sigInput, "utf8");
    if (bytes > inputLimit)
      return {
        ok: false,
        code: "SIGNATURE_INPUT_TOO_LARGE",
        reason: `signature-input header is ${bytes} bytes, over the maxSignatureInputLength=${inputLimit} byte limit`,
        label,
      };
  }
  const sigLimit =
    opts.maxSignatureLength ?? DEFAULT_MAX_SIGNATURE_LENGTH;
  if (sigField !== undefined) {
    const bytes = Buffer.byteLength(sigField, "utf8");
    if (bytes > sigLimit)
      return {
        ok: false,
        code: "SIGNATURE_TOO_LARGE",
        reason: `signature header is ${bytes} bytes, over the maxSignatureLength=${sigLimit} byte limit`,
        label,
      };
  }
  return undefined;
}

/** The RFC 9421 signature algorithms this library implements. */
type SupportedAlg =
  | "ed25519"
  | "hmac-sha256"
  | "hmac-sha512"
  | "ecdsa-p256-sha256"
  | "ecdsa-p384-sha384"
  | "ecdsa-p521-sha512"
  | "rsa-pss-sha512"
  | "rsa-v1_5-sha256";

/**
 * Infer the signature algorithm from the resolved key's shape. Used only
 * under the explicit `algFallback: "infer"` opt-in, when the
 * signature-input carries no `alg` parameter. An unmappable key shape is
 * a caller configuration error (throw), not a verification failure.
 * Delegates to the shared `keys.inferAlgFromKeyShape` mapping (the same
 * one the sign side uses for `SignOptions.alg: "infer"`) and rethrows an
 * unmappable shape with this entry point's own wording, so the pinned
 * error message is unchanged.
 */
function inferAlgFromKeyShape(key: KeyObject): SupportedAlg {
  try {
    return inferAlgFromKey(key);
  } catch {
    throw new Error(
      `verifyRequest: algFallback "infer" cannot infer an algorithm for ${describeKey(key)} — supported key shapes are secret keys (hmac-sha256), ed25519 keys, P-256 (prime256v1) EC keys, P-384 (secp384r1) EC keys, P-521 (secp521r1) EC keys, and RSA keys (rsa-pss-sha512)`,
    );
  }
}

/**
 * Under the explicit `algFallback: "infer"` opt-in, a wire-carried `alg`
 * must agree with the resolved key's shape. A mismatch (e.g. wire
 * `alg="ed25519"` with a `secret` key) is a caller configuration error
 * (throw) rather than a confusing `VERIFICATION_ERROR` from the crypto
 * layer. Unknown `alg` values are left alone: they still fail with
 * `UNSUPPORTED_ALG` in the crypto dispatch below. The shape predicate
 * itself lives in `keys.ts` and is shared with the sign side, so the
 * two sides can never disagree about which alg goes with which key.
 * (On the default path the same pairing is enforced with an
 * `ALG_NOT_ALLOWED` verdict instead — see `verifyWithKey`, backlog
 * #1410 — so only the opt-in path throws.)
 */
function assertAlgMatchesKeyShape(alg: SupportedAlg, key: KeyObject): void {
  if (algMatchesKeyShape(alg, key)) return;
  throw new Error(
    `verifyRequest: wire alg "${alg}" is incompatible with the configured key (${describeKey(key)}) — pass a matching key or remove the algFallback "infer" opt-in`,
  );
}

/**
 * Validate the `allowEmptyCoveredComponents` option. A non-boolean
 * value is a caller configuration error, not a verification failure,
 * so it throws rather than returning `{ ok: false }` — a truthy
 * non-boolean (e.g. `"yes"`) must never silently open the
 * empty-signature escape hatch.
 */
function assertAllowEmptyCoveredComponents(
  value: boolean | undefined,
): void {
  if (value === undefined) return;
  if (typeof value !== "boolean")
    throw new Error(
      `verifyRequest: \`allowEmptyCoveredComponents\` must be a boolean, got ${value === null ? "null" : typeof value}`,
    );
}

/**
 * Validate the `expectedSignatureAgent` pin. The expected value is
 * compared against the attributed `Signature-Agent` member, which
 * the draft requires to be an absolute `https` URI — so an expected
 * value that is not one can never match, and is a caller
 * configuration error (throw, fail-fast), not a verification
 * failure every signature would trip. `caller` names the entry
 * point for the message; the response-side entry points inherit
 * this check through their delegation to `verifyRequest` /
 * `verifyAllLabels`.
 */
function assertExpectedSignatureAgent(
  value: string | undefined,
  caller:
    | "verifyRequest"
    | "verifyAllLabels"
    | "verifyRequestAsync"
    | "verifyAllLabelsAsync",
): void {
  if (value === undefined) return;
  if (typeof value !== "string" || !isHttpsUri(value))
    throw new Error(
      `${caller}: \`expectedSignatureAgent\` must be an absolute https URI, got ${typeof value === "string" ? JSON.stringify(value) : value === null ? "null" : typeof value}`,
    );
}

/**
 * Validate the `requiredComponents` option. A malformed list is a caller
 * configuration error, not a verification failure, so it throws rather
 * than returning `{ ok: false }`.
 */
function assertRequiredComponents(
  components: string[] | undefined,
): void {
  if (components === undefined) return;
  if (!Array.isArray(components))
    throw new Error(
      "verifyRequest: `requiredComponents` must be an array of component identifiers",
    );
  for (const c of components) {
    if (typeof c !== "string" || c === "")
      throw new Error(
        `verifyRequest: \`requiredComponents\` entries must be non-empty strings, got ${typeof c === "string" ? '""' : typeof c}`,
      );
  }
}

/** Every algorithm this library implements (the `SignAlg` union). */
const KNOWN_ALGS: readonly string[] = [
  "ed25519",
  "hmac-sha256",
  "hmac-sha512",
  "ecdsa-p256-sha256",
  "ecdsa-p384-sha384",
  "ecdsa-p521-sha512",
  "rsa-pss-sha512",
  "rsa-v1_5-sha256",
];

/**
 * Validate the `allowedAlgs` option. A malformed whitelist is a caller
 * configuration error, not a verification failure, so it throws rather
 * than returning `{ ok: false }`. An empty list is rejected for the
 * same reason: a whitelist that accepts nothing is a misconfiguration
 * (to reject everything, do not verify), not a policy — and silently
 * treating it as "no check" would invert the caller's intent.
 */
function assertAllowedAlgs(algs: SignAlg[] | undefined): void {
  if (algs === undefined) return;
  if (!Array.isArray(algs) || algs.length === 0)
    throw new Error(
      "verifyRequest: `allowedAlgs` must be a non-empty array of algorithm names",
    );
  for (const alg of algs) {
    if (typeof alg !== "string" || !KNOWN_ALGS.includes(alg))
      throw new Error(
        `verifyRequest: \`allowedAlgs\` entries must name an implemented algorithm, got ${typeof alg === "string" ? `"${alg}"` : typeof alg}`,
      );
  }
}

/**
 * Whether the signature covers the whole `Digest` field of this
 * message (RFC 3230 legacy body binding, backlog #1100). Component
 * ids arrive base-lowercased with their parameters attached
 * (`digest`, `digest;bs`, `digest;req`, … — see `parseComponentIds`),
 * so the base name is the part before the first `;`. `;req` binds
 * the associated request's Digest, `;tr` the trailers, and
 * `;key="…"` one dictionary member — none of those is this message's
 * whole Digest field, so they do not trigger the whole-field body
 * binding check; `;bs`/`;sf` only change how the value enters the
 * signature base, not which field is bound.
 */
function coversWholeDigestField(componentIds: string[]): boolean {
  return componentIds.some((id) => {
    const [base, ...params] = id.split(";");
    if (base !== "digest") return false;
    return !params.some(
      (p) => p === "req" || p === "tr" || p.startsWith("key="),
    );
  });
}

/**
 * Whether the request carries a body worth binding: a non-empty
 * string, `Buffer`, or `Uint8Array` (`Buffer` is a `Uint8Array`
 * subclass, so one `instanceof` covers both binary forms). Any
 * other runtime body shape (a body the digest checks cannot
 * consume, backlog #1280) is not counted here — it is reported by
 * the digest checks themselves when a `content-digest` header is
 * present, and `requireContentDigest` does not speak for it.
 */
function hasNonEmptyBody(body: unknown): boolean {
  if (typeof body === "string") return body.length > 0;
  if (body instanceof Uint8Array) return body.byteLength > 0;
  return false;
}

/**
 * Split a component identifier into the bare base name and whether it
 * carries the RFC 9421 §2.4 `;req` parameter, for the
 * `requiredComponents` coverage check (backlog #1267). Component ids
 * arrive base-lowercased with their parameters attached
 * (`content-digest;bs`, `content-digest;req`, … — see
 * `parseComponentIds`), so the base name is the part before the first
 * `;` and `;req` is a bare parameter token. The other parameters
 * (`;bs`, `;sf`, `;key="…"`, `;tr`) only change how the value enters
 * the signature base, not which component is bound, so they do not
 * affect the coverage decision — but `;req` redirects the binding to
 * the associated request, so a `;req` coverage must never satisfy a
 * plain requirement for this message's component (and vice versa).
 * Both sides are lowercased, matching the case-insensitive coverage
 * convention; surrounding whitespace on either side is tolerated.
 */
function splitComponentIdForCoverage(id: string): {
  base: string;
  req: boolean;
} {
  const [base, ...params] = id.toLowerCase().split(";");
  return {
    base: (base ?? "").trim(),
    req: params.some((p) => p.trim() === "req"),
  };
}

/**
 * The `VerifyOptions` field names, kept as a data list so the
 * fail-closed unknown-option check (backlog #1251) can never drift
 * from the interface: add a field to `VerifyOptions` and add its
 * name here in the same commit. `VERIFY_ALL_OPTION_KEYS` is this
 * list minus `"label"` (which `VerifyAllOptions` omits) plus the
 * per-label keys — the response-side `VerifyAllResponseOptions`
 * allowlist is that list plus `"request"`.
 */
export const VERIFY_OPTION_KEYS: readonly string[] = [
  "key",
  "keyResolver",
  "singleKeyFallback",
  "candidateKeys",
  "label",
  "now",
  "clockSkewToleranceSec",
  "expiredToleranceSec",
  "requireCreated",
  "requireExpires",
  "requireNonce",
  "requireTag",
  "requireContentDigest",
  "maxSignatureAgeSec",
  "maxSignatureInputLength",
  "maxSignatureLength",
  "expectedKeyId",
  "expectedTag",
  "expectedSignatureAgent",
  "algFallback",
  "allowedAlgs",
  "replayCache",
  "requiredComponents",
  "allowEmptyCoveredComponents",
  "structuredFieldTypes",
];

export const VERIFY_ALL_OPTION_KEYS: readonly string[] = [
  ...VERIFY_OPTION_KEYS.filter((k) => k !== "label"),
  "keys",
  "expectedKeyIds",
  "expectedTags",
  "expectedSignatureAgentByLabel",
  "keyResolvers",
  "candidateKeysByLabel",
  "maxSignatureAgeSecByLabel",
  "maxSignatureInputLengthByLabel",
  "maxSignatureLengthByLabel",
  "clockSkewToleranceSecByLabel",
  "expiredToleranceSecByLabel",
  "requiredComponentsByLabel",
  "requiredLabels",
  "algFallbackByLabel",
  "allowedAlgsByLabel",
  "requireCreatedByLabel",
  "requireExpiresByLabel",
  "requireNonceByLabel",
  "replayCacheByLabel",
  "requireTagByLabel",
  "requireContentDigestByLabel",
  "structuredFieldTypesByLabel",
  "allowEmptyCoveredComponentsByLabel",
];

/**
 * Verify an RFC 9421 signed request: rebuild the signature base from the
 * covered components, check the cryptographic signature, then enforce
 * freshness (expires / created).
 *
 * Never throws on verification failure: returns `{ ok: false, code, reason }`.
 * For a throwing variant, see `verifyRequestOrThrow`.
 *
 * Throws only on caller configuration errors (e.g. more than one of
 * `key` / `keyResolver` / `candidateKeys` set, or none of them set —
 * and a replay cache combined with a nonce-carrying signature whose
 * lifetime is unbounded or longer than the cache TTL, see
 * `assertReplayLifetimeConsistency` — and a configured HMAC secret shorter
 * than the per-algorithm floor (≥ 32 bytes for `hmac-sha256`, ≥ 64 bytes
 * for `hmac-sha512`), which is rejected loudly on both the sign and verify
 * sides). An unknown option key is likewise a configuration error:
 * `assertNoUnknownOptions` runs first among the option checks, so a
 * misspelled freshness or pinning key (`maxSignatureAge`,
 * `requireNonces`) throws instead of silently disabling the check it
 * names (backlog #1251). A `null` / non-object `req` or `opts` is the
 * same class of caller bug and throws a named `Error`
 * (`verifyRequest: req/opts must be an object`) before any of those
 * checks — the shape guard runs first because the option checks
 * dereference `opts` themselves (backlog #1344).
 */
export function verifyRequest(
  req: RequestLike,
  opts: VerifyOptions,
): VerifyResult {
  assertObjectParam("verifyRequest", "req", req);
  assertObjectParam("verifyRequest", "opts", opts);
  assertNoUnknownOptions(opts, VERIFY_OPTION_KEYS, "verifyRequest");
  assertKeyConfig(opts);
  assertSingleKeyFallback(opts, "verifyRequest");
  assertCandidateKeys(opts.candidateKeys);
  assertMaxSignatureAgeSec(opts.maxSignatureAgeSec);
  assertHeaderLengthLimit(opts.maxSignatureInputLength, "maxSignatureInputLength", "verifyRequest");
  assertHeaderLengthLimit(opts.maxSignatureLength, "maxSignatureLength", "verifyRequest");
  assertRequiredComponents(opts.requiredComponents);
  assertAllowEmptyCoveredComponents(opts.allowEmptyCoveredComponents);
  assertExpectedSignatureAgent(opts.expectedSignatureAgent, "verifyRequest");
  assertAllowedAlgs(opts.allowedAlgs);
  assertStructuredFieldTypes(opts.structuredFieldTypes, "verifyRequest");
  const label = opts.label ?? "sig1";
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const skew = opts.clockSkewToleranceSec ?? 60;
  const expiredTolerance = opts.expiredToleranceSec ?? 0;
  assertVerifyClockOptions(now, skew, expiredTolerance, "verifyRequest");

  const sigInput = getHeader(req.headers, "signature-input");
  if (!sigInput)
    return {
      ok: false,
      code: "MISSING_SIGNATURE_INPUT",
      reason: "missing signature-input header",
      label,
    };
  const sigField = getHeader(req.headers, "signature");
  if (!sigField)
    return {
      ok: false,
      code: "MISSING_SIGNATURE",
      reason: "missing signature header",
      label,
    };

  // Header length limits (fail-closed, before any parsing): an
  // oversized header is rejected without the parser ever running
  // over it. Checked after the presence checks above, so a missing
  // header still reports its own MISSING_* code.
  const tooLarge = checkSignatureHeaderLengths(sigInput, sigField, opts, label);
  if (tooLarge !== undefined) return tooLarge;

  let parsed;
  try {
    parsed = parseSignatureInput(sigInput, label);
  } catch (e) {
    return {
      ok: false,
      code: "MALFORMED_SIGNATURE_INPUT",
      reason: `bad signature-input: ${(e as Error).message}`,
      label,
    };
  }

  // The `Signature-Agent` member for this label, read once and echoed
  // on every result below (and passed into `verifyWithKey`, which
  // enforces it after the cryptographic check). It depends only on
  // the headers and the label, never on the parsed params — so it is
  // computed here, after the header parses, where every later return
  // site can see it. A malformed header is not thrown here: it is
  // reported through `agent.invalidReason`, so the never-throws
  // contract holds and the failure surfaces as
  // `INVALID_SIGNATURE_AGENT` once crypto passes.
  const agent = extractSignatureAgent(req.headers, label);

  let base: string;
  // Empty covered-component list (backlog #1409): a signature that
  // covers nothing binds nothing — the base would be just the
  // `"@signature-params"` line, so a cryptographically valid empty
  // signature would verify as `ok: true` while attesting to no
  // content at all. The sign side already refuses to mint one
  // (`signRequest` throws on an empty `coveredComponents` list), so
  // the verify side refuses a foreign one the same way. Checked
  // here — after the header parsed, before the `requiredComponents`
  // policy check (an empty list reports this more specific code),
  // before any key resolution or crypto work, and before the replay
  // cache is consulted, so a rejected empty signature never records
  // its nonce. `allowEmptyCoveredComponents: true` opts out for
  // interop with a signer that legitimately signs nothing.
  // `verifyAllLabels` and `verifyResponse` inherit this through
  // their delegation to `verifyRequest`.
  if (
    parsed.componentIds.length === 0 &&
    opts.allowEmptyCoveredComponents !== true
  )
    return {
      ok: false,
      code: "EMPTY_COVERED_COMPONENTS",
      reason:
        "signature covers no components: an empty covered-component list binds nothing",
      label,
      keyId: parsed.params.keyid,
      alg: parsed.params.alg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  // Required covered components (opt-in, fail-fast policy check): a
  // signature covering only "@method" is cryptographically valid but
  // protects nothing. This runs *before* any crypto work — a missing
  // component is a policy violation, not an authenticity verdict — and
  // compares by component base name, case-insensitively, matching the
  // `cid.toLowerCase()` convention of `resolveComponent`: value
  // parameters (`;bs`, `;sf`, `;key="…"`, `;tr`) only change how the
  // value enters the signature base, so e.g. `"content-digest";bs`
  // (a strictly stronger, byte-level body binding) satisfies a
  // `content-digest` requirement. The one exception is `;req`
  // (backlog #1267): it redirects the binding to the associated
  // request, so a `;req` coverage must match a `;req` requirement
  // exactly — `"content-digest";req` does not satisfy
  // `content-digest` (this message's body would be unbound), and a
  // plain `content-digest` does not satisfy `content-digest;req`.
  const requiredComponents = opts.requiredComponents;
  if (requiredComponents !== undefined && requiredComponents.length > 0) {
    const covered = parsed.componentIds.map((c) =>
      splitComponentIdForCoverage(c),
    );
    const missing = requiredComponents.filter((r) => {
      const want = splitComponentIdForCoverage(r);
      return !covered.some(
        (c) => c.base === want.base && c.req === want.req,
      );
    });
    if (missing.length > 0)
      return {
        ok: false,
        code: "MISSING_REQUIRED_COMPONENT",
        reason: `signature does not cover required component${missing.length === 1 ? "" : "s"}: ${missing
          .map((m) => `"${m}"`)
          .join(", ")}`,
        label,
        keyId: parsed.params.keyid,
        alg: parsed.params.alg,
        nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
      };
  }
  // Algorithm whitelist (opt-in, fail-fast policy check): a signature
  // whose wire `alg` is outside `allowedAlgs` is a policy violation,
  // not an authenticity verdict, so it is rejected here — after the
  // header parsed, before the signature base is rebuilt, before any
  // key resolution, and before any crypto work. An alg-less signature
  // passes this gate (there is no wire `alg` to judge yet) and is
  // judged in `verifyWithKey` against its effective algorithm instead.
  const wireAlg = parsed.params.alg;
  if (
    opts.allowedAlgs !== undefined &&
    wireAlg !== undefined &&
    !opts.allowedAlgs.includes(wireAlg as SignAlg)
  )
    return {
      ok: false,
      code: "ALG_NOT_ALLOWED",
      reason: `signature alg "${wireAlg}" is not in the allowedAlgs whitelist`,
      label,
      keyId: parsed.params.keyid,
      alg: wireAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  // Nonce length (backlog #1399): a `nonce` longer than
  // `MAX_NONCE_LENGTH` (256 characters, the same cap the signer
  // enforces) is rejected here — after the header parsed, before the
  // signature base is rebuilt, before any key resolution, and before
  // any crypto work. It is a resource-safety policy, not an
  // authenticity verdict: unlike `tag` / `keyid`, a nonce is stored
  // verbatim by the replay cache / nonce store, so an unbounded
  // value is a memory-amplification vector (one 64 KiB nonce per
  // cache entry, up to the cache's entry limit), and the 64 KiB
  // `signature-input` cap alone does not bound what gets recorded.
  // A forged signature carrying an over-long nonce therefore reports
  // this code rather than `SIGNATURE_MISMATCH`, the same precedence
  // the `ALG_NOT_ALLOWED` gate above already sets for policy
  // violations. `tag` and `keyid` stay uncapped on the verify side
  // (see the constants in `sign.ts`): they are never stored, and a
  // validly signed longer value from another implementation still
  // verifies.
  const wireNonce = parsed.params.nonce;
  if (wireNonce !== undefined && wireNonce.length > MAX_NONCE_LENGTH)
    return {
      ok: false,
      code: "NONCE_TOO_LONG",
      reason: `nonce is too long: at most ${MAX_NONCE_LENGTH} characters, got ${wireNonce.length}`,
      label,
      keyId: parsed.params.keyid,
      alg: parsed.params.alg,
      nonce: wireNonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  // Legacy `Digest` body binding, presence half (backlog #1100): a
  // signature that covers the whole `digest` field claims the body is
  // bound through the Digest header, so the header must actually be
  // there. Checked here — after the header parsed, before the
  // signature base is rebuilt — because a missing covered field
  // would otherwise surface as SIGNATURE_BASE_BUILD_FAILED from
  // `resolveComponent`; the settled code for a missing Digest is
  // BODY_DIGEST_MISMATCH, the same code as every other Digest
  // binding failure (see `verifyWithKey`). Only the whole field of
  // this message counts: `;req` binds the associated request's
  // Digest, `;tr` the trailers, and `;key="…"` one dictionary member.
  if (
    coversWholeDigestField(parsed.componentIds) &&
    getHeader(req.headers, "digest") === undefined
  )
    return {
      ok: false,
      code: "BODY_DIGEST_MISMATCH",
      reason:
        'body cannot be bound: signature covers "digest" but no Digest header is present',
      label,
      keyId: parsed.params.keyid,
      alg: parsed.params.alg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  // Required content-digest (opt-in, backlog #1457): a non-empty
  // body with no `content-digest` header is an unbound body — the
  // digest check in `verifyWithKey` only runs when the header is
  // present, so without this gate the body could be swapped after
  // signing and the request would still verify. Checked here —
  // after the header parsed, before the signature base is rebuilt,
  // before any key resolution, and before any crypto work — like
  // the `ALG_NOT_ALLOWED` policy gate above: it is a policy
  // violation, not an authenticity verdict, so a forged signature
  // on a digest-less body reports MISSING_CONTENT_DIGEST rather
  // than SIGNATURE_MISMATCH. An empty or absent body passes, a
  // legacy `Digest` header does not satisfy the requirement, and a
  // present `content-digest` header defers to the digest check.
  if (
    opts.requireContentDigest === true &&
    hasNonEmptyBody(req.body) &&
    getHeader(req.headers, "content-digest") === undefined
  )
    return {
      ok: false,
      code: "MISSING_CONTENT_DIGEST",
      reason:
        "request carries a non-empty body but no content-digest header and requireContentDigest is set",
      label,
      keyId: parsed.params.keyid,
      alg: parsed.params.alg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  try {
    base = buildSignatureBase(parsed.componentIds, req, parsed.params, {
      ...(opts.structuredFieldTypes !== undefined
        ? { structuredFieldTypes: opts.structuredFieldTypes }
        : {}),
    });
  } catch (e) {
    return {
      ok: false,
      code: "SIGNATURE_BASE_BUILD_FAILED",
      reason: `cannot rebuild signature base: ${(e as Error).message}`,
      label,
    };
  }

  let sigBytes: Buffer;
  try {
    sigBytes = parseSignatureField(sigField, label);
  } catch (e) {
    return {
      ok: false,
      code: "MALFORMED_SIGNATURE",
      reason: `bad signature field: ${(e as Error).message}`,
      label,
      keyId: parsed.params.keyid,
      alg: parsed.params.alg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  }

  const alg = parsed.params.alg;

  // Key resolution: `keyid`→key lookup happens here, after the header
  // parsed cleanly but before any crypto runs. The `keyid` claim is still
  // untrusted at this point — the cryptographic check below is what
  // authenticates it (the params are part of the signature base).
  let key: KeyObject | undefined = opts.key;
  if (opts.keyResolver !== undefined) {
    const claimedKeyId = parsed.params.keyid;
    if (claimedKeyId === undefined || claimedKeyId === "") {
      // Opt-in single-key fallback (see `VerifyOptions.singleKeyFallback`):
      // a keyid-less signature has nothing to resolve, so without the
      // opt-in it fails closed exactly as before. With the opt-in, the
      // store's only key is tried — and only when the snapshot holds
      // exactly one key, so a rotation set can never silently collapse
      // to one of its members.
      const onlyKey = opts.singleKeyFallback?.resolveOnlyKey();
      if (onlyKey === undefined)
        return {
          ok: false,
          code: "KEY_RESOLUTION_FAILED",
          reason: "signature carries no keyid to resolve",
          label,
          alg: parsed.params.alg,
          nonce: parsed.params.nonce,
          tag: parsed.params.tag,
          signatureAgent: agent.value,
          created: parsed.params.created,
          expires: parsed.params.expires,
          coveredComponents: [...parsed.componentIds],
        };
      key = onlyKey;
    } else {
      let resolved: KeyObject | undefined;
      try {
        const value: unknown = opts.keyResolver(claimedKeyId);
        if (value === undefined) {
          resolved = undefined;
        } else if (!isKeyObject(value)) {
          // A resolver is a caller-injected surface: a return value
          // that is not a KeyObject is contained exactly like a
          // resolver throw — a VERIFICATION_ERROR verdict naming the
          // keyid, never copying the offending value — instead of
          // reaching the crypto layer and surfacing as a bare Error.
          // Same containment as the async path (backlog #1811).
          return {
            ok: false,
            code: "VERIFICATION_ERROR",
            reason: `key resolver returned a non-KeyObject value for keyid "${claimedKeyId}"`,
            label,
            keyId: claimedKeyId,
            alg: parsed.params.alg,
            nonce: parsed.params.nonce,
            tag: parsed.params.tag,
            signatureAgent: agent.value,
            created: parsed.params.created,
            expires: parsed.params.expires,
            coveredComponents: [...parsed.componentIds],
          };
        } else {
          resolved = value;
        }
      } catch (e) {
        return {
          ok: false,
          code: "VERIFICATION_ERROR",
          reason: "key resolver threw an error",
          label,
          keyId: claimedKeyId,
          alg: parsed.params.alg,
          nonce: parsed.params.nonce,
          tag: parsed.params.tag,
          signatureAgent: agent.value,
          created: parsed.params.created,
          expires: parsed.params.expires,
          coveredComponents: [...parsed.componentIds],
        };
      }
      if (resolved === undefined)
        return {
          ok: false,
          code: "KEY_RESOLUTION_FAILED",
          reason: `keyid "${claimedKeyId}" could not be resolved to a key`,
          label,
          keyId: claimedKeyId,
          alg: parsed.params.alg,
          nonce: parsed.params.nonce,
          tag: parsed.params.tag,
          signatureAgent: agent.value,
          created: parsed.params.created,
          expires: parsed.params.expires,
          coveredComponents: [...parsed.componentIds],
        };
      key = resolved;
    }
  }

  // Key rotation (ordered candidate list, e.g. the old and new
  // webhook secrets during a rotation window): each candidate is
  // tried in order and the first full pass wins. Only
  // SIGNATURE_MISMATCH advances to the next candidate — policy
  // verdicts (EXPIRED, NONCE_REPLAY, MISSING_*, ...) are about the
  // signature itself, not the key, so they return immediately
  // instead of widening the walk. When every candidate mismatches,
  // the last candidate's SIGNATURE_MISMATCH is returned. A
  // misconfigured candidate (sub-floor HMAC secret, unmappable key
  // shape under algFallback "infer", ...) throws out of the walk —
  // a broken candidate list is a caller bug, not a mismatch. A
  // wire-alg/key-shape mismatch is different: on the default path it
  // returns an `ALG_NOT_ALLOWED` verdict at once (backlog #1410),
  // which the walk returns immediately like any other policy verdict
  // instead of advancing to the next candidate — a configuration
  // error never masquerades as a rotation.
  // Failed cryptographic attempts never reach the replay cache (it
  // is consulted only after a full pass), so a rotating signature
  // can never pollute it.
  if (opts.candidateKeys !== undefined) {
    let lastMismatch: VerifyResult | undefined;
    for (const candidate of opts.candidateKeys) {
      const res = verifyWithKey(
        req,
        opts,
        parsed,
        base,
        sigBytes,
        candidate,
        label,
        now,
        skew,
        expiredTolerance,
        agent,
      );
      if (res.ok) return res;
      if (res.code !== "SIGNATURE_MISMATCH") return res;
      lastMismatch = res;
    }
    // assertCandidateKeys (top of this function) rejects empty lists,
    // so a mismatch was always recorded above.
    return lastMismatch as VerifyResult;
  }

  if (key === undefined)
    throw new Error(
      "verifyRequest: one of `key`, `keyResolver`, or `candidateKeys` must be provided",
    );
  return verifyWithKey(
    req,
    opts,
    parsed,
    base,
    sigBytes,
    key,
    label,
    now,
    skew,
    expiredTolerance,
    agent,
  );
}

/**
 * Verify a request against one already-resolved key: algorithm
 * selection, the cryptographic check, and every post-crypto policy
 * check (keyid/tag pinning, body binding, freshness, nonce replay).
 * This is the unit the `candidateKeys` rotation walk repeats per
 * candidate.
 */
function verifyWithKey(
  req: RequestLike,
  opts: VerifyOptions,
  parsed: ParsedSignatureInput,
  base: string,
  sigBytes: Buffer,
  key: KeyObject,
  label: string,
  now: number,
  skew: number,
  expiredTolerance: number,
  agent: ParsedSignatureAgent,
): VerifyResult {
  // Algorithm selection. RFC 9421 leaves `alg` optional, so a
  // spec-conformant foreign signature may not carry it (RFC 9421
  // Appendix B.2.5's hmac-sha256 vector omits it). The historical
  // default for a missing `alg` is "ed25519"; `algFallback: "infer"` is
  // an explicit opt-in that instead infers the algorithm from the
  // resolved key's shape — automatic detection never happens silently.
  // A wire-carried `alg` is checked against the key's shape after the
  // whitelist gate below (backlog #1410); an alg-less signature keeps
  // the legacy `"ed25519"` default (or the inference under the opt-in)
  // with no shape check.
  const alg = parsed.params.alg;
  const effectiveAlg: string =
    alg === undefined
      ? opts.algFallback === "infer"
        ? inferAlgFromKeyShape(key)
        : "ed25519"
      : alg;
  // Algorithm whitelist, effective-algorithm half: this is the gate an
  // alg-less signature reaches (the wire-`alg` gate in `verifyRequest`
  // already rejected disallowed wire values, so this half only fires
  // when `alg` was absent — the legacy `"ed25519"` default or the
  // `algFallback: "infer"` inference). It still runs before any crypto
  // work, so a disallowed effective algorithm is a policy verdict
  // (`ALG_NOT_ALLOWED`), never a `SIGNATURE_MISMATCH`. A wire-`alg`
  // signature that reaches here already passed the wire gate, so this
  // is a no-op safety net for that path, not a second policy.
  if (
    opts.allowedAlgs !== undefined &&
    !opts.allowedAlgs.includes(effectiveAlg as SignAlg)
  )
    return {
      ok: false,
      code: "ALG_NOT_ALLOWED",
      reason: `signature alg "${effectiveAlg}" is not in the allowedAlgs whitelist`,
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };

  // A wire-carried `alg` is checked against the resolved key's shape
  // here, after the whitelist gate (backlog #1410), so a disallowed
  // algorithm still reports `ALG_NOT_ALLOWED` rather than throwing.
  // Under the `algFallback: "infer"` opt-in a mismatch is a caller
  // configuration error (throw), exactly as before; on the default
  // path it is an `ALG_NOT_ALLOWED` verdict (see the block after the
  // RSA check below), so the rejection stays a verification result:
  // `verifyAllLabels` keeps its per-label isolation and a foreign
  // signer cannot force an exception by declaring a mismatched `alg`.
  if (
    opts.algFallback === "infer" &&
    (effectiveAlg === "ed25519" ||
      effectiveAlg === "hmac-sha256" ||
      effectiveAlg === "hmac-sha512" ||
      effectiveAlg === "ecdsa-p256-sha256" ||
      effectiveAlg === "ecdsa-p384-sha384" ||
      effectiveAlg === "ecdsa-p521-sha512" ||
      effectiveAlg === "rsa-pss-sha512" ||
      effectiveAlg === "rsa-v1_5-sha256") &&
    alg !== undefined
  ) {
    assertAlgMatchesKeyShape(effectiveAlg, key);
  }

  // HMAC key-length enforcement happens *before* the crypto try/catch on
  // purpose: a weak configured secret is a caller configuration error
  // (throw), not a verification failure — symmetric with the sign side,
  // which also throws. It must not be swallowed into a VERIFICATION_ERROR.
  // The floor is paired with the algorithm (RFC 2104 §3): hmac-sha256 →
  // ≥ 32 bytes, hmac-sha512 → ≥ 64 bytes.
  if (effectiveAlg === "hmac-sha256" || effectiveAlg === "hmac-sha512")
    assertHmacSecretLength(key, effectiveAlg);

  // RSA key-shape/modulus enforcement for rsa-v1_5-sha256, also before
  // the crypto try/catch and for the same reason: pairing this `alg`
  // with a non-RSA key (or a sub-floor modulus) is a caller
  // configuration error, symmetric with the sign side — it must not be
  // swallowed into a VERIFICATION_ERROR. Note the padding dispatch
  // itself is driven by the declared `alg` (effectiveAlg), never by
  // the key's shape: an RSA key alone does not imply either padding.
  // The rsa-pss-sha512 twin of this check lives below the
  // wire-alg/key-shape verdict, so a non-RSA key still reports
  // ALG_NOT_ALLOWED there (backlog #1415).
  if (effectiveAlg === "rsa-v1_5-sha256")
    assertRsaModulusLength(key, 'verifyRequest: alg "rsa-v1_5-sha256"');

  // Wire-alg/key-shape enforcement on the default path (backlog
  // #1410): the verify side used to check the pairing only under the
  // `infer` opt-in above, so a foreign ECDSA signature whose declared
  // curve did not match the configured key (e.g. `ecdsa-p256-sha256`
  // verified against a P-384 key) reached the crypto dispatch, which
  // only separates the curves by signature length. A mismatched
  // pairing is now rejected here, before any crypto work, with an
  // `ALG_NOT_ALLOWED` verdict — a verdict, not a throw, so the
  // rejection stays a verification result: `verifyAllLabels` keeps its
  // per-label isolation (one label's mismatched key fails only that
  // label) and a foreign signer cannot force an exception by declaring
  // a mismatched `alg`. The two algorithms with their own dedicated
  // pre-crypto checks are not listed here: `hmac-*` is refused above
  // by the secret-length check and `rsa-v1_5-sha256` by the modulus
  // check, each with its own more specific configuration error, so a
  // mismatched pairing for those still throws exactly as before.
  // `rsa-pss-sha512` IS listed here even though it also has a modulus
  // check (backlog #1415): that check runs *after* this verdict, so a
  // non-RSA key still reports `ALG_NOT_ALLOWED` while only a sub-floor
  // RSA modulus throws. The check runs only when the wire carries an
  // `alg`: an unknown wire value still fails with `UNSUPPORTED_ALG` in
  // and an alg-less signature keeps the legacy `"ed25519"` default (or
  // the inference under the opt-in) with no shape verdict — the
  // default is the caller's assumption, not the signer's claim, so
  // there is nothing to contradict. In the `candidateKeys` rotation
  // walk this verdict returns at once (only `SIGNATURE_MISMATCH`
  // advances to the next candidate), so a misconfigured candidate is
  // never silently rotated past.
  if (
    alg !== undefined &&
    (effectiveAlg === "ed25519" ||
      effectiveAlg === "ecdsa-p256-sha256" ||
      effectiveAlg === "ecdsa-p384-sha384" ||
      effectiveAlg === "ecdsa-p521-sha512" ||
      effectiveAlg === "rsa-pss-sha512") &&
    !algMatchesKeyShape(effectiveAlg, key)
  )
    return {
      ok: false,
      code: "ALG_NOT_ALLOWED",
      reason: `wire alg "${effectiveAlg}" is incompatible with the configured key (${describeKey(key)}) — pass a key of the matching type for the algorithm`,
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };

  // RSA modulus enforcement for rsa-pss-sha512 (backlog #1415): runs
  // *after* the wire-alg/key-shape verdict above on purpose. A
  // non-RSA key paired with a declared PSS `alg` already returned
  // ALG_NOT_ALLOWED there — a verdict, not a throw — so a foreign
  // signer cannot force an exception by declaring a mismatched alg
  // and verifyAllLabels keeps its per-label isolation. Past that
  // gate the key is RSA (or the alg was inferred from an RSA key
  // shape under `algFallback: "infer"`), so only the modulus floor
  // is left to check, and a sub-floor modulus is a caller
  // configuration error (throw), symmetric with rsa-v1_5-sha256
  // above and with the sign side — it must not be swallowed into a
  // VERIFICATION_ERROR, and in the candidateKeys walk it throws out
  // of the walk like the other misconfigured-candidate cases.
  if (effectiveAlg === "rsa-pss-sha512")
    assertRsaModulusLength(key, 'verifyRequest: alg "rsa-pss-sha512"');

  let cryptoOk = false;
  try {
    if (effectiveAlg === "ed25519") {
      cryptoOk = edVerify(null, Buffer.from(base, "utf8"), key, sigBytes);
    } else if (effectiveAlg === "ecdsa-p256-sha256") {
      // Expects the raw r‖s ECDSA value RFC 9421 §3.3.4 defines (each
      // integer padded to 32 octets, 64 octets total), consumed via
      // `dsaEncoding: "ieee-p1363"` — the same encoding the sign side
      // emits. The length guard comes first: a value that is not
      // exactly 64 octets (e.g. a DER signature minted by an earlier
      // version of this library — there is deliberately no DER
      // fallback) is a plain SIGNATURE_MISMATCH, never a crypto error.
      cryptoOk =
        sigBytes.length === 64 &&
        createVerify("sha256")
          .update(base, "utf8")
          .verify({ key, dsaEncoding: "ieee-p1363" }, sigBytes);
    } else if (effectiveAlg === "ecdsa-p384-sha384") {
      // Expects the raw r‖s ECDSA value RFC 9421 §3.3.5 defines (each
      // integer padded to 48 octets, 96 octets total), consumed via
      // `dsaEncoding: "ieee-p1363"` — the same encoding the sign side
      // emits. The length guard comes first and is pinned to the P-384
      // width: a 64-octet P-256 value (or a DER value) is a plain
      // SIGNATURE_MISMATCH here, never silently re-interpreted.
      cryptoOk =
        sigBytes.length === 96 &&
        createVerify("sha384")
          .update(base, "utf8")
          .verify({ key, dsaEncoding: "ieee-p1363" }, sigBytes);
    } else if (effectiveAlg === "ecdsa-p521-sha512") {
      // Expects the raw r‖s ECDSA value RFC 9421 §3.3.6 defines (each
      // integer padded to 66 octets, 132 octets total), consumed via
      // `dsaEncoding: "ieee-p1363"` — the same encoding the sign side
      // emits. The length guard comes first and is pinned to the P-521
      // width: a 96-octet P-384 value (or a DER value) is a plain
      // SIGNATURE_MISMATCH here, never silently re-interpreted.
      cryptoOk =
        sigBytes.length === 132 &&
        createVerify("sha512")
          .update(base, "utf8")
          .verify({ key, dsaEncoding: "ieee-p1363" }, sigBytes);
    } else if (effectiveAlg === "rsa-v1_5-sha256") {
      // RSASSA-PKCS1-v1_5-VERIFY per RFC 9421 §3.3.2: SHA-256 with
      // PKCS#1 v1.5 padding — the exact inverse of the sign side. A PSS
      // signature never verifies here (different padding *and* a
      // different hash), and a v1.5 signature never verifies under the
      // PSS branch below: the declared `alg` picks exactly one branch.
      cryptoOk = createVerify("sha256")
        .update(base, "utf8")
        .verify({ key, padding: constants.RSA_PKCS1_PADDING }, sigBytes);
    } else if (effectiveAlg === "rsa-pss-sha512") {
      // RSASSA-PSS-VERIFY per RFC 9421 §3.3.1: SHA-512, MGF1 with
      // SHA-512, 64-byte salt — the same parameters the sign side uses,
      // so a v1.5 (PKCS#1 padding) signature never verifies here.
      cryptoOk = createVerify("sha512")
        .update(base, "utf8")
        .verify(
          {
            key,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 64,
          },
          sigBytes,
        );
    } else if (effectiveAlg === "hmac-sha256") {
      const expected = createHmac("sha256", key).update(base, "utf8").digest();
      cryptoOk =
        sigBytes.length === expected.length &&
        timingSafeEqual(sigBytes, expected);
    } else if (effectiveAlg === "hmac-sha512") {
      // SHA-512 twin of the hmac-sha256 branch: constant-time compare
      // against the recomputed MAC. A hmac-sha256 signature never
      // verifies here and vice versa — the digest lengths differ (32 vs
      // 64 bytes) and the MAC constructions differ, so the two
      // algorithms cannot be confused with each other.
      const expected = createHmac("sha512", key).update(base, "utf8").digest();
      cryptoOk =
        sigBytes.length === expected.length &&
        timingSafeEqual(sigBytes, expected);
    } else {
      return {
        ok: false,
        code: "UNSUPPORTED_ALG",
        reason: `unsupported alg "${effectiveAlg}"`,
        label,
        nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
      };
    }
  } catch (e) {
    return {
      ok: false,
      code: "VERIFICATION_ERROR",
      reason: `verification error: ${(e as Error).message}`,
      label,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  }
  if (!cryptoOk)
    return {
      ok: false,
      code: "SIGNATURE_MISMATCH",
      reason: "signature mismatch",
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };

  // Key-id pinning (key-confusion defense): the signature is already
  // authenticated by the crypto check above, and `keyid` is part of the
  // signed params, so the claim here is trustworthy. Reject when it is
  // not the key the verifier expected to see.
  const expectedKeyId = opts.expectedKeyId;
  if (expectedKeyId !== undefined && parsed.params.keyid !== expectedKeyId)
    return {
      ok: false,
      code: "KEYID_MISMATCH",
      reason: `keyid mismatch: expected "${expectedKeyId}", got ${
        parsed.params.keyid === undefined
          ? "no keyid"
          : `"${parsed.params.keyid}"`
      }`,
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };

  // Application-tag pinning (cross-protocol replay defense, RFC 9421
  // §2.3): the signature is already authenticated by the crypto check
  // above, and `tag` is part of the signed params, so the claim here
  // is trustworthy. Reject when it is not the application protocol
  // this verifier serves — a signature minted for another protocol
  // must not verify here just because it shares the same key.
  const expectedTag = opts.expectedTag;
  if (expectedTag !== undefined && parsed.params.tag !== expectedTag)
    return {
      ok: false,
      code: "TAG_MISMATCH",
      reason: `tag mismatch: expected "${expectedTag}", got ${
        parsed.params.tag === undefined ? "no tag" : `"${parsed.params.tag}"`
      }`,
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };

  // `Signature-Agent` member validity (Web Bot Auth draft §5.2.1):
  // the member for this label is present but not a usable `https`
  // URI (malformed header, non-string member, non-https or relative
  // URI). Checked only *after* the cryptographic check above — and
  // after the `keyid` / `tag` pinning checks, so a forged signature
  // still reports `SIGNATURE_MISMATCH` and a pinned-claim mismatch
  // still reports its own code — because the member is a post-crypto
  // policy claim about where keys live, not part of the signature's
  // authenticity. A member carrying parameters never reaches this
  // check: the draft says a verifier MUST ignore it, so it is
  // treated as absent (`invalidReason` stays `undefined`) and the
  // signature verifies without an attributed agent. The rejected
  // member string is echoed on `signatureAgent`, like the other
  // wire-claim echoes, so the failure is auditable.
  //
  // The check applies only when the signature binds the field as
  // this label's agent member (bare `signature-agent`, or
  // `;key="<label>"`) — the same coverage rule as attribution
  // below. A header the signature never bound that way is
  // unauthenticated wire content, not this signature's agent claim:
  // not covered at all, or covered only via a serialization form
  // such as `;sf`, it neither attributes nor rejects. Without
  // this gate the check would reject signatures that merely carry
  // the header name for another purpose — the Date / Display String
  // `;sf` round-trip tests cover `signature-agent;sf` to bind a
  // serialization, and their values are not agent dictionaries.
  if (
    agent.invalidReason !== undefined &&
    isSignatureAgentCovered(parsed.componentIds, label)
  )
    return {
      ok: false,
      code: "INVALID_SIGNATURE_AGENT",
      reason: agent.invalidReason,
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };

  // Agent-directory pinning (Web Bot Auth draft §5.2): the
  // signature is already authenticated by the crypto check above,
  // and a covered member is part of the signed base, so the
  // attributed claim here is trustworthy. Only the *attributed*
  // member can satisfy the pin — the same §5.2.2 coverage rule as
  // the validity check above and the attribution at the end: a
  // member the signature never bound as this label's agent member
  // (not covered, or covered only via `;sf` / another label's
  // `;key`) is unauthenticated wire content, so it reports as no
  // attributed member rather than silently satisfying — or
  // failing — the pin on the signer's behalf. Checked after the
  // validity check, so a covered but malformed member still
  // reports `INVALID_SIGNATURE_AGENT`, and after crypto, so a
  // forgery still reports `SIGNATURE_MISMATCH`. The wire member
  // is echoed on `signatureAgent` either way, so the rejection
  // stays auditable.
  const expectedSignatureAgent = opts.expectedSignatureAgent;
  if (expectedSignatureAgent !== undefined) {
    const attributedAgent = isSignatureAgentCovered(
      parsed.componentIds,
      label,
    )
      ? agent.value
      : undefined;
    if (attributedAgent !== expectedSignatureAgent)
      return {
        ok: false,
        code: "SIGNATURE_AGENT_MISMATCH",
        reason: `signature-agent mismatch: expected "${expectedSignatureAgent}", got ${
          attributedAgent === undefined
            ? agent.value === undefined
              ? "no signature-agent member"
              : "no attributed signature-agent member"
            : `"${attributedAgent}"`
        }`,
        label,
        keyId: parsed.params.keyid,
        alg: effectiveAlg,
        nonce: parsed.params.nonce,
        tag: parsed.params.tag,
        signatureAgent: agent.value,
        created: parsed.params.created,
        expires: parsed.params.expires,
        coveredComponents: [...parsed.componentIds],
      };
  }

  // Body binding (RFC 9530): the signature only covers the *value* of the
  // content-digest header, so the verifier must additionally check that the
  // body actually matches the digest. Without this, swapping the body while
  // keeping the header would still verify.
  //
  // A non-string/non-Buffer/non-Uint8Array body (backlog #1280): `verifyRequest`
  // never throws, so a body the digest checks cannot consume is a verification
  // failure, not an escaping TypeError. The signing side throws a
  // configuration error for the same input (`contentDigest`/`digest`); the
  // verifier reports it with VERIFICATION_ERROR instead, in both digest
  // checks below. A `Uint8Array` body is accepted since backlog #1397 and
  // hashes its exact viewed bytes, like the string and `Buffer` forms.
  const invalidBodyType = (): VerifyResult => ({
    ok: false,
    code: "VERIFICATION_ERROR",
    reason: `body must be a string, a Buffer, or a Uint8Array, got ${typeof req.body}`,
    label,
    keyId: parsed.params.keyid,
    alg: effectiveAlg,
    nonce: parsed.params.nonce,
    tag: parsed.params.tag,
    signatureAgent: agent.value,
    created: parsed.params.created,
    expires: parsed.params.expires,
    coveredComponents: [...parsed.componentIds],
  });
  const digestHeader = getHeader(req.headers, "content-digest");
  if (digestHeader !== undefined) {
    if (
      req.body !== undefined &&
      typeof req.body !== "string" &&
      !Buffer.isBuffer(req.body) &&
      !(req.body instanceof Uint8Array)
    )
      return invalidBodyType();
    const bodyBytes =
      req.body === undefined ? Buffer.alloc(0) : bodyToBuffer(req.body);
    // Prefer sha-512 when the header carries both algorithms; fall back to
    // sha-256 when no sha-512 entry is present (RFC 9530 allows either).
    // Signing emits sha-512 by default, or sha-256 when the caller sets
    // `contentDigestAlg: "sha-256"` (see src/digest.ts); the fallback
    // here also covers foreign signers that only send sha-256.
    const dm512 = /(?:^|,)\s*sha-512\s*=:([A-Za-z0-9+/=]+):/.exec(digestHeader);
    const dm256 = /(?:^|,)\s*sha-256\s*=:([A-Za-z0-9+/=]+):/.exec(digestHeader);
    const dm = dm512 ?? dm256;
    if (!dm)
      return {
        ok: false,
        code: "MISSING_CONTENT_DIGEST",
        reason:
          "cannot verify body: no sha-512 or sha-256 content-digest present",
        label,
        keyId: parsed.params.keyid,
        alg: effectiveAlg,
        nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
      };
    const expected = createHash(dm === dm512 ? "sha512" : "sha256")
      .update(bodyBytes)
      .digest();
    const actual = Buffer.from(dm[1]!, "base64");
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected))
      return {
        ok: false,
        code: "BODY_DIGEST_MISMATCH",
        reason: "body does not match content-digest",
        label,
        keyId: parsed.params.keyid,
        alg: effectiveAlg,
        nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
      };
  }

  // Body binding via the legacy RFC 3230 `Digest` header (backlog
  // #1100): when the signature covers `digest`, the Digest value
  // must match the body, under exactly the same rules as
  // `content-digest` above — sha-512 preferred when present, sha-256
  // fallback. Content-Digest stays the preferred binding; Digest
  // exists only so a legacy payment gateway that still sends
  // `Digest` instead of `Content-Digest` gets its body checked
  // instead of passing through unverified. A missing header is
  // reported earlier, before the signature base is rebuilt (see
  // `verifyRequest`), so the header is present here; a value with
  // no sha-256/sha-512 entry (md5 and unknown algorithms fail
  // closed) or a value that does not match the body is
  // BODY_DIGEST_MISMATCH — the same code as a content-digest
  // binding failure. Unlike the content-digest check, this one only
  // runs when `digest` is covered: an uncovered Digest header is
  // opaque data the signature does not bind.
  if (coversWholeDigestField(parsed.componentIds)) {
    const legacyDigestHeader = getHeader(req.headers, "digest");
    if (legacyDigestHeader !== undefined) {
      if (
        req.body !== undefined &&
        typeof req.body !== "string" &&
        !Buffer.isBuffer(req.body) &&
        !(req.body instanceof Uint8Array)
      )
        return invalidBodyType();
      const bodyBytes =
        req.body === undefined ? Buffer.alloc(0) : bodyToBuffer(req.body);
      const dm512 = /(?:^|,)\s*sha-512\s*=:([A-Za-z0-9+/=]+):/.exec(
        legacyDigestHeader,
      );
      const dm256 = /(?:^|,)\s*sha-256\s*=:([A-Za-z0-9+/=]+):/.exec(
        legacyDigestHeader,
      );
      const dm = dm512 ?? dm256;
      if (!dm)
        return {
          ok: false,
          code: "BODY_DIGEST_MISMATCH",
          reason:
            "cannot verify body: no sha-256 or sha-512 Digest present (md5 and unknown algorithms are not accepted)",
          label,
          keyId: parsed.params.keyid,
          alg: effectiveAlg,
          nonce: parsed.params.nonce,
        tag: parsed.params.tag,
        signatureAgent: agent.value,
        created: parsed.params.created,
        expires: parsed.params.expires,
        coveredComponents: [...parsed.componentIds],
        };
      const expected = createHash(dm === dm512 ? "sha512" : "sha256")
        .update(bodyBytes)
        .digest();
      const actual = Buffer.from(dm[1]!, "base64");
      if (
        actual.length !== expected.length ||
        !timingSafeEqual(actual, expected)
      )
        return {
          ok: false,
          code: "BODY_DIGEST_MISMATCH",
          reason: "body does not match Digest",
          label,
          keyId: parsed.params.keyid,
          alg: effectiveAlg,
          nonce: parsed.params.nonce,
        tag: parsed.params.tag,
        signatureAgent: agent.value,
        created: parsed.params.created,
        expires: parsed.params.expires,
        coveredComponents: [...parsed.componentIds],
        };
    }
  }

  // Freshness: the `created`/`expires` parameters are optional on the
  // wire, so the window checks below only apply when the signer sent
  // them. `requireCreated`/`requireExpires`/`requireTag` let a verifier
  // demand their presence; the check happens here, after the
  // cryptographic check, so a forged undated or untagged signature is
  // still reported as SIGNATURE_MISMATCH rather than being mistaken
  // for a mere policy violation.
  if (opts.requireCreated === true && parsed.params.created === undefined)
    return {
      ok: false,
      code: "MISSING_CREATED",
      reason: "signature carries no `created` timestamp but requireCreated is set",
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  if (opts.requireExpires === true && parsed.params.expires === undefined)
    return {
      ok: false,
      code: "MISSING_EXPIRES",
      reason: "signature carries no `expires` timestamp but requireExpires is set",
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  if (
    opts.requireTag === true &&
    (parsed.params.tag === undefined || parsed.params.tag === "")
  )
    return {
      ok: false,
      code: "MISSING_TAG",
      reason: "signature carries no `tag` but requireTag is set",
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };

  // Self-contradictory window: `expires` earlier than `created` means the
  // signature was already expired at birth. `signRequest` refuses to mint
  // such a signature, but a third-party / hand-built one can carry it —
  // and the individual checks below would let it through whenever the
  // tolerances are wide enough (e.g. created=1000, expires=900,
  // expiredToleranceSec=120, now=950 passes both). Checked here, after
  // the cryptographic check, so forgeries still report
  // SIGNATURE_MISMATCH. `expires === created` is allowed, mirroring the
  // signing side; a signature missing either timestamp never triggers
  // this.
  if (
    parsed.params.created !== undefined &&
    parsed.params.expires !== undefined &&
    parsed.params.expires < parsed.params.created
  )
    return {
      ok: false,
      code: "INVALID_TIME_WINDOW",
      reason: `signature expires (${parsed.params.expires}) is earlier than its created (${parsed.params.created}): the signature was already expired at birth`,
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };

  if (
    parsed.params.expires !== undefined &&
    now > parsed.params.expires + expiredTolerance
  )
    return {
      ok: false,
      code: "EXPIRED",
      reason: "signature expired",
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  if (
    parsed.params.created !== undefined &&
    parsed.params.created > now + skew
  )
    return {
      ok: false,
      code: "CREATED_IN_FUTURE",
      reason: "signature created in the future (clock skew)",
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };

  // Maximum signature age (opt-in webhook-timestamp window): an old
  // `created` with no `expires` would otherwise be accepted forever.
  // Checked after the crypto and freshness-window checks so forgeries
  // still report their true failure mode, and before the nonce replay
  // cache. A signature with no `created` parameter bypasses this check
  // entirely — orthogonal to `requireCreated`.
  const maxAge = opts.maxSignatureAgeSec;
  if (
    maxAge !== undefined &&
    parsed.params.created !== undefined &&
    now - parsed.params.created > maxAge
  )
    return {
      ok: false,
      code: "SIGNATURE_TOO_OLD",
      reason: `signature is too old: created ${now - parsed.params.created}s ago, older than maxSignatureAgeSec=${maxAge}`,
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };

  // Required nonce (opt-in): the replay store below is only consulted
  // when a signature carries a non-empty nonce, so without this check a
  // nonce-less signature silently bypasses replay protection even when
  // the caller configured a store. Checked here, after the
  // cryptographic check (forgeries still report SIGNATURE_MISMATCH)
  // and before the store query. An empty-string nonce counts as
  // missing — `signRequest` refuses to mint one, so it can only arrive
  // from a third party.
  if (
    opts.requireNonce === true &&
    (parsed.params.nonce === undefined || parsed.params.nonce === "")
  )
    return {
      ok: false,
      code: "MISSING_NONCE",
      reason: "signature carries no `nonce` but requireNonce is set",
      label,
      keyId: parsed.params.keyid,
      alg: effectiveAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };

  // Replay-lifetime consistency (backlog #1411): a nonce-carrying
  // signature whose lifetime outruns the cache's tracking window must
  // fail loudly here — after the crypto and freshness checks, before
  // the nonce is recorded — instead of verifying today and becoming
  // replayable once the nonce is forgotten. Throws a configuration
  // `Error`; see `assertReplayLifetimeConsistency` for the cases.
  assertReplayLifetimeConsistency(
    opts.replayCache,
    parsed.params.nonce,
    parsed.params.created,
    parsed.params.expires,
    opts.maxSignatureAgeSec,
  );

  // Nonce replay detection: consulted only *after* the signature has
  // passed every check, so failed forgeries never pollute the cache.
  // Signatures without a (non-empty) nonce bypass the cache entirely.
  // The check is scoped by the signature's wire `keyid` (backlog
  // #1412): two signers sharing one cache no longer collide on the
  // same nonce string, and an attacker cannot plant a victim's nonce
  // with their own key — a forgery never reaches this point anyway,
  // since the cache is consulted only after the cryptographic check,
  // and `keyid` is part of the signed `@signature-params`. A
  // keyid-less signature uses the "" scope, the old single-namespace
  // behavior among keyid-less signers.
  const nonce = parsed.params.nonce;
  const cache = opts.replayCache;
  if (cache !== undefined && nonce !== undefined && nonce !== "") {
    if (cache.check(nonce, now, parsed.params.keyid ?? ""))
      return {
        ok: false,
        code: "NONCE_REPLAY",
        reason: `nonce replay detected: "${nonce}" was already seen`,
        label,
        keyId: parsed.params.keyid,
        alg: effectiveAlg,
        nonce,
        tag: parsed.params.tag,
        signatureAgent: agent.value,
        created: parsed.params.created,
        expires: parsed.params.expires,
        coveredComponents: [...parsed.componentIds],
      };
  }

  // Attribution (Web Bot Auth draft §5.2.2): a verifier MUST NOT
  // attribute a signature to a member that signature does not cover.
  // The wire member is echoed on every failure result above so a
  // rejection stays auditable, but the successful result names an
  // agent only when the signature actually bound the member — the
  // `;key="<label>"` selection, or the bare `signature-agent` field,
  // which binds the whole header value. A well-formed member that
  // arrived uncovered (a foreign signer that never committed to it,
  // or a header added after signing) verifies on its own terms and
  // reports no agent, instead of letting a caller attach policy to
  // a URL the signer never endorsed.
  const attributedAgent = isSignatureAgentCovered(
    parsed.componentIds,
    label,
  )
    ? agent.value
    : undefined;

  return {
    ok: true,
    label,
    keyId: parsed.params.keyid,
    alg: effectiveAlg,
    nonce,
    tag: parsed.params.tag,
    signatureAgent: attributedAgent,
    created: parsed.params.created,
    expires: parsed.params.expires,
    coveredComponents: [...parsed.componentIds],
  };
}

/**
 * Like `verifyRequest`, but throws a `VerifyError` — an `Error` subclass
 * carrying a machine-readable `.code` — instead of returning
 * `{ ok: false, ... }`. Use when callers prefer exceptions over
 * result-branching.
 */
export function verifyRequestOrThrow(
  req: RequestLike,
  opts: VerifyOptions,
): { label: string; keyId?: string | undefined; alg?: string | undefined; nonce?: string | undefined; tag?: string | undefined; signatureAgent?: string | undefined; created?: number | undefined; expires?: number | undefined; coveredComponents?: string[] | undefined } {
  const res = verifyRequest(req, opts);
  if (res.ok)
    return { label: res.label, keyId: res.keyId, alg: res.alg, nonce: res.nonce, tag: res.tag, signatureAgent: res.signatureAgent, created: res.created, expires: res.expires, coveredComponents: res.coveredComponents };
  throw new VerifyError(
    res.code ?? "VERIFICATION_ERROR",
    res.reason ?? "verification failed",
    { label: res.label, keyId: res.keyId, alg: res.alg, nonce: res.nonce, tag: res.tag, signatureAgent: res.signatureAgent, created: res.created, expires: res.expires },
  );
}

/**
 * Is `value` a `KeyObject`? An `instanceof` test against the
 * `node:crypto` class, not a duck-typed shape check: a lookalike
 * such as `{ type: "public" }` carries the right `type` string but
 * none of the key material, so a shape predicate would wave it
 * through to the crypto layer, where it surfaces as a bare `Error`
 * from `algMatchesKeyShape` instead of a verdict. A resolver that
 * returns anything that is not a real `KeyObject` — a string, a
 * number, a plain object, a lookalike — has not resolved a key, so
 * both resolver paths contain it as `VERIFICATION_ERROR`, and
 * `assertCandidateKeys` applies the same test to rotation entries
 * (where the failure is a caller configuration error instead).
 * (Backlog #1811.)
 */
function isKeyObject(value: unknown): value is KeyObject {
  return value instanceof KeyObject;
}

/**
 * Asynchronous twin of `verifyRequest` (backlog #1439): verify an
 * RFC 9421 signed request whose signing key lives behind an
 * asynchronous lookup — a JWKS endpoint fetched on demand, a Vault,
 * a KMS — by passing an async `keyResolver`.
 *
 * This is a deliberate step-for-step mirror of `verifyRequest`, not a
 * refactor of it: the sync path is left untouched, and the two
 * functions share only the small validators and `verifyWithKey` (the
 * crypto + post-crypto policy unit, which never reads `keyResolver`
 * and so takes the async options as-is). The pre-key pipeline —
 * option validation, header presence/length gates, parsing, the
 * empty-components and coverage and whitelist gates, the signature
 * base rebuild — runs in the same order and returns the same codes,
 * so an async verification reports exactly what the sync one would
 * for the same request; the sync/async parity test pins that. The
 * only semantic differences are at key resolution (below) and the
 * `verifyRequestAsync` caller name in configuration-error messages.
 *
 * Key resolution, in the same position as the sync path (after the
 * header parses and the base rebuilds, before any crypto runs):
 * the resolver is awaited, so a synchronous resolver works here too
 * (it is assignable to `AsyncKeyResolver`). An unknown `keyid`
 * still fails with `KEY_RESOLUTION_FAILED`; a resolver that throws,
 * or that resolves to a value that is not a `KeyObject`, is
 * contained to `VERIFICATION_ERROR` — and the resolver's own error
 * (or the offending value) is never copied into the result, so a
 * backend outage cannot leak its internals into a verification
 * verdict. `candidateKeys` keeps its sync rotation walk (the
 * candidates are already-resolved keys), and `replayCache` keeps its
 * sync `check`, consulted only after the cryptographic check passes
 * — a failed verification never records a nonce.
 *
 * Never throws on verification failure: returns
 * `{ ok: false, code, reason }`. Throws only on caller configuration
 * errors, exactly the sync set (unknown option keys, more than one
 * of `key` / `keyResolver` / `candidateKeys`, a malformed option, a
 * replay cache combined with a nonce-carrying signature whose
 * lifetime is unbounded or longer than the cache TTL).
 *
 * Honest limit, see SECURITY.md: this library sets no timeout on the
 * resolver — an async resolver must bound its own latency (pass a
 * timeout into its own fetch / Vault call), and must not perform an
 * unbounded network fetch inside verification, or one slow or hung
 * keystore stalls every verification that awaits it.
 */
export async function verifyRequestAsync(
  req: RequestLike,
  opts: VerifyOptionsAsync,
): Promise<VerifyResult> {
  assertObjectParam("verifyRequestAsync", "req", req);
  assertObjectParam("verifyRequestAsync", "opts", opts);
  assertNoUnknownOptions(opts, VERIFY_OPTION_KEYS, "verifyRequestAsync");
  // `verifyWithKey` (shared with the sync path) reads only the policy
  // options from `opts` — never `keyResolver` — so the async options
  // are passed to it, and to the key-selection validators, as the
  // sync shape; the only field whose type differs is the resolver
  // itself, and those validators only test whether it is set.
  const verifyOpts = opts as unknown as VerifyOptions;
  assertKeyConfig(verifyOpts);
  assertSingleKeyFallback(verifyOpts, "verifyRequestAsync");
  assertCandidateKeys(opts.candidateKeys);
  assertMaxSignatureAgeSec(opts.maxSignatureAgeSec);
  assertHeaderLengthLimit(opts.maxSignatureInputLength, "maxSignatureInputLength", "verifyRequestAsync");
  assertHeaderLengthLimit(opts.maxSignatureLength, "maxSignatureLength", "verifyRequestAsync");
  assertRequiredComponents(opts.requiredComponents);
  assertAllowEmptyCoveredComponents(opts.allowEmptyCoveredComponents);
  assertExpectedSignatureAgent(opts.expectedSignatureAgent, "verifyRequestAsync");
  assertAllowedAlgs(opts.allowedAlgs);
  assertStructuredFieldTypes(opts.structuredFieldTypes, "verifyRequestAsync");
  const label = opts.label ?? "sig1";
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const skew = opts.clockSkewToleranceSec ?? 60;
  const expiredTolerance = opts.expiredToleranceSec ?? 0;
  assertVerifyClockOptions(now, skew, expiredTolerance, "verifyRequestAsync");

  const sigInput = getHeader(req.headers, "signature-input");
  if (!sigInput)
    return {
      ok: false,
      code: "MISSING_SIGNATURE_INPUT",
      reason: "missing signature-input header",
      label,
    };
  const sigField = getHeader(req.headers, "signature");
  if (!sigField)
    return {
      ok: false,
      code: "MISSING_SIGNATURE",
      reason: "missing signature header",
      label,
    };

  // Header length limits (fail-closed, before any parsing): an
  // oversized header is rejected without the parser ever running
  // over it. Checked after the presence checks above, so a missing
  // header still reports its own MISSING_* code.
  const tooLarge = checkSignatureHeaderLengths(sigInput, sigField, opts, label, "verifyRequestAsync");
  if (tooLarge !== undefined) return tooLarge;

  let parsed;
  try {
    parsed = parseSignatureInput(sigInput, label);
  } catch (e) {
    return {
      ok: false,
      code: "MALFORMED_SIGNATURE_INPUT",
      reason: `bad signature-input: ${(e as Error).message}`,
      label,
    };
  }

  // The `Signature-Agent` member for this label, read once and echoed
  // on every result below (and passed into `verifyWithKey`, which
  // enforces it after the cryptographic check). It depends only on
  // the headers and the label, never on the parsed params — so it is
  // computed here, after the header parses, where every later return
  // site can see it. A malformed header is not thrown here: it is
  // reported through `agent.invalidReason`, so the never-throws
  // contract holds and the failure surfaces as
  // `INVALID_SIGNATURE_AGENT` once crypto passes.
  const agent = extractSignatureAgent(req.headers, label);

  let base: string;
  // Empty covered-component list (backlog #1409): a signature that
  // covers nothing binds nothing — the base would be just the
  // `"@signature-params"` line, so a cryptographically valid empty
  // signature would verify as `ok: true` while attesting to no
  // content at all. The sign side already refuses to mint one
  // (`signRequest` throws on an empty `coveredComponents` list), so
  // the verify side refuses a foreign one the same way. Checked
  // here — after the header parsed, before the `requiredComponents`
  // policy check (an empty list reports this more specific code),
  // before any key resolution or crypto work, and before the replay
  // cache is consulted, so a rejected empty signature never records
  // its nonce. `allowEmptyCoveredComponents: true` opts out for
  // interop with a signer that legitimately signs nothing.
  if (
    parsed.componentIds.length === 0 &&
    opts.allowEmptyCoveredComponents !== true
  )
    return {
      ok: false,
      code: "EMPTY_COVERED_COMPONENTS",
      reason:
        "signature covers no components: an empty covered-component list binds nothing",
      label,
      keyId: parsed.params.keyid,
      alg: parsed.params.alg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  // Required covered components (opt-in, fail-fast policy check): a
  // signature covering only "@method" is cryptographically valid but
  // protects nothing. This runs *before* any crypto work — a missing
  // component is a policy violation, not an authenticity verdict — and
  // compares by component base name, case-insensitively, matching the
  // `cid.toLowerCase()` convention of `resolveComponent`: value
  // parameters (`;bs`, `;sf`, `;key="…"`, `;tr`) do not affect the
  // decision, so a signature covering `"content-digest";bs` satisfies
  // a `content-digest` requirement. The one exception is `;req`
  // (backlog #1267): it redirects the binding to the associated
  // request, so it must match exactly — a signature covering only
  // `"content-digest";req` does not satisfy a plain `content-digest`
  // requirement (this message's body would be unbound), and a plain
  // `content-digest` coverage does not satisfy an explicit
  // `content-digest;req` requirement. The check happens *before* any
  // cryptographic work: a missing component is a policy violation,
  // not an authenticity verdict. An empty array disables the check.
  const requiredComponents = opts.requiredComponents;
  if (requiredComponents !== undefined && requiredComponents.length > 0) {
    const covered = parsed.componentIds.map((c) =>
      splitComponentIdForCoverage(c),
    );
    const missing = requiredComponents.filter((r) => {
      const want = splitComponentIdForCoverage(r);
      return !covered.some(
        (c) => c.base === want.base && c.req === want.req,
      );
    });
    if (missing.length > 0)
      return {
        ok: false,
        code: "MISSING_REQUIRED_COMPONENT",
        reason: `signature does not cover required component${missing.length === 1 ? "" : "s"}: ${missing
          .map((m) => `"${m}"`)
          .join(", ")}`,
        label,
        keyId: parsed.params.keyid,
        alg: parsed.params.alg,
        nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
      };
  }
  // Algorithm whitelist (opt-in, fail-fast policy check): a signature
  // whose wire `alg` is outside `allowedAlgs` is a policy violation,
  // not an authenticity verdict, so it is rejected here — after the
  // header parsed, before the signature base is rebuilt, before any
  // key resolution, and before any crypto work. An alg-less signature
  // passes this gate (there is no wire `alg` to judge yet) and is
  // judged in `verifyWithKey` against its effective algorithm instead.
  const wireAlg = parsed.params.alg;
  if (
    opts.allowedAlgs !== undefined &&
    wireAlg !== undefined &&
    !opts.allowedAlgs.includes(wireAlg as SignAlg)
  )
    return {
      ok: false,
      code: "ALG_NOT_ALLOWED",
      reason: `signature alg "${wireAlg}" is not in the allowedAlgs whitelist`,
      label,
      keyId: parsed.params.keyid,
      alg: wireAlg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  // Nonce length (backlog #1399): a `nonce` longer than
  // `MAX_NONCE_LENGTH` (256 characters, the same cap the signer
  // enforces) is rejected here — after the header parsed, before the
  // signature base is rebuilt, before any key resolution, and before
  // any crypto work. It is a resource-safety policy, not an
  // authenticity verdict: unlike `tag` / `keyid`, a nonce is stored
  // verbatim by the replay cache / nonce store, so an unbounded
  // value is a memory-amplification vector (one 64 KiB nonce per
  // cache entry, up to the cache's entry limit), and the 64 KiB
  // `signature-input` cap alone does not bound what gets recorded.
  // A forged signature carrying an over-long nonce therefore reports
  // this code rather than `SIGNATURE_MISMATCH`, the same precedence
  // the `ALG_NOT_ALLOWED` gate above already sets for policy
  // violations. `tag` and `keyid` stay uncapped on the verify side
  // (see the constants in `sign.ts`): they are never stored, and a
  // validly signed longer value from another implementation still
  // verifies.
  const wireNonce = parsed.params.nonce;
  if (wireNonce !== undefined && wireNonce.length > MAX_NONCE_LENGTH)
    return {
      ok: false,
      code: "NONCE_TOO_LONG",
      reason: `nonce is too long: at most ${MAX_NONCE_LENGTH} characters, got ${wireNonce.length}`,
      label,
      keyId: parsed.params.keyid,
      alg: parsed.params.alg,
      nonce: wireNonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  // Legacy `Digest` body binding, presence half (backlog #1100): a
  // signature that covers the whole `digest` field claims the body is
  // bound through the Digest header, so the header must actually be
  // there. Checked here — after the header parsed, before the
  // signature base is rebuilt — because a missing covered field
  // would otherwise surface as SIGNATURE_BASE_BUILD_FAILED from
  // `resolveComponent`; the settled code for a missing Digest is
  // BODY_DIGEST_MISMATCH, the same code as every other Digest
  // binding failure (see `verifyWithKey`). Only the whole field of
  // this message counts: `;req` binds the associated request's
  // Digest, `;tr` the trailers, and `;key="…"` one dictionary member.
  if (
    coversWholeDigestField(parsed.componentIds) &&
    getHeader(req.headers, "digest") === undefined
  )
    return {
      ok: false,
      code: "BODY_DIGEST_MISMATCH",
      reason:
        'body cannot be bound: signature covers "digest" but no Digest header is present',
      label,
      keyId: parsed.params.keyid,
      alg: parsed.params.alg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  // Required content-digest (opt-in, backlog #1457): a non-empty
  // body with no `content-digest` header is an unbound body — the
  // digest check in `verifyWithKey` only runs when the header is
  // present, so without this gate the body could be swapped after
  // signing and the request would still verify. Checked here —
  // after the header parsed, before the signature base is rebuilt,
  // before any key resolution, and before any crypto work — like
  // the `ALG_NOT_ALLOWED` policy gate above: it is a policy
  // violation, not an authenticity verdict, so a forged signature
  // on a digest-less body reports MISSING_CONTENT_DIGEST rather
  // than SIGNATURE_MISMATCH. An empty or absent body passes, a
  // legacy `Digest` header does not satisfy the requirement, and a
  // present `content-digest` header defers to the digest check.
  if (
    opts.requireContentDigest === true &&
    hasNonEmptyBody(req.body) &&
    getHeader(req.headers, "content-digest") === undefined
  )
    return {
      ok: false,
      code: "MISSING_CONTENT_DIGEST",
      reason:
        "request carries a non-empty body but no content-digest header and requireContentDigest is set",
      label,
      keyId: parsed.params.keyid,
      alg: parsed.params.alg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  try {
    base = buildSignatureBase(parsed.componentIds, req, parsed.params, {
      ...(opts.structuredFieldTypes !== undefined
        ? { structuredFieldTypes: opts.structuredFieldTypes }
        : {}),
    });
  } catch (e) {
    return {
      ok: false,
      code: "SIGNATURE_BASE_BUILD_FAILED",
      reason: `cannot rebuild signature base: ${(e as Error).message}`,
      label,
    };
  }

  let sigBytes: Buffer;
  try {
    sigBytes = parseSignatureField(sigField, label);
  } catch (e) {
    return {
      ok: false,
      code: "MALFORMED_SIGNATURE",
      reason: `bad signature field: ${(e as Error).message}`,
      label,
      keyId: parsed.params.keyid,
      alg: parsed.params.alg,
      nonce: parsed.params.nonce,
      tag: parsed.params.tag,
      signatureAgent: agent.value,
      created: parsed.params.created,
      expires: parsed.params.expires,
      coveredComponents: [...parsed.componentIds],
    };
  }

  // Key resolution: `keyid`→key lookup happens here, after the header
  // parsed cleanly but before any crypto runs — the same position as
  // the sync path, so a request that fails an earlier gate never
  // invokes the resolver (no wasted Vault/JWKS fetch, and a throwing
  // resolver can never mask an earlier verdict). The `keyid` claim is
  // still untrusted at this point — the cryptographic check below is
  // what authenticates it (the params are part of the signature base).
  // The one deliberate difference from the sync path: the resolver is
  // awaited. Containment is otherwise identical (backlog #1811): a
  // throw — or a resolved value that is not a KeyObject — is
  // contained to `VERIFICATION_ERROR` without copying the resolver's
  // own error (or the offending value) into the result.
  let key: KeyObject | undefined = opts.key;
  if (opts.keyResolver !== undefined) {
    const claimedKeyId = parsed.params.keyid;
    if (claimedKeyId === undefined || claimedKeyId === "") {
      // Opt-in single-key fallback (see `VerifyOptions.singleKeyFallback`):
      // a keyid-less signature has nothing to resolve, so without the
      // opt-in it fails closed exactly as before. With the opt-in, the
      // store's only key is tried — and only when the snapshot holds
      // exactly one key, so a rotation set can never silently collapse
      // to one of its members.
      const onlyKey = opts.singleKeyFallback?.resolveOnlyKey();
      if (onlyKey === undefined)
        return {
          ok: false,
          code: "KEY_RESOLUTION_FAILED",
          reason: "signature carries no keyid to resolve",
          label,
          alg: parsed.params.alg,
          nonce: parsed.params.nonce,
          tag: parsed.params.tag,
          signatureAgent: agent.value,
          created: parsed.params.created,
          expires: parsed.params.expires,
          coveredComponents: [...parsed.componentIds],
        };
      key = onlyKey;
    } else {
      let resolved: KeyObject | undefined;
      try {
        const value = await opts.keyResolver(claimedKeyId);
        if (value === undefined) {
          resolved = undefined;
        } else if (!isKeyObject(value)) {
          return {
            ok: false,
            code: "VERIFICATION_ERROR",
            reason: `key resolver returned a non-KeyObject value for keyid "${claimedKeyId}"`,
            label,
            keyId: claimedKeyId,
            alg: parsed.params.alg,
            nonce: parsed.params.nonce,
            tag: parsed.params.tag,
            signatureAgent: agent.value,
            created: parsed.params.created,
            expires: parsed.params.expires,
            coveredComponents: [...parsed.componentIds],
          };
        } else {
          resolved = value;
        }
      } catch {
        return {
          ok: false,
          code: "VERIFICATION_ERROR",
          reason: "key resolver threw an error",
          label,
          keyId: claimedKeyId,
          alg: parsed.params.alg,
          nonce: parsed.params.nonce,
          tag: parsed.params.tag,
          signatureAgent: agent.value,
          created: parsed.params.created,
          expires: parsed.params.expires,
          coveredComponents: [...parsed.componentIds],
        };
      }
      if (resolved === undefined)
        return {
          ok: false,
          code: "KEY_RESOLUTION_FAILED",
          reason: `keyid "${claimedKeyId}" could not be resolved to a key`,
          label,
          keyId: claimedKeyId,
          alg: parsed.params.alg,
          nonce: parsed.params.nonce,
          tag: parsed.params.tag,
          signatureAgent: agent.value,
          created: parsed.params.created,
          expires: parsed.params.expires,
          coveredComponents: [...parsed.componentIds],
        };
      key = resolved;
    }
  }

  // Key rotation (ordered candidate list, e.g. the old and new
  // webhook secrets during a rotation window): each candidate is
  // tried in order and the first full pass wins. Only
  // SIGNATURE_MISMATCH advances to the next candidate — policy
  // verdicts (EXPIRED, NONCE_REPLAY, MISSING_*, ...) are about the
  // signature itself, not the key, so they return immediately
  // instead of widening the walk. When every candidate mismatches,
  // the last candidate's SIGNATURE_MISMATCH is returned. A
  // misconfigured candidate (sub-floor HMAC secret, unmappable key
  // shape under algFallback "infer", ...) throws out of the walk —
  // a broken candidate list is a caller bug, not a mismatch. A
  // wire-alg/key-shape mismatch is different: on the default path it
  // returns an `ALG_NOT_ALLOWED` verdict at once (backlog #1410),
  // which the walk returns immediately like any other policy verdict
  // instead of advancing to the next candidate — a configuration
  // error never masquerades as a rotation.
  // Failed cryptographic attempts never reach the replay cache (it
  // is consulted only after a full pass), so a rotating signature
  // can never pollute it.
  if (opts.candidateKeys !== undefined) {
    let lastMismatch: VerifyResult | undefined;
    for (const candidate of opts.candidateKeys) {
      const res = verifyWithKey(
        req,
        verifyOpts,
        parsed,
        base,
        sigBytes,
        candidate,
        label,
        now,
        skew,
        expiredTolerance,
        agent,
      );
      if (res.ok) return res;
      if (res.code !== "SIGNATURE_MISMATCH") return res;
      lastMismatch = res;
    }
    // assertCandidateKeys (top of this function) rejects empty lists,
    // so a mismatch was always recorded above.
    return lastMismatch as VerifyResult;
  }

  if (key === undefined)
    throw new Error(
      "verifyRequestAsync: one of `key`, `keyResolver`, or `candidateKeys` must be provided",
    );
  return verifyWithKey(
    req,
    verifyOpts,
    parsed,
    base,
    sigBytes,
    key,
    label,
    now,
    skew,
    expiredTolerance,
    agent,
  );
}

/**
 * Like `verifyRequestOrThrow`, but over the async entry point: awaits
 * `verifyRequestAsync` and throws a `VerifyError` — an `Error`
 * subclass carrying a machine-readable `.code` — instead of returning
 * `{ ok: false, ... }`. On success returns the verified identity
 * (`label`, `keyid`, `alg`, `nonce`, `tag`, `created`, `expires`,
 * `coveredComponents`) — the same shape `verifyRequestOrThrow`
 * returns. Caller configuration errors (unknown option keys, more
 * than one of `key` / `keyResolver` / `candidateKeys`, a malformed
 * option, a replay cache combined with a nonce-carrying signature
 * whose lifetime is unbounded or longer than the cache TTL) still
 * throw a plain `Error`, exactly as `verifyRequestAsync` does.
 */
export async function verifyRequestOrThrowAsync(
  req: RequestLike,
  opts: VerifyOptionsAsync,
): Promise<{ label: string; keyId?: string | undefined; alg?: string | undefined; nonce?: string | undefined; tag?: string | undefined; signatureAgent?: string | undefined; created?: number | undefined; expires?: number | undefined; coveredComponents?: string[] | undefined }> {
  const res = await verifyRequestAsync(req, opts);
  if (res.ok)
    return { label: res.label, keyId: res.keyId, alg: res.alg, nonce: res.nonce, tag: res.tag, signatureAgent: res.signatureAgent, created: res.created, expires: res.expires, coveredComponents: res.coveredComponents };
  throw new VerifyError(
    res.code ?? "VERIFICATION_ERROR",
    res.reason ?? "verification failed",
    { label: res.label, keyId: res.keyId, alg: res.alg, nonce: res.nonce, tag: res.tag, signatureAgent: res.signatureAgent, created: res.created, expires: res.expires },
  );
}

export interface VerifyAllOptions extends Omit<VerifyOptions, "label"> {
  /**
   * Per-label verification keys for multi-party signatures (e.g. a
   * merchant signature plus a payment-gateway signature on the same
   * request). A label absent from the map falls back to `key`.
   * Mutually exclusive with `keyResolver`/`keyResolvers` and with
   * `candidateKeys`/`candidateKeysByLabel` on the same label: combining
   * them throws a configuration `Error`.
   */
  keys?: Record<string, KeyObject>;
  /**
   * Per-label `keyid` pinning for multi-party signatures: maps a
   * signature label to the `keyid` that label is expected to carry
   * (key-confusion defense when the merchant and the gateway use
   * different key ids). A label absent from the map falls back to the
   * global `expectedKeyId`. Values must be non-empty strings — any
   * other value is a caller configuration error (throw).
   */
  expectedKeyIds?: Record<string, string>;
  /**
   * Per-label application-tag pinning for multi-party signatures: maps a
   * signature label to the `tag` that label is expected to carry
   * (cross-protocol replay defense when the merchant and the gateway
   * sign for different application protocols — e.g. the merchant pins
   * `"payment-initiation-v1"` while the gateway pins
   * `"settlement-webhook-v1"`). A label absent from the map falls back
   * to the global `expectedTag` (unset means no check for it). Values
   * must be non-empty strings — any other value is a caller
   * configuration error (throw).
   */
  expectedTags?: Record<string, string>;
  /**
   * Per-label `Signature-Agent` pinning for multi-party signatures:
   * maps a signature label to the agent-directory `https` URI that
   * label is expected to attribute (identity defense when the
   * merchant and the gateway publish their keys under different
   * agent directories). A label absent from the map falls back to
   * the global `expectedSignatureAgent` (unset means no check for
   * it). Each value must be an absolute `https` URI — validated
   * with the same rule as the global pin, before any header is
   * read; anything else is a caller configuration error (throw).
   * The response side inherits the map through
   * `VerifyAllResponseOptions`.
   */
  expectedSignatureAgentByLabel?: Record<string, string>;
  /**
   * Per-label `keyid`→key resolvers for multi-party signatures (e.g.
   * the merchant's and the gateway's `keyid`s living in separate
   * keystores): maps a signature label to its own
   * `(keyId) => KeyObject | undefined` resolver. A label absent from
   * the map falls back to the global `keyResolver`. Values must be
   * functions — any other value is a caller configuration error
   * (throw). Mutually exclusive with `keys`/`key`: combining them
   * throws (same fail-fast rule as the global `keyResolver`); it may
   * freely be combined with the global `keyResolver`, which acts as
   * the fallback.
   */
  keyResolvers?: Record<string, (keyId: string) => KeyObject | undefined>;
  /**
   * Per-label key rotation candidate lists for multi-party signatures
   * (e.g. the merchant and the payment gateway rotating their webhook
   * HMAC secrets independently): maps a signature label to that label's
   * own ordered `candidateKeys` list, tried in order with first-full-pass
   * semantics. A label absent from the map falls back to the global
   * `candidateKeys`. Each list is validated per label with the same rules
   * as the global one (non-empty array of KeyObjects); a malformed map or
   * malformed list is a caller configuration error (throw). Mutually
   * exclusive with that label's `key`/`keys` and `keyResolver`/
   * `keyResolvers` — combining them throws.
   */
  candidateKeysByLabel?: Record<string, KeyObject[]>;
  /**
   * Per-label freshness windows for multi-party signatures (e.g. a
   * merchant signature with a short acceptance window plus a payment-
   * gateway signature with a longer one on the same request): maps a
   * signature label to that label's own `maxSignatureAgeSec`. A label
   * absent from the map falls back to the global `maxSignatureAgeSec`
   * (unset means no age check for it). Each value is validated per
   * label with the same rules as the global one (a non-negative finite
   * number); a malformed map or value is a caller configuration error
   * (throw). A freshness window is not key selection: it does not
   * participate in the `keys`/`keyResolver`/`candidateKeys` mutual
   * exclusion rules.
   */
  maxSignatureAgeSecByLabel?: Record<string, number>;
  /**
   * Per-label `signature-input` header length limits for multi-party
   * signatures (e.g. a merchant signature that must stay under a
   * tight bound plus a payment-gateway signature allowed the default,
   * on the same request): maps a signature label to that label's own
   * `maxSignatureInputLength`. A label absent from the map falls back
   * to the global `maxSignatureInputLength` (default 65,536). Each
   * value follows the global limit's rules (a positive integer,
   * otherwise a configuration error). Layering note: the pre-parse
   * gate in `verifyAllLabels` enforces the global/default bound
   * before the header is split into labels, and a tighter per-label
   * limit is then enforced per label inside `verifyRequest` — so
   * parser work is always bounded by the global value even when a
   * label demands less. A length limit is not key selection, so it
   * never joins the `keys`/`keyResolver`/`candidateKeys`
   * mutual-exclusion rules.
   */
  maxSignatureInputLengthByLabel?: Record<string, number>;
  /**
   * Per-label `signature` header length limits for multi-party
   * signatures: maps a signature label to that label's own
   * `maxSignatureLength`. Same fallback, validation, and pre-parse
   * layering as `maxSignatureInputLengthByLabel`.
   */
  maxSignatureLengthByLabel?: Record<string, number>;
  /**
   * Per-label clock-skew tolerances for multi-party signatures (e.g. a
   * merchant signer whose clock runs tight plus a payment-gateway
   * signer whose clock drifts more, on the same request): maps a
   * signature label to that label's own `clockSkewToleranceSec`. A
   * label absent from the map falls back to the global
   * `clockSkewToleranceSec` (default 60). Each value must be a positive
   * finite number — a non-positive, non-finite, or non-numeric value
   * is a caller configuration error (throw). A tolerance is not key
   * selection, so it never joins the `keys`/`keyResolver`/
   * `candidateKeys` mutual-exclusion rules.
   */
  clockSkewToleranceSecByLabel?: Record<string, number>;
  /**
   * Per-label expiry tolerances for multi-party signatures (e.g. a
   * merchant signer whose signatures must die on time plus a
   * payment-gateway signer that needs a wider grace period for clock
   * lag and retries, on the same request): maps a signature label to
   * that label's own `expiredToleranceSec`. A label absent from the
   * map falls back to the global `expiredToleranceSec` (default 0).
   * Each value must be a non-negative finite number — zero is the
   * strict default, so it is a valid per-label value, unlike the
   * clock-skew tolerance; a negative, non-finite, or non-numeric
   * value is a caller configuration error (throw). A tolerance is
   * not key selection, so it never joins the `keys`/`keyResolver`/
   * `candidateKeys` mutual-exclusion rules.
   */
  expiredToleranceSecByLabel?: Record<string, number>;
  /**
   * Per-label component-coverage policies for multi-party signatures
   * (e.g. a merchant signature that must cover `content-digest` so
   * the body cannot be swapped, plus a payment-gateway signature
   * that must cover `@query` so the query string cannot be changed,
   * on the same request): maps a signature label to that label's own
   * `requiredComponents` list. A label in the map is checked against
   * its own list; any other label falls back to the global
   * `requiredComponents` (unset means no coverage check for it). A
   * mapped list replaces the global list for that label — it is not
   * unioned with it — so mapping a label to `[]` disables the check
   * for that label even when a global list is set. Each list follows
   * the global list's rules (an array of non-empty strings, otherwise
   * a configuration error; base-name comparison with the `;req`
   * exact-match exception, see `VerifyOptions.requiredComponents`); a
   * missing component reuses the global error code
   * (`MISSING_REQUIRED_COMPONENT`) and the same fail-fast-before-crypto
   * check position, so a label that fails coverage never reaches the
   * cryptographic check. A coverage policy
   * is not key selection, so it never joins the
   * `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.
   */
  requiredComponentsByLabel?: Record<string, string[]>;
  /**
   * Labels that must be present on the request for multi-party
   * verification to pass (e.g. a receiver policy that requires both
   * the merchant and the payment-gateway co-signature). After the
   * labels on the wire are verified, every required label that never
   * appeared is appended as a synthetic failure result (`{ ok: false,
   * code: "MISSING_REQUIRED_LABEL", label }`), in `requiredLabels`
   * order after the wire-order results — including when the request
   * carries no `signature-input` header at all, which otherwise
   * yields `[]` and would pass a bare
   * `results.every((r) => r.ok)` check. Without this option,
   * `verifyAllLabels` only verifies the labels it finds: a stripped
   * label is silently absent, not a failure. This is a label set,
   * not a per-label policy map — no `requiredLabelsByLabel` exists.
   * An empty array means "no check" (same as unset). Duplicate or
   * empty-string entries are a caller configuration error (throw),
   * validated before any verification runs, even for unsigned
   * requests. Not key selection, so it never joins the
   * `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.
   */
  requiredLabels?: string[];
  /**
   * Per-label `alg` fallback strategies for multi-party signatures
   * (e.g. a merchant signature from a foreign signer that omits the
   * optional `alg` parameter and must be inferred from the key shape,
   * plus a payment-gateway signature that must keep the strict
   * legacy default, on the same request): maps a signature label to
   * that label's own `algFallback` value. A label in the map is
   * verified with its own strategy; any other label falls back to
   * the global `algFallback` (unset or `false` means the legacy
   * `"ed25519"` default). A mapped value overrides the global one
   * in both directions — `"infer"` enables inference for that label
   * only, and `false` keeps that label strict even when the global
   * strategy is `"infer"` (the override uses nullish fallback, so a
   * mapped `false` is honored, not treated as absent). Each value
   * must be exactly `"infer"` or `false` — any other value is a
   * caller configuration error (throw). A fallback strategy is not
   * key selection, so it never joins the
   * `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.
   */
  algFallbackByLabel?: Record<string, "infer" | false>;
  /**
   * Per-label algorithm whitelists for multi-party signatures (e.g.
   * a merchant signature restricted to ed25519 plus a payment-gateway
   * signature restricted to hmac-sha256, on the same request): maps a
   * signature label to that label's own `allowedAlgs` list. A label
   * in the map is checked against its own list; any other label falls
   * back to the global `allowedAlgs` (unset means no whitelist check
   * for it). A mapped list replaces the global list for that label —
   * it is not unioned with it. Each list follows the global list's
   * rules (a non-empty array naming implemented algorithms, otherwise
   * a configuration error); a disallowed algorithm reuses the global
   * error code (`ALG_NOT_ALLOWED`) and the same pre-crypto check
   * position, so a label that fails the whitelist never reaches the
   * cryptographic check. A whitelist is not key selection, so it never
   * joins the `keys`/`keyResolver`/`candidateKeys` mutual-exclusion
   * rules.
   */
  allowedAlgsByLabel?: Record<string, SignAlg[]>;
  /**
   * Per-label freshness-existence requirements for multi-party
   * signatures (e.g. a merchant signature that must carry `created`
   * and `expires`, plus a gateway signature that historically carries
   * only `created`, on the same request): maps a signature label to
   * that label's own `requireCreated` / `requireExpires` value. A
   * label in the map is checked against its own value; any other
   * label falls back to the global `requireCreated` /
   * `requireExpires` (unset means no existence check for it). Each
   * value must be a boolean — any other value is a caller
   * configuration error (throw). Missing parameters reuse the
   * global error codes (`MISSING_CREATED` / `MISSING_EXPIRES`); no
   * new codes are introduced, and the check position is the same as
   * the global one (after the cryptographic check, before the window
   * checks), so forgeries still report `SIGNATURE_MISMATCH`. An
   * existence requirement is not key selection, so it never joins
   * the `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.
   */
  requireCreatedByLabel?: Record<string, boolean>;
  requireExpiresByLabel?: Record<string, boolean>;
  /**
   * Per-label nonce-existence requirements for multi-party
   * signatures (e.g. a merchant signature that must carry a `nonce`
   * for replay protection, plus a gateway signature that
   * historically carries none, on the same request): maps a
   * signature label to that label's own `requireNonce` value. A
   * label in the map is checked against its own boolean; any other
   * label falls back to the global `requireNonce` (unset means no
   * existence check for it). Each value must be a boolean — any
   * other value is a caller configuration error (throw). A missing
   * nonce reuses the global error code (`MISSING_NONCE`); no new
   * code is introduced, and the check position is the same as the
   * global one (after the cryptographic check, before the replay
   * cache), so forgeries still report `SIGNATURE_MISMATCH` and a
   * nonce-less label never reaches — or pollutes — the cache. An
   * existence requirement is not key selection, so it never joins
   * the `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.
   * This map only overrides the existence requirement: partitioning
   * the replay cache itself per label is the job of
   * `replayCacheByLabel` below. Without that map, the cache stays
   * shared across labels, keyed by (`keyid`, nonce) (see the
   * `replayCache` documentation): two labels sharing one nonce
   * collide only when they also share a `keyid` — different signers
   * reusing the same nonce string no longer block each other.
   */
  requireNonceByLabel?: Record<string, boolean>;
  /**
   * Per-label nonce replay stores for multi-party signatures (e.g. a
   * merchant signature and a payment-gateway signature that happen to
   * reuse the same nonce string, because each party mints nonces in
   * its own namespace): maps a signature label to that label's own
   * `NonceStore`. A label in the map is checked against its own
   * store; any other label falls back to the global `replayCache`
   * (unset means no replay check for it). A mapped store is a
   * complete replacement for that label — it is not merged with the
   * global store — so the same bare nonce string can be fresh in one
   * label's store and already seen in another's. Each value must be a
   * `NonceStore` (an object whose `check` is a function, the duck
   * type `ReplayCache` implements); any other value, or a malformed
   * map, is a caller configuration error (throw). A replay store is
   * not key selection, so it never joins the
   * `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.
   * Honest scope, unchanged from the global store: separate stores
   * only partition the namespace inside one process — across
   * processes, each label still needs its own shared store (see
   * SECURITY.md for the shared-store pattern).
   */
  replayCacheByLabel?: Record<string, NonceStore>;
  /**
   * Per-label tag-existence requirements for multi-party signatures
   * (e.g. a merchant signature that must carry a `tag` binding it to
   * the payment protocol, plus a gateway signature that historically
   * carries none, on the same request): maps a signature label to
   * that label's own `requireTag` value. A label in the map is
   * checked against its own boolean; any other label falls back to
   * the global `requireTag` (unset means no existence check for it).
   * Each value must be a boolean — any other value is a caller
   * configuration error (throw). A missing tag reuses the global
   * error code (`MISSING_TAG`); no new code is introduced, and the
   * check position is the same as the global one (after the
   * cryptographic check, before the window checks), so forgeries
   * still report `SIGNATURE_MISMATCH`. An existence requirement is
   * not key selection, so it never joins the
   * `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.
   * It is orthogonal to `requireNonceByLabel`: each map drives only
   * its own existence check.
   */
  requireTagByLabel?: Record<string, boolean>;
  /**
   * Per-label content-digest requirements for multi-party
   * signatures (e.g. a merchant signature that must bind its body
   * through `content-digest`, plus a gateway signature that
   * historically sends bodies without one, on the same request):
   * maps a signature label to that label's own
   * `requireContentDigest` value. A label in the map is checked
   * against its own boolean; any other label falls back to the
   * global `requireContentDigest` (unset means no check for it).
   * Each value must be a boolean — any other value is a caller
   * configuration error (throw). A missing digest reuses the
   * global error code (`MISSING_CONTENT_DIGEST`); no new code is
   * introduced, and the check position is the same as the global
   * one (before the signature base is rebuilt, before any crypto
   * work), so a digest-less label is rejected before its signature
   * is even examined. An existence requirement is not key
   * selection, so it never joins the
   * `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.
   * It is orthogonal to `requireNonceByLabel` /
   * `requireTagByLabel`: each map drives only its own check.
   */
  requireContentDigestByLabel?: Record<string, boolean>;
  /**
   * Per-label `;sf` type registries for multi-party signatures (e.g.
   * a merchant signature that treats a shared header field as a
   * Dictionary plus a payment-gateway signature that treats the same
   * field as a List, on the same request): maps a signature label to
   * that label's own field-name → type registry, validated per label
   * with the same rules as the global `structuredFieldTypes`
   * (non-empty field names, no case-duplicate keys, types limited to
   * `"dictionary" | "list" | "item"`); a malformed map or registry
   * is a caller configuration error (throw). A label in the map is
   * verified with its own registry; any other label falls back to
   * the global `structuredFieldTypes` (unset means the Dictionary →
   * List → Item trial order for it). A mapped registry replaces
   * the global registry for that label — it is not merged with it —
   * so a field the global registry pins but the label's registry
   * omits falls back to the trial order for that label. A registry
   * is not key selection, so it never joins the
   * `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.
   */
  structuredFieldTypesByLabel?: Record<
    string,
    Record<string, StructuredFieldType>
  >;
  /**
   * Per-label empty-coverage escape hatches for multi-party
   * signatures (e.g. a legacy gateway label that legitimately signs
   * an empty covered-component list, plus a merchant label that must
   * keep binding its components, on the same request): maps a
   * signature label to that label's own
   * `allowEmptyCoveredComponents` value. A label in the map is
   * checked against its own boolean; any other label falls back to
   * the global `allowEmptyCoveredComponents` (unset means the empty
   * list is rejected for it). A mapped value overrides the global
   * one in both directions — `true` tolerates that label's empty
   * coverage only, and `false` keeps that label strict even when
   * the global escape hatch is open (the override uses nullish
   * fallback, so a mapped `false` is honored, not treated as
   * absent). Each value must be a boolean — any other value is a
   * caller configuration error (throw), so a truthy non-boolean
   * can never silently open the escape hatch for a label. An empty
   * list reuses the global error code (`EMPTY_COVERED_COMPONENTS`);
   * no new code is introduced, and the check position is the same
   * as the global one (after the header parses, before any crypto
   * work and before the replay cache), so a rejected empty label
   * never records its nonce. An escape hatch is not key selection,
   * so it never joins the `keys`/`keyResolver`/`candidateKeys`
   * mutual-exclusion rules. The response side inherits the map
   * through `VerifyAllResponseOptions`.
   */
  allowEmptyCoveredComponentsByLabel?: Record<string, boolean>;
}

/**
 * Options for `verifyAllLabelsAsync`: exactly `VerifyAllOptions`,
 * except the global `keyResolver` and the per-label `keyResolvers`
 * may be asynchronous (see `AsyncKeyResolver`). A synchronous
 * resolver is still assignable in either slot. Every other option —
 * `keys`, `candidateKeysByLabel`, the per-label policy maps, and the
 * rest — keeps its sync meaning and validation, and the async entry
 * point accepts no new option key, so the unknown-option check runs
 * against the same `VERIFY_ALL_OPTION_KEYS` table as
 * `verifyAllLabels` (backlog #1439: no key-table sync was needed).
 * Per-label `replayCacheByLabel` stores are reused as-is, with the
 * same sync `check` and the same record-only-after-crypto-success
 * rule as the single-label async path.
 */
export interface VerifyAllOptionsAsync
  extends Omit<VerifyAllOptions, "keyResolver" | "keyResolvers"> {
  keyResolver?: AsyncKeyResolver;
  keyResolvers?: Record<string, AsyncKeyResolver>;
}

/**
 * Validate the per-label `keyid` pinning map. A malformed map is a
 * caller configuration error, not a verification failure, so it throws
 * rather than returning `{ ok: false }`.
 */
function assertExpectedKeyIds(
  map: Record<string, string> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      "verifyAllLabels: `expectedKeyIds` must be a label→keyid object",
    );
  for (const [label, keyId] of Object.entries(map)) {
    if (typeof keyId !== "string" || keyId === "")
      throw new Error(
        `verifyAllLabels: \`expectedKeyIds["${label}"]\` must be a non-empty string, got ${typeof keyId === "string" ? '""' : typeof keyId}`,
      );
  }
}

/**
 * Validate the per-label `keyid`→key resolver map. A malformed map is a
 * caller configuration error, not a verification failure, so it throws
 * rather than returning `{ ok: false }`.
 */
/**
 * Validate the per-label application-tag pinning map. A malformed map
 * is a caller configuration error, not a verification failure, so it
 * throws rather than returning `{ ok: false }`.
 */
function assertExpectedTags(
  map: Record<string, string> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      "verifyAllLabels: `expectedTags` must be a label→tag object",
    );
  for (const [label, tag] of Object.entries(map)) {
    if (typeof tag !== "string" || tag === "")
      throw new Error(
        `verifyAllLabels: \`expectedTags["${label}"]\` must be a non-empty string, got ${typeof tag === "string" ? '""' : typeof tag}`,
      );
  }
}

/**
 * Validate the per-label `Signature-Agent` pinning map. Each value
 * is held to the global pin's rule (an absolute `https` URI, via
 * `assertExpectedSignatureAgent`'s check): a value that is not one
 * can never match an attributed member, so it is a caller
 * configuration error, not a verification failure, and it throws
 * before any header is read — exactly like the global pin.
 */
function assertExpectedSignatureAgentByLabel(
  map: Record<string, string> | undefined,
  caller: "verifyAllLabels" | "verifyAllLabelsAsync",
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      `${caller}: \`expectedSignatureAgentByLabel\` must be a label→agent-URI object`,
    );
  for (const [label, agent] of Object.entries(map)) {
    if (typeof agent !== "string" || !isHttpsUri(agent))
      throw new Error(
        `${caller}: \`expectedSignatureAgentByLabel["${label}"]\` must be an absolute https URI, got ${typeof agent === "string" ? JSON.stringify(agent) : agent === null ? "null" : typeof agent}`,
      );
  }
}

function assertKeyResolvers(
  map: Record<string, (keyId: string) => KeyObject | undefined> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      "verifyAllLabels: `keyResolvers` must be a label→resolver-function object",
    );
  for (const [label, resolver] of Object.entries(map)) {
    if (typeof resolver !== "function")
      throw new Error(
        `verifyAllLabels: \`keyResolvers["${label}"]\` must be a function, got ${resolver === null ? "null" : typeof resolver}`,
      );
  }
}

/**
 * Validate the per-label candidate-keys map. Each list is validated with
 * the same rules as the global `candidateKeys` (reusing
 * `assertCandidateKeys`); a malformed map or list is a caller
 * configuration error, so it throws rather than returning
 * `{ ok: false }`.
 */
function assertCandidateKeysByLabel(
  map: Record<string, KeyObject[]> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      "verifyAllLabels: `candidateKeysByLabel` must be a label→candidate-keys object",
    );
  for (const [label, keys] of Object.entries(map)) {
    try {
      assertCandidateKeys(keys);
    } catch (e) {
      throw new Error(
        `verifyAllLabels: \`candidateKeysByLabel["${label}"]\` is invalid: ${(e as Error).message}`,
      );
    }
  }
}

/**
 * Validate the per-label `;sf` type-registry map. Each registry is
 * validated with the same rules as the global `structuredFieldTypes`
 * (reusing `assertStructuredFieldTypes`); a malformed map or registry
 * is a caller configuration error, so it throws rather than returning
 * `{ ok: false }`.
 */
function assertStructuredFieldTypesByLabel(
  map:
    | Record<string, Record<string, StructuredFieldType>>
    | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      "verifyAllLabels: `structuredFieldTypesByLabel` must be a label→registry object",
    );
  for (const [label, registry] of Object.entries(map)) {
    try {
      assertStructuredFieldTypes(
        registry,
        `verifyAllLabels: structuredFieldTypesByLabel["${label}"]`,
      );
    } catch (e) {
      throw new Error(
        `verifyAllLabels: \`structuredFieldTypesByLabel["${label}"]\` is invalid: ${(e as Error).message}`,
      );
    }
  }
}

/**
 * Validate the per-label freshness-window map. Each value is validated
 * with the same rules as the global `maxSignatureAgeSec` (reusing
 * `assertMaxSignatureAgeSec`); a malformed map or value is a caller
 * configuration error, so it throws rather than returning
 * `{ ok: false }`.
 */
function assertMaxSignatureAgeSecByLabel(
  map: Record<string, number> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      "verifyAllLabels: `maxSignatureAgeSecByLabel` must be a label→window object",
    );
  for (const [label, window] of Object.entries(map)) {
    try {
      assertMaxSignatureAgeSec(window);
    } catch (e) {
      throw new Error(
        `verifyAllLabels: \`maxSignatureAgeSecByLabel["${label}"]\` is invalid: ${(e as Error).message}`,
      );
    }
  }
}

/**
 * Validate a per-label signature-header length-limit map. Each value
 * is validated with the same rules as the global limit (reusing
 * `assertHeaderLengthLimit`); a malformed map or value is a caller
 * configuration error, so it throws rather than returning
 * `{ ok: false }`.
 */
function assertHeaderLengthLimitByLabel(
  field: "maxSignatureInputLengthByLabel" | "maxSignatureLengthByLabel",
  map: Record<string, number> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      `verifyAllLabels: \`${field}\` must be a label→limit object`,
    );
  const name =
    field === "maxSignatureInputLengthByLabel"
      ? "maxSignatureInputLength"
      : "maxSignatureLength";
  for (const [label, limit] of Object.entries(map)) {
    try {
      assertHeaderLengthLimit(limit, name, "verifyAllLabels");
    } catch (e) {
      throw new Error(
        `verifyAllLabels: \`${field}["${label}"]\` is invalid: ${(e as Error).message}`,
      );
    }
  }
}
/**
 * Validate the per-label clock-skew-tolerance map. Each value must be
 * a positive finite number of seconds (a zero or negative tolerance
 * would reject every future-dated signature, including one created in
 * the same second, so it is a caller configuration error rather than
 * a policy); a malformed map or value is a caller configuration error,
 * so it throws rather than returning `{ ok: false }`.
 */
function assertClockSkewToleranceSecByLabel(
  map: Record<string, number> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      "verifyAllLabels: `clockSkewToleranceSecByLabel` must be a label→tolerance object",
    );
  for (const [label, tolerance] of Object.entries(map)) {
    if (
      typeof tolerance !== "number" ||
      !Number.isFinite(tolerance) ||
      tolerance <= 0
    )
      throw new Error(
        `verifyAllLabels: \`clockSkewToleranceSecByLabel["${label}"]\` must be a positive finite number, got ${typeof tolerance === "number" ? String(tolerance) : typeof tolerance}`,
      );
  }
}

/**
 * Validate the per-label expiry-tolerance map. Each value must be a
 * non-negative finite number of seconds (zero is the strict global
 * default, so it is a valid per-label value; a negative tolerance
 * would reject signatures that expire exactly now, which no caller
 * asked for, so it is a caller configuration error rather than a
 * policy); a malformed map or value is a caller configuration error,
 * so it throws rather than returning `{ ok: false }`.
 */
function assertExpiredToleranceSecByLabel(
  map: Record<string, number> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      "verifyAllLabels: `expiredToleranceSecByLabel` must be a label→tolerance object",
    );
  for (const [label, tolerance] of Object.entries(map)) {
    if (
      typeof tolerance !== "number" ||
      !Number.isFinite(tolerance) ||
      tolerance < 0
    )
      throw new Error(
        `verifyAllLabels: \`expiredToleranceSecByLabel["${label}"]\` must be a non-negative finite number, got ${typeof tolerance === "number" ? String(tolerance) : typeof tolerance}`,
      );
  }
}

/**
 * Validate the per-label component-coverage map. Each list is
 * validated with the same rules as the global `requiredComponents`
 * (reusing `assertRequiredComponents`); a malformed map or list is a
 * caller configuration error, so it throws rather than returning
 * `{ ok: false }`.
 */
function assertRequiredComponentsByLabel(
  map: Record<string, string[]> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      "verifyAllLabels: `requiredComponentsByLabel` must be a label→component-list object",
    );
  for (const [label, components] of Object.entries(map)) {
    try {
      assertRequiredComponents(components);
    } catch (e) {
      throw new Error(
        `verifyAllLabels: \`requiredComponentsByLabel["${label}"]\` is invalid: ${(e as Error).message}`,
      );
    }
  }
}

/**
 * Validate the `requiredLabels` option. A malformed list is a caller
 * configuration error, not a verification failure, so it throws rather
 * than returning `{ ok: false }`. An empty array is valid and means
 * "no check" (same as unset); duplicates are rejected because the
 * same required label must never produce two synthetic failures.
 * Validated before any verification runs, even for unsigned requests,
 * so a misconfigured policy cannot silently pass as "no labels".
 */
function assertRequiredLabels(labels: string[] | undefined): void {
  if (labels === undefined) return;
  if (!Array.isArray(labels))
    throw new Error(
      "verifyAllLabels: `requiredLabels` must be an array of label names",
    );
  const seen = new Set<string>();
  for (const label of labels) {
    if (typeof label !== "string" || label === "")
      throw new Error(
        `verifyAllLabels: \`requiredLabels\` entries must be non-empty strings, got ${typeof label === "string" ? '""' : typeof label}`,
      );
    if (seen.has(label))
      throw new Error(
        `verifyAllLabels: \`requiredLabels\` must not repeat a label, got "${label}" twice`,
      );
    seen.add(label);
  }
}

/**
 * Validate the per-label `alg` fallback map. Each value must be
 * exactly `"infer"` or `false` — the same two values the global
 * `algFallback` accepts; a mapped `false` is a real strict choice,
 * not an absent entry, so it is validated as a value rather than
 * skipped. A malformed map or value is a caller configuration error,
 * so it throws rather than returning `{ ok: false }`.
 */
function assertAlgFallbackByLabel(
  map: Record<string, "infer" | false> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      "verifyAllLabels: `algFallbackByLabel` must be a label→strategy object",
    );
  for (const [label, strategy] of Object.entries(map)) {
    if (strategy !== "infer" && strategy !== false)
      throw new Error(
        `verifyAllLabels: \`algFallbackByLabel["${label}"]\` must be "infer" or false, got ${typeof strategy === "string" ? `"${strategy}"` : typeof strategy}`,
      );
  }
}

/**
 * Validate the per-label algorithm-whitelist map. Each list is
 * validated with the same rules as the global `allowedAlgs` (reusing
 * `assertAllowedAlgs`); a malformed map or list is a caller
 * configuration error, so it throws rather than returning
 * `{ ok: false }`. A mapped list is validated even when its label
 * never appears in the request, matching the other per-label maps
 * (fail-fast at call time, not at first use).
 */
function assertAllowedAlgsByLabel(
  map: Record<string, SignAlg[]> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      "verifyAllLabels: `allowedAlgsByLabel` must be a label→whitelist object",
    );
  for (const [label, algs] of Object.entries(map)) {
    try {
      assertAllowedAlgs(algs);
    } catch (e) {
      throw new Error(
        `verifyAllLabels: \`allowedAlgsByLabel["${label}"]\` is invalid: ${(e as Error).message}`,
      );
    }
  }
}

/**
 * Validate the per-label nonce replay store map. Each value must be a
 * `NonceStore` — duck-typed as an object (or function) carrying a
 * `check` function, the contract `ReplayCache` implements; a value
 * without one cannot be consulted safely, so it is a caller
 * configuration error rather than a verification failure. A mapped
 * store is validated even when its label never appears in the request,
 * matching the other per-label maps (fail-fast at call time, not at
 * first use).
 */
function assertReplayCacheByLabel(
  map: Record<string, NonceStore> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      "verifyAllLabels: `replayCacheByLabel` must be a label→store object",
    );
  for (const [label, store] of Object.entries(map)) {
    if (
      store === null ||
      (typeof store !== "object" && typeof store !== "function") ||
      typeof (store as NonceStore).check !== "function"
    )
      throw new Error(
        `verifyAllLabels: \`replayCacheByLabel["${label}"]\` must be a NonceStore with a check function, got ${store === null ? "null" : typeof store}`,
      );
  }
}

/**
 * Validate a per-label boolean-flag map (the freshness/nonce/tag/
 * content-digest existence requirements and the empty-coverage
 * escape hatch). Each value must be a boolean; a malformed map or
 * value is a caller configuration error, so it throws rather than
 * returning `{ ok: false }`.
 */
function assertRequireFlagByLabel(
  field: "requireCreatedByLabel" | "requireExpiresByLabel" | "requireNonceByLabel" | "requireTagByLabel" | "requireContentDigestByLabel" | "allowEmptyCoveredComponentsByLabel",
  map: Record<string, boolean> | undefined,
): void {
  if (map === undefined) return;
  if (typeof map !== "object" || map === null || Array.isArray(map))
    throw new Error(
      `verifyAllLabels: \`${field}\` must be a label→boolean object`,
    );
  for (const [label, value] of Object.entries(map)) {
    if (typeof value !== "boolean")
      throw new Error(
        `verifyAllLabels: \`${field}["${label}"]\` must be a boolean, got ${value === null ? "null" : typeof value}`,
      );
  }
}

/**
 * Verify every signature carried by the request. Parses all labels from
 * the `Signature-Input` header and verifies each one with
 * `verifyRequest`, returning one `VerifyResult` per label in wire order.
 * A failing label never blocks the remaining labels.
 *
 * With `opts.requiredLabels`, every required label that never appears
 * on the wire is appended as a synthetic failure (`{ ok: false, code:
 * "MISSING_REQUIRED_LABEL", label }`) after the wire-order results, in
 * `requiredLabels` order. That closes the empty-array trap: without
 * this option, a request with no `Signature-Input` header returns `[]`
 * and passes a bare `results.every((r) => r.ok)` check.
 *
 * Returns an empty array when the request has no `Signature-Input`
 * header and no labels are required. When the header is present but
 * cannot even be split into labels, returns a single-element array
 * with `ok: false` and code `MALFORMED_SIGNATURE_INPUT` (the header
 * carries no usable label) — that failure already fails any
 * `every((r) => r.ok)` check, so no synthetic entries are added
 * there. Like `verifyRequest`, this function never throws on malformed
 * input. Duplicate labels are verified once (first occurrence). An
 * unknown option key is a caller configuration error, thrown by
 * `assertNoUnknownOptions` before anything else except the
 * entry-shape guard: a `null` / non-object `req` or `opts` throws a
 * named `Error` (`verifyAllLabels: req/opts must be an object`) first
 * (backlog #1344).
 */
export function verifyAllLabels(
  req: RequestLike,
  opts: VerifyAllOptions,
): VerifyResult[] {
  assertObjectParam("verifyAllLabels", "req", req);
  assertObjectParam("verifyAllLabels", "opts", opts);
  assertNoUnknownOptions(opts, VERIFY_ALL_OPTION_KEYS, "verifyAllLabels");
  assertExpectedSignatureAgent(opts.expectedSignatureAgent, "verifyAllLabels");
  assertExpectedSignatureAgentByLabel(opts.expectedSignatureAgentByLabel, "verifyAllLabels");
  // `requiredLabels` is validated first, before the unsigned-request
  // early return below: a misconfigured policy must throw even for an
  // unsigned request, and an unsigned request with required labels
  // must report synthetic failures instead of `[]`.
  assertRequiredLabels(opts.requiredLabels);
  const sigInput = getHeader(req.headers, "signature-input");
  if (sigInput === undefined) {
    return (opts.requiredLabels ?? []).map((label) => ({
      ok: false,
      code: "MISSING_REQUIRED_LABEL",
      reason: `required signature label "${label}" is missing: request carries no signature-input header`,
      label,
    }));
  }
  assertExpectedKeyIds(opts.expectedKeyIds);
  assertExpectedTags(opts.expectedTags);
  assertKeyResolvers(opts.keyResolvers);
  // Shape-only here: the resolver-identity half of the fallback rule
  // is per label (a label's own resolver may differ from the global
  // one), so it is enforced inside each per-label `verifyRequest`
  // call below — a misconfigured label throws there, like the other
  // per-label key-source conflicts.
  assertSingleKeyFallbackStore(opts.singleKeyFallback, "verifyAllLabels");
  assertCandidateKeysByLabel(opts.candidateKeysByLabel);
  assertMaxSignatureAgeSecByLabel(opts.maxSignatureAgeSecByLabel);
  assertHeaderLengthLimitByLabel("maxSignatureInputLengthByLabel", opts.maxSignatureInputLengthByLabel);
  assertHeaderLengthLimitByLabel("maxSignatureLengthByLabel", opts.maxSignatureLengthByLabel);
  assertClockSkewToleranceSecByLabel(opts.clockSkewToleranceSecByLabel);
  assertExpiredToleranceSecByLabel(opts.expiredToleranceSecByLabel);
  assertRequiredComponentsByLabel(opts.requiredComponentsByLabel);
  assertAlgFallbackByLabel(opts.algFallbackByLabel);
  assertAllowedAlgsByLabel(opts.allowedAlgsByLabel);
  assertRequireFlagByLabel("requireCreatedByLabel", opts.requireCreatedByLabel);
  assertRequireFlagByLabel("requireExpiresByLabel", opts.requireExpiresByLabel);
  assertRequireFlagByLabel("requireNonceByLabel", opts.requireNonceByLabel);
  assertRequireFlagByLabel("requireTagByLabel", opts.requireTagByLabel);
  assertRequireFlagByLabel("requireContentDigestByLabel", opts.requireContentDigestByLabel);
  assertRequireFlagByLabel("allowEmptyCoveredComponentsByLabel", opts.allowEmptyCoveredComponentsByLabel);
  assertReplayCacheByLabel(opts.replayCacheByLabel);
  assertStructuredFieldTypes(opts.structuredFieldTypes, "verifyAllLabels");
  assertStructuredFieldTypesByLabel(opts.structuredFieldTypesByLabel);
  // Header length limits (fail-closed, before the header is split into
  // labels): the global/default bound caps parser work here; a tighter
  // per-label limit is then enforced per label inside `verifyRequest`.
  // A missing `signature` header is not a gate failure — each label
  // reports it as MISSING_SIGNATURE from its own `verifyRequest`.
  const sigField = getHeader(req.headers, "signature");
  const tooLarge = checkSignatureHeaderLengths(sigInput, sigField, opts, "", "verifyAllLabels");
  if (tooLarge !== undefined) return [tooLarge];
  let labels: string[];
  try {
    labels = listSignatureLabels(sigInput);
  } catch (e) {
    return [
      {
        ok: false,
        code: "MALFORMED_SIGNATURE_INPUT",
        reason: `bad signature-input: ${(e as Error).message}`,
        label: "",
      },
    ];
  }
  const results = labels.map((label) => {
    // Per-label delegation base: only the `VerifyOptions` keys
    // travel into `verifyRequest` — the per-label maps (`keys`,
    // `keyResolvers`, `*ByLabel`, `requiredLabels`) are consumed
    // here, never by the single-label entry point, which rejects
    // unknown keys fail-closed (backlog #1251). Picking by the
    // allowlist keeps the delegation honest if `VerifyOptions`
    // grows a field: the scan in `verifyRequest` would catch a key
    // this list forgot.
    const verifyOptionsBase: VerifyOptions = {};
    for (const key of VERIFY_OPTION_KEYS) {
      if (key === "label") continue;
      const value = (opts as VerifyOptions)[key as keyof VerifyOptions];
      if (value !== undefined)
        (verifyOptionsBase as Record<string, unknown>)[key] = value;
    }
    const key = opts.keys?.[label] ?? opts.key;
    // Per-label resolver: the label's dedicated resolver wins; any
    // other label falls back to the global `keyResolver`.
    const keyResolver = opts.keyResolvers?.[label] ?? opts.keyResolver;
    if (key !== undefined && keyResolver !== undefined)
      throw new Error(
        "verifyAllLabels: `keys`/`key` is mutually exclusive with `keyResolver`/`keyResolvers` — pass one or the other",
      );
    // Per-label rotation candidates: the label's dedicated list wins;
    // any other label falls back to the global `candidateKeys`. Like
    // the global option, exactly one of key / resolver / candidates may
    // be in play per label.
    const candidateKeys =
      opts.candidateKeysByLabel?.[label] ?? opts.candidateKeys;
    if (
      candidateKeys !== undefined &&
      (key !== undefined || keyResolver !== undefined)
    )
      throw new Error(
        "verifyAllLabels: `candidateKeysByLabel`/`candidateKeys` is mutually exclusive with `keys`/`key` and `keyResolver`/`keyResolvers` — pass one or the other",
      );
    // Per-label keyid pinning: a label pinned in `expectedKeyIds` is
    // checked against its own expectation; every other label falls back
    // to the global `expectedKeyId` (unset means no pinning for it).
    const expectedKeyId = opts.expectedKeyIds?.[label] ?? opts.expectedKeyId;
    // Per-label tag pinning: a label pinned in `expectedTags` is checked
    // against its own application protocol; every other label falls back
    // to the global `expectedTag` (unset means no pinning for it).
    const expectedTag = opts.expectedTags?.[label] ?? opts.expectedTag;
    // Per-label agent pinning: a label pinned in
    // `expectedSignatureAgentByLabel` is checked against its own
    // agent directory; every other label falls back to the global
    // `expectedSignatureAgent` (unset means no pinning for it).
    const expectedSignatureAgent =
      opts.expectedSignatureAgentByLabel?.[label] ??
      opts.expectedSignatureAgent;
    // Per-label freshness window: a label pinned in
    // `maxSignatureAgeSecByLabel` is checked against its own window;
    // every other label falls back to the global `maxSignatureAgeSec`
    // (unset means no age check for it). A window is not key selection,
    // so it never joins the mutual-exclusion checks above.
    const maxSignatureAgeSec =
      opts.maxSignatureAgeSecByLabel?.[label] ?? opts.maxSignatureAgeSec;
    // Per-label header length limits: a label in the map is checked
    // against its own limit; every other label falls back to the
    // global limit (default 65,536). The pre-parse gate above already
    // bounded parser work by the global value, so a tighter limit
    // here only ever rejects a label that parsed cleanly — it never
    // lets a header past the parser that the global bound would
    // have stopped.
    const maxSignatureInputLength =
      opts.maxSignatureInputLengthByLabel?.[label] ??
      opts.maxSignatureInputLength;
    const maxSignatureLength =
      opts.maxSignatureLengthByLabel?.[label] ?? opts.maxSignatureLength;
    // Per-label clock-skew tolerance: a label pinned in
    // `clockSkewToleranceSecByLabel` is checked against its own
    // tolerance; every other label falls back to the global
    // `clockSkewToleranceSec` (default 60 in `verifyRequest`). Like
    // the window above, a tolerance is not key selection, so it
    // never joins the mutual-exclusion checks above.
    const clockSkewToleranceSec =
      opts.clockSkewToleranceSecByLabel?.[label] ??
      opts.clockSkewToleranceSec;
    // Per-label expiry tolerance: a label pinned in
    // `expiredToleranceSecByLabel` is checked against its own grace
    // period; every other label falls back to the global
    // `expiredToleranceSec` (default 0 in `verifyRequest`). Like the
    // tolerances above, it is not key selection, so it never joins
    // the mutual-exclusion checks above.
    const expiredToleranceSec =
      opts.expiredToleranceSecByLabel?.[label] ?? opts.expiredToleranceSec;
    // Per-label component-coverage policy: a label in the map is
    // checked against its own list; every other label falls back to
    // the global `requiredComponents` (unset means no coverage check
    // for it). A mapped list replaces the global list — it is not
    // unioned with it — so `[]` disables the check for that label
    // even when a global list is set. Like the tolerances above, a
    // coverage policy is not key selection, so it never joins the
    // mutual-exclusion checks above.
    const requiredComponents =
      opts.requiredComponentsByLabel?.[label] ?? opts.requiredComponents;
    // Per-label `alg` fallback strategy: a label in the map is
    // verified with its own strategy; every other label falls back
    // to the global `algFallback` (unset means the legacy default).
    // Nullish fallback (not `||`) matters here: a mapped `false`
    // must keep that label strict even when the global strategy is
    // `"infer"`. Like the policies above, a strategy is not key
    // selection, so it never joins the mutual-exclusion checks.
    const algFallback =
      opts.algFallbackByLabel?.[label] ?? opts.algFallback;
    // Per-label algorithm whitelist: a label in the map is checked
    // against its own list; every other label falls back to the
    // global `allowedAlgs` (unset means no whitelist check for it).
    // A mapped list replaces the global list — it is not unioned
    // with it. Like the policies above, a whitelist is not key
    // selection, so it never joins the mutual-exclusion checks.
    const allowedAlgs =
      opts.allowedAlgsByLabel?.[label] ?? opts.allowedAlgs;
    // Per-label freshness-existence requirements: a label in the map
    // is checked against its own flag; every other label falls back
    // to the global flag (unset means no existence check for it).
    // Like the window above, a requirement is not key selection, so
    // it never joins the mutual-exclusion checks.
    const requireCreated =
      opts.requireCreatedByLabel?.[label] ?? opts.requireCreated;
    const requireExpires =
      opts.requireExpiresByLabel?.[label] ?? opts.requireExpires;
    // Per-label nonce-existence requirement: a label in the map
    // is checked against its own flag; every other label falls back
    // to the global flag (unset means no existence check for it).
    // Like the freshness requirements above, a requirement is not
    // key selection, so it never joins the mutual-exclusion checks.
    const requireNonce =
      opts.requireNonceByLabel?.[label] ?? opts.requireNonce;
    // Per-label tag-existence requirement: a label in the map is
    // checked against its own flag; every other label falls back to
    // the global flag (unset means no existence check for it). Like
    // the nonce requirement above, a requirement is not key
    // selection, so it never joins the mutual-exclusion checks.
    const requireTag =
      opts.requireTagByLabel?.[label] ?? opts.requireTag;
    // Per-label content-digest requirement: a label in the map
    // is checked against its own flag; every other label falls back
    // to the global flag (unset means no check for it). Like the
    // tag requirement above, a requirement is not key selection,
    // so it never joins the mutual-exclusion checks.
    const requireContentDigest =
      opts.requireContentDigestByLabel?.[label] ?? opts.requireContentDigest;
    // Per-label empty-coverage escape hatch: a label in the map is
    // checked against its own flag; every other label falls back to
    // the global flag (unset means the empty list is rejected for
    // it). Nullish fallback matters here: a mapped `false` must
    // keep that label strict even when the global escape hatch is
    // open. Like the requirements above, an escape hatch is not key
    // selection, so it never joins the mutual-exclusion checks.
    const allowEmptyCoveredComponents =
      opts.allowEmptyCoveredComponentsByLabel?.[label] ??
      opts.allowEmptyCoveredComponents;
    // Per-label nonce replay store: a label in the map is checked
    // against its own store; every other label falls back to the
    // global `replayCache` (unset means no replay check for it).
    // This must be passed explicitly — spreading `opts` alone would
    // carry the global store for every label, since `verifyRequest`
    // knows nothing about the per-label map. Nullish fallback
    // matters only for absent entries; a mapped store is always an
    // object, never a falsy override to be skipped.
    const replayCache =
      opts.replayCacheByLabel?.[label] ?? opts.replayCache;
    // Per-label `;sf` type registry: a label in the map is verified
    // with its own registry; every other label falls back to the
    // global `structuredFieldTypes` (unset means the trial order for
    // it). A mapped registry replaces the global one — it is not
    // merged with it — so this must be passed explicitly: spreading
    // `opts` alone would carry the global registry for every label.
    const structuredFieldTypes =
      opts.structuredFieldTypesByLabel?.[label] ?? opts.structuredFieldTypes;
    return verifyRequest(req, {
      ...verifyOptionsBase,
      label,
      ...(key !== undefined ? { key } : {}),
      ...(keyResolver !== undefined ? { keyResolver } : {}),
      ...(expectedKeyId !== undefined ? { expectedKeyId } : {}),
      ...(expectedTag !== undefined ? { expectedTag } : {}),
      ...(expectedSignatureAgent !== undefined ? { expectedSignatureAgent } : {}),
      ...(candidateKeys !== undefined ? { candidateKeys } : {}),
      ...(maxSignatureAgeSec !== undefined ? { maxSignatureAgeSec } : {}),
      ...(maxSignatureInputLength !== undefined ? { maxSignatureInputLength } : {}),
      ...(maxSignatureLength !== undefined ? { maxSignatureLength } : {}),
      ...(clockSkewToleranceSec !== undefined ? { clockSkewToleranceSec } : {}),
      ...(expiredToleranceSec !== undefined ? { expiredToleranceSec } : {}),
      ...(requiredComponents !== undefined ? { requiredComponents } : {}),
      ...(algFallback !== undefined ? { algFallback } : {}),
      ...(allowedAlgs !== undefined ? { allowedAlgs } : {}),
      ...(requireCreated !== undefined ? { requireCreated } : {}),
      ...(requireExpires !== undefined ? { requireExpires } : {}),
      ...(requireNonce !== undefined ? { requireNonce } : {}),
      ...(requireTag !== undefined ? { requireTag } : {}),
      ...(requireContentDigest !== undefined ? { requireContentDigest } : {}),
      ...(allowEmptyCoveredComponents !== undefined ? { allowEmptyCoveredComponents } : {}),
      ...(replayCache !== undefined ? { replayCache } : {}),
      ...(structuredFieldTypes !== undefined ? { structuredFieldTypes } : {}),
    });
  });
  // Required-label fail-closed: every required label that never
  // appeared on the wire is appended as a synthetic failure, in
  // `requiredLabels` order after the wire-order results. A stripped
  // co-signature is a policy failure, not a silent absence.
  const required = opts.requiredLabels ?? [];
  if (required.length === 0) return results;
  const present = new Set(labels);
  for (const label of required) {
    if (!present.has(label))
      results.push({
        ok: false,
        code: "MISSING_REQUIRED_LABEL",
        reason: `required signature label "${label}" is missing from the signature-input header`,
        label,
      });
  }
  return results;
}

/**
 * Throwing variant of `verifyAllLabels`, for callers that prefer
 * exception flow over per-label result inspection (e.g. a webhook
 * receiver that rejects the whole request on the first bad
 * signature instead of reporting per-signer outcomes).
 *
 * Calls `verifyAllLabels` and throws a `VerifyError` carrying the
 * first failing label's stable `code` and `label` (plus the wire
 * fields `keyId` / `alg` / `nonce` / `tag` / `created` / `expires`
 * the failure result reported, mirroring `verifyRequestOrThrow`),
 * with the full per-label array attached as `verifyResults` — a
 * detached copy, so a bad gateway signature never hides the
 * merchant signature that verified, and mutating the attached
 * array never affects a later verification. This is the same
 * attachment `verifyAllResponseLabelsOrThrow` makes on the
 * response side: request and response throwing twins agree.
 * When every label verifies, returns the per-label success results
 * (`label` / `keyId` / `alg` / `nonce` / `tag` / `created` /
 * `expires` / `coveredComponents`, same fields
 * `verifyRequestOrThrow` returns on success) in wire order.
 *
 * A request with no `signature-input` header returns `[]` without
 * throwing, exactly as `verifyAllLabels` does — callers that must
 * reject unsigned requests should check the returned length
 * themselves, or pass `requiredLabels` (with required labels set, an
 * unsigned request yields `MISSING_REQUIRED_LABEL` failures and this
 * function throws a `VerifyError` carrying that code). Caller
 * configuration errors (mutually exclusive key options, malformed
 * per-label maps, malformed `requiredLabels`) still throw a plain
 * `Error`, never a `VerifyError`.
 */
export function verifyAllLabelsOrThrow(
  req: RequestLike,
  opts: VerifyAllOptions,
): VerifyResult[] {
  const results = verifyAllLabels(req, opts);
  for (const res of results) {
    if (!res.ok)
      throw new VerifyError(
        res.code ?? "VERIFICATION_ERROR",
        res.reason ?? "verification failed",
        {
          label: res.label,
          keyId: res.keyId,
          alg: res.alg,
          nonce: res.nonce,
          tag: res.tag,
          signatureAgent: res.signatureAgent,
          created: res.created,
          expires: res.expires,
          verifyResults: [...results],
        },
      );
  }
  return results;
}

/**
 * Asynchronous twin of `verifyAllLabels` (backlog #1439): verify
 * every signature label on a request whose keys live behind
 * asynchronous resolvers — one resolver per label via `keyResolvers`,
 * or one global async `keyResolver` as the fallback for unmapped
 * labels.
 *
 * This mirrors `verifyAllLabels` step-for-step — the sync function is
 * left untouched — and delegates each label to `verifyRequestAsync`,
 * so the per-label assembly (the `VerifyOptions` keys that travel in,
 * the per-label maps that override the globals, the mutual-exclusion
 * throws) is the same shape as the sync delegation, with the async
 * resolver types in the resolver slots. The top-level gates are the
 * same: `requiredLabels` is validated before the unsigned-request
 * early return, the global header-length bound caps parser work
 * before the header is split into labels, and a required label that
 * never appears on the wire is appended as a synthetic
 * `MISSING_REQUIRED_LABEL` failure in `requiredLabels` order.
 *
 * Never throws on verification failure: returns one `VerifyResult`
 * per label, in wire order. Throws only on caller configuration
 * errors, exactly the sync set (unknown option keys, malformed
 * per-label maps, mutually exclusive key options on a label, a
 * malformed `requiredLabels`). A request with no `signature-input`
 * header returns `[]` without throwing, exactly as `verifyAllLabels`
 * does.
 */
export async function verifyAllLabelsAsync(
  req: RequestLike,
  opts: VerifyAllOptionsAsync,
): Promise<VerifyResult[]> {
  assertObjectParam("verifyAllLabelsAsync", "req", req);
  assertObjectParam("verifyAllLabelsAsync", "opts", opts);
  assertNoUnknownOptions(opts, VERIFY_ALL_OPTION_KEYS, "verifyAllLabelsAsync");
  assertExpectedSignatureAgent(opts.expectedSignatureAgent, "verifyAllLabelsAsync");
  assertExpectedSignatureAgentByLabel(opts.expectedSignatureAgentByLabel, "verifyAllLabelsAsync");
  // `requiredLabels` is validated first, before the unsigned-request
  // early return below: a misconfigured policy must throw even for an
  // unsigned request, and an unsigned request with required labels
  // must report synthetic failures instead of `[]`.
  assertRequiredLabels(opts.requiredLabels);
  const sigInput = getHeader(req.headers, "signature-input");
  if (sigInput === undefined) {
    return (opts.requiredLabels ?? []).map((label) => ({
      ok: false,
      code: "MISSING_REQUIRED_LABEL",
      reason: `required signature label "${label}" is missing: request carries no signature-input header`,
      label,
    }));
  }
  assertExpectedKeyIds(opts.expectedKeyIds);
  assertExpectedTags(opts.expectedTags);
  // The map validator only checks that each entry is a function, so
  // the async resolvers pass through this sync-typed check unchanged.
  assertKeyResolvers(
    opts.keyResolvers as unknown as
      | Record<string, (keyId: string) => KeyObject | undefined>
      | undefined,
  );
  // Shape-only here: the resolver-identity half of the fallback rule
  // is per label (a label's own resolver may differ from the global
  // one), so it is enforced inside each per-label `verifyRequestAsync`
  // call below — a misconfigured label throws there, like the other
  // per-label key-source conflicts.
  assertSingleKeyFallbackStore(opts.singleKeyFallback, "verifyAllLabelsAsync");
  assertCandidateKeysByLabel(opts.candidateKeysByLabel);
  assertMaxSignatureAgeSecByLabel(opts.maxSignatureAgeSecByLabel);
  assertHeaderLengthLimitByLabel("maxSignatureInputLengthByLabel", opts.maxSignatureInputLengthByLabel);
  assertHeaderLengthLimitByLabel("maxSignatureLengthByLabel", opts.maxSignatureLengthByLabel);
  assertClockSkewToleranceSecByLabel(opts.clockSkewToleranceSecByLabel);
  assertExpiredToleranceSecByLabel(opts.expiredToleranceSecByLabel);
  assertRequiredComponentsByLabel(opts.requiredComponentsByLabel);
  assertAlgFallbackByLabel(opts.algFallbackByLabel);
  assertAllowedAlgsByLabel(opts.allowedAlgsByLabel);
  assertRequireFlagByLabel("requireCreatedByLabel", opts.requireCreatedByLabel);
  assertRequireFlagByLabel("requireExpiresByLabel", opts.requireExpiresByLabel);
  assertRequireFlagByLabel("requireNonceByLabel", opts.requireNonceByLabel);
  assertRequireFlagByLabel("requireTagByLabel", opts.requireTagByLabel);
  assertRequireFlagByLabel("requireContentDigestByLabel", opts.requireContentDigestByLabel);
  assertRequireFlagByLabel("allowEmptyCoveredComponentsByLabel", opts.allowEmptyCoveredComponentsByLabel);
  assertReplayCacheByLabel(opts.replayCacheByLabel);
  assertStructuredFieldTypes(opts.structuredFieldTypes, "verifyAllLabelsAsync");
  assertStructuredFieldTypesByLabel(opts.structuredFieldTypesByLabel);
  // Header length limits (fail-closed, before the header is split into
  // labels): the global/default bound caps parser work here; a tighter
  // per-label limit is then enforced per label inside `verifyRequestAsync`.
  // A missing `signature` header is not a gate failure — each label
  // reports it as MISSING_SIGNATURE from its own `verifyRequestAsync`.
  const sigField = getHeader(req.headers, "signature");
  const tooLarge = checkSignatureHeaderLengths(sigInput, sigField, opts, "", "verifyAllLabelsAsync");
  if (tooLarge !== undefined) return [tooLarge];
  let labels: string[];
  try {
    labels = listSignatureLabels(sigInput);
  } catch (e) {
    return [
      {
        ok: false,
        code: "MALFORMED_SIGNATURE_INPUT",
        reason: `bad signature-input: ${(e as Error).message}`,
        label: "",
      },
    ];
  }
  const results: VerifyResult[] = [];
  for (const label of labels) {
    // Per-label delegation base: only the `VerifyOptions` keys
    // travel into `verifyRequestAsync` — the per-label maps (`keys`,
    // `keyResolvers`, `*ByLabel`, `requiredLabels`) are consumed
    // here, never by the single-label entry point, which rejects
    // unknown keys fail-closed (backlog #1251). Picking by the
    // allowlist keeps the delegation honest if `VerifyOptions`
    // grows a field: the scan in `verifyRequestAsync` would catch a key
    // this list forgot.
    const verifyOptionsBase: VerifyOptionsAsync = {};
    for (const key of VERIFY_OPTION_KEYS) {
      if (key === "label") continue;
      const value = (opts as VerifyAllOptionsAsync)[key as keyof VerifyAllOptionsAsync];
      if (value !== undefined)
        (verifyOptionsBase as Record<string, unknown>)[key] = value;
    }
    const key = opts.keys?.[label] ?? opts.key;
    // Per-label resolver: the label's dedicated resolver wins; any
    // other label falls back to the global `keyResolver`.
    const keyResolver = opts.keyResolvers?.[label] ?? opts.keyResolver;
    if (key !== undefined && keyResolver !== undefined)
      throw new Error(
        "verifyAllLabelsAsync: `keys`/`key` is mutually exclusive with `keyResolver`/`keyResolvers` — pass one or the other",
      );
    // Per-label rotation candidates: the label's dedicated list wins;
    // any other label falls back to the global `candidateKeys`. Like
    // the global option, exactly one of key / resolver / candidates may
    // be in play per label.
    const candidateKeys =
      opts.candidateKeysByLabel?.[label] ?? opts.candidateKeys;
    if (
      candidateKeys !== undefined &&
      (key !== undefined || keyResolver !== undefined)
    )
      throw new Error(
        "verifyAllLabelsAsync: `candidateKeysByLabel`/`candidateKeys` is mutually exclusive with `keys`/`key` and `keyResolver`/`keyResolvers` — pass one or the other",
      );
    // Per-label keyid pinning: a label pinned in `expectedKeyIds` is
    // checked against its own expectation; every other label falls back
    // to the global `expectedKeyId` (unset means no pinning for it).
    const expectedKeyId = opts.expectedKeyIds?.[label] ?? opts.expectedKeyId;
    // Per-label tag pinning: a label pinned in `expectedTags` is checked
    // against its own application protocol; every other label falls back
    // to the global `expectedTag` (unset means no pinning for it).
    const expectedTag = opts.expectedTags?.[label] ?? opts.expectedTag;
    // Per-label agent pinning: a label pinned in
    // `expectedSignatureAgentByLabel` is checked against its own
    // agent directory; every other label falls back to the global
    // `expectedSignatureAgent` (unset means no pinning for it).
    const expectedSignatureAgent =
      opts.expectedSignatureAgentByLabel?.[label] ??
      opts.expectedSignatureAgent;
    // Per-label freshness window: a label pinned in
    // `maxSignatureAgeSecByLabel` is checked against its own window;
    // every other label falls back to the global `maxSignatureAgeSec`
    // (unset means no age check for it). A window is not key selection,
    // so it never joins the mutual-exclusion checks above.
    const maxSignatureAgeSec =
      opts.maxSignatureAgeSecByLabel?.[label] ?? opts.maxSignatureAgeSec;
    // Per-label header length limits: a label in the map is checked
    // against its own limit; every other label falls back to the
    // global limit (default 65,536). The pre-parse gate above already
    // bounded parser work by the global value, so a tighter limit
    // here only ever rejects a label that parsed cleanly — it never
    // lets a header past the parser that the global bound would
    // have stopped.
    const maxSignatureInputLength =
      opts.maxSignatureInputLengthByLabel?.[label] ??
      opts.maxSignatureInputLength;
    const maxSignatureLength =
      opts.maxSignatureLengthByLabel?.[label] ?? opts.maxSignatureLength;
    // Per-label clock-skew tolerance: a label pinned in
    // `clockSkewToleranceSecByLabel` is checked against its own
    // tolerance; every other label falls back to the global
    // `clockSkewToleranceSec` (default 60 in `verifyRequestAsync`). Like
    // the window above, a tolerance is not key selection, so it
    // never joins the mutual-exclusion checks above.
    const clockSkewToleranceSec =
      opts.clockSkewToleranceSecByLabel?.[label] ??
      opts.clockSkewToleranceSec;
    // Per-label expiry tolerance: a label pinned in
    // `expiredToleranceSecByLabel` is checked against its own grace
    // period; every other label falls back to the global
    // `expiredToleranceSec` (default 0 in `verifyRequestAsync`). Like the
    // tolerances above, it is not key selection, so it never joins
    // the mutual-exclusion checks above.
    const expiredToleranceSec =
      opts.expiredToleranceSecByLabel?.[label] ?? opts.expiredToleranceSec;
    // Per-label component-coverage policy: a label in the map is
    // checked against its own list; every other label falls back to
    // the global `requiredComponents` (unset means no coverage check
    // for it). A mapped list replaces the global list — it is not
    // unioned with it — so `[]` disables the check for that label
    // even when a global list is set. Like the tolerances above, a
    // coverage policy is not key selection, so it never joins the
    // mutual-exclusion checks above.
    const requiredComponents =
      opts.requiredComponentsByLabel?.[label] ?? opts.requiredComponents;
    // Per-label `alg` fallback strategy: a label in the map is
    // verified with its own strategy; every other label falls back
    // to the global `algFallback` (unset means the legacy default).
    // Nullish fallback (not `||`) matters here: a mapped `false`
    // must keep that label strict even when the global strategy is
    // `"infer"`. Like the policies above, a strategy is not key
    // selection, so it never joins the mutual-exclusion checks.
    const algFallback =
      opts.algFallbackByLabel?.[label] ?? opts.algFallback;
    // Per-label algorithm whitelist: a label in the map is checked
    // against its own list; every other label falls back to the
    // global `allowedAlgs` (unset means no whitelist check for it).
    // A mapped list replaces the global list for that label — it is
    // not unioned with it. Like the policies above, a whitelist is
    // not key selection, so it never joins the mutual-exclusion
    // checks.
    const allowedAlgs =
      opts.allowedAlgsByLabel?.[label] ?? opts.allowedAlgs;
    // Per-label freshness-existence requirements: a label in the map
    // is checked against its own flag; every other label falls back
    // to the global flag (unset means no existence check for it).
    // Like the window above, a requirement is not key selection, so
    // it never joins the mutual-exclusion checks.
    const requireCreated =
      opts.requireCreatedByLabel?.[label] ?? opts.requireCreated;
    const requireExpires =
      opts.requireExpiresByLabel?.[label] ?? opts.requireExpires;
    // Per-label nonce-existence requirement: a label in the map is
    // checked against its own flag; every other label falls back to
    // the global flag (unset means no existence check for it).
    // Like the freshness requirements above, a requirement is not
    // key selection, so it never joins the mutual-exclusion checks.
    const requireNonce =
      opts.requireNonceByLabel?.[label] ?? opts.requireNonce;
    // Per-label tag-existence requirement: a label in the map is
    // checked against its own flag; every other label falls back to
    // the global flag (unset means no existence check for it). Like
    // the nonce requirement above, a requirement is not key
    // selection, so it never joins the mutual-exclusion checks.
    const requireTag =
      opts.requireTagByLabel?.[label] ?? opts.requireTag;
    // Per-label content-digest requirement: a label in the map
    // is checked against its own flag; every other label falls back
    // to the global flag (unset means no check for it). Like the
    // tag requirement above, a requirement is not key selection,
    // so it never joins the mutual-exclusion checks.
    const requireContentDigest =
      opts.requireContentDigestByLabel?.[label] ?? opts.requireContentDigest;
    // Per-label empty-coverage escape hatch: a label in the map is
    // checked against its own flag; every other label falls back to
    // the global flag (unset means the empty list is rejected for
    // it). Nullish fallback matters here: a mapped `false` must
    // keep that label strict even when the global escape hatch is
    // open. Like the requirements above, an escape hatch is not key
    // selection, so it never joins the mutual-exclusion checks.
    const allowEmptyCoveredComponents =
      opts.allowEmptyCoveredComponentsByLabel?.[label] ??
      opts.allowEmptyCoveredComponents;
    // Per-label nonce replay store: a label in the map is checked
    // against its own store; every other label falls back to the
    // global `replayCache` (unset means no replay check for it).
    // This must be passed explicitly — spreading `opts` alone would
    // carry the global store for every label, since `verifyRequestAsync`
    // knows nothing about the per-label map. Nullish fallback
    // matters only for absent entries; a mapped store is always an
    // object, never a falsy override to be skipped.
    const replayCache =
      opts.replayCacheByLabel?.[label] ?? opts.replayCache;
    // Per-label `;sf` type registry: a label in the map is verified
    // with its own registry; every other label falls back to the
    // global `structuredFieldTypes` (unset means the trial order for
    // it). A mapped registry replaces the global one — it is not
    // merged with it — so this must be passed explicitly: spreading
    // `opts` alone would carry the global registry for every label.
    const structuredFieldTypes =
      opts.structuredFieldTypesByLabel?.[label] ?? opts.structuredFieldTypes;
    results.push(await verifyRequestAsync(req, {
      ...verifyOptionsBase,
      label,
      ...(key !== undefined ? { key } : {}),
      ...(keyResolver !== undefined ? { keyResolver } : {}),
      ...(expectedKeyId !== undefined ? { expectedKeyId } : {}),
      ...(expectedTag !== undefined ? { expectedTag } : {}),
      ...(expectedSignatureAgent !== undefined ? { expectedSignatureAgent } : {}),
      ...(candidateKeys !== undefined ? { candidateKeys } : {}),
      ...(maxSignatureAgeSec !== undefined ? { maxSignatureAgeSec } : {}),
      ...(maxSignatureInputLength !== undefined ? { maxSignatureInputLength } : {}),
      ...(maxSignatureLength !== undefined ? { maxSignatureLength } : {}),
      ...(clockSkewToleranceSec !== undefined ? { clockSkewToleranceSec } : {}),
      ...(expiredToleranceSec !== undefined ? { expiredToleranceSec } : {}),
      ...(requiredComponents !== undefined ? { requiredComponents } : {}),
      ...(algFallback !== undefined ? { algFallback } : {}),
      ...(allowedAlgs !== undefined ? { allowedAlgs } : {}),
      ...(requireCreated !== undefined ? { requireCreated } : {}),
      ...(requireExpires !== undefined ? { requireExpires } : {}),
      ...(requireNonce !== undefined ? { requireNonce } : {}),
      ...(requireTag !== undefined ? { requireTag } : {}),
      ...(requireContentDigest !== undefined ? { requireContentDigest } : {}),
      ...(allowEmptyCoveredComponents !== undefined ? { allowEmptyCoveredComponents } : {}),
      ...(replayCache !== undefined ? { replayCache } : {}),
      ...(structuredFieldTypes !== undefined ? { structuredFieldTypes } : {}),
    }));
  }
  // Required-label fail-closed: every required label that never
  // appeared on the wire is appended as a synthetic failure, in
  // `requiredLabels` order after the wire-order results. A stripped
  // co-signature is a policy failure, not a silent absence.
  const required = opts.requiredLabels ?? [];
  if (required.length === 0) return results;
  const present = new Set(labels);
  for (const label of required) {
    if (!present.has(label))
      results.push({
        ok: false,
        code: "MISSING_REQUIRED_LABEL",
        reason: `required signature label "${label}" is missing from the signature-input header`,
        label,
      });
  }
  return results;
}

/**
 * Throwing variant of `verifyAllLabelsAsync`, for callers that
 * prefer exception flow over per-label result inspection (e.g. a
 * settlement webhook receiver that rejects the whole request on the
 * first bad co-signature instead of reporting per-signer outcomes).
 *
 * Awaits `verifyAllLabelsAsync` and throws a `VerifyError`
 * carrying the first failing label's stable `code` and `label` (plus
 * the wire fields `keyId` / `alg` / `nonce` / `tag` / `created` /
 * `expires` the failure result reported, mirroring
 * `verifyRequestOrThrowAsync`), with the full per-label array
 * attached as `verifyResults` — a detached copy, so a bad gateway
 * signature never hides the merchant signature that verified, and
 * mutating the attached array never affects a later verification.
 * When every label verifies, returns the per-label success results
 * in wire order.
 *
 * A request with no `signature-input` header returns `[]` without
 * throwing, exactly as `verifyAllLabelsAsync` does — callers that
 * must reject unsigned requests should check the returned length
 * themselves, or pass `requiredLabels` (with required labels set, an
 * unsigned request yields `MISSING_REQUIRED_LABEL` failures and this
 * function throws a `VerifyError` carrying that code). Caller
 * configuration errors (mutually exclusive key options, malformed
 * per-label maps, malformed `requiredLabels`) still throw a plain
 * `Error`, never a `VerifyError`.
 */
export async function verifyAllLabelsOrThrowAsync(
  req: RequestLike,
  opts: VerifyAllOptionsAsync,
): Promise<VerifyResult[]> {
  const results = await verifyAllLabelsAsync(req, opts);
  for (const result of results) {
    if (!result.ok)
      throw new VerifyError(
        result.code ?? "VERIFICATION_ERROR",
        result.reason ?? "verification failed",
        {
          label: result.label,
          keyId: result.keyId,
          alg: result.alg,
          nonce: result.nonce,
          tag: result.tag,
          signatureAgent: result.signatureAgent,
          created: result.created,
          expires: result.expires,
          verifyResults: [...results],
        },
      );
  }
  return results;
}
