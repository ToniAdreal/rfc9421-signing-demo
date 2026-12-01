import { createHmac, timingSafeEqual } from "node:crypto";
import { assertObjectParam } from "./components.js";

/**
 * In-memory nonce replay cache (zero dependencies).
 *
 * Optional defense-in-depth against RFC 9421 signature replay attacks: pair
 * it with the `nonce` signature-input parameter (see `signRequest`). The
 * freshness window (`created`/`expires`) bounds the acceptance window; this
 * cache additionally detects a signature whose *valid* nonce has already been
 * seen inside the window.
 *
 * Honest scope: this is a single-process, in-memory helper. It is not
 * shared between verifier instances. A single process *can* carry its
 * tracked nonces across its own restart: `exportSnapshot()` before
 * shutdown and `ReplayCache.restore()` at startup (see
 * {@link ReplayCacheSnapshot}) — but that covers only the process that
 * saved the snapshot, never a fleet. The `NonceStore` interface below
 * makes the store pluggable — `ReplayCache` is the built-in in-memory
 * implementation; a deployment with multiple verifier processes should
 * implement `NonceStore` over shared storage (e.g. Redis) for real
 * replay protection — see SECURITY.md.
 *
 * The unsigned snapshot is trusted configuration only: anyone who can
 * rewrite the persisted snapshot can delete tracked nonces and reopen
 * the replay window. For an integrity-protected form, use the signed
 * envelope instead (see {@link ReplayCacheSignedSnapshotEnvelope} and
 * `ReplayCache.exportSignedSnapshot()` /
 * `ReplayCache.restoreSignedSnapshot()`): the unsigned snapshot stays
 * unsigned, the envelope is the opt-in that catches a rewrite.
 */

/**
 * Pluggable nonce store for replay detection (zero dependencies).
 *
 * `check` has the same check-and-record contract as `ReplayCache.check`:
 * returns `true` when the nonce was already seen within the tracking
 * window (i.e. this is a replay); otherwise records the nonce and returns
 * `false`. `verifyRequest` invokes it synchronously with the nonce and the
 * verification time (unix seconds), so an implementation that needs an
 * async backend (e.g. a Redis client) cannot be awaited inside `check`:
 * do the async check-and-record in the caller's own layer instead
 * (see SECURITY.md for the pattern).
 *
 * `ReplayCache` is the built-in in-memory implementation of this
 * interface. Implementations must never report a replay for a nonce they
 * have never recorded — verification fails closed only on
 * explicitly-seen nonces — and should reject empty or non-string nonces
 * the way `ReplayCache.check` does.
 */
export interface NonceStore {
  /**
   * Check-and-record one nonce, scoped by the signer's `keyid`
   * (backlog #1412): `verifyRequest` passes the signature's wire
   * `keyid` as `scope` ("" when the signature carries none), so two
   * signers sharing one cache no longer collide on the same nonce
   * string — a tenant's nonce cannot be planted or consumed by
   * another tenant's signature. The scope is part of the key:
   * `check(nonce, now, "a")` and `check(nonce, now, "b")` are
   * independent entries, and the default scope "" keeps keyid-less
   * signatures on the old shared-nonce behavior.
   *
   * A custom store MUST incorporate `scope` into its own key the
   * same way `ReplayCache` does: a store that ignores the third
   * argument silently keeps the old bare-nonce behavior — every
   * keyid sharing that store collides again, including the
   * cross-tenant pollution this scoping exists to prevent. The
   * parameter is optional so existing implementations keep
   * compiling, but ignoring it is a correctness gap, not a
   * compatible default.
   */
  check(nonce: string, now?: number, scope?: string): boolean;
}

/** Options for {@link ReplayCache} and its restore entry points.
 * `opts` itself must be an object: `null`, a string, or a number is
 * rejected with `ReplayCache: opts must be an object` before any
 * field is read (backlog #1349) — the `= {}` default only covers
 * `undefined`. */
export interface ReplayCacheOptions {
  /**
   * Maximum number of nonces tracked. When exceeded, the least recently
   * seen nonce is evicted (LRU). Defaults to 10_000. Must be >= 1.
   */
  maxEntries?: number;
  /**
   * Seconds a seen nonce stays tracked. A nonce older than this is treated
   * as unseen (and its slot is reclaimed). Defaults to 3600. Must be > 0.
   */
  ttlSec?: number;
  /**
   * Clock source (unix seconds). Defaults to the wall clock. Inject a fake
   * clock for deterministic tests. The clock must return a finite number
   * of seconds since the epoch: a clock returning `NaN`/`Infinity` (or a
   * non-number) fails every clock read with a configuration `Error`
   * (backlog #1288) instead of silently treating every nonce as expired
   * (`t - prev < ttlSec` is always false for a `NaN` reading, which
   * would reopen the replay window for nonces already seen).
   */
  now?: () => number;
}

/**
 * Observability snapshot of a {@link ReplayCache}.
 *
 * - `size`: live (unexpired) entries tracked, computed against the cache's
 *   injected clock — same reading as the `size` getter.
 * - `hits`: `check` calls where the nonce was already seen within the TTL
 *   (i.e. replays).
 * - `misses`: `check` calls where the nonce was unseen and got recorded
 *   (including a nonce whose previous record had expired — expiry means
 *   "unseen").
 * - `evictions`: entries dropped by `prune` to make room — both
 *   expired-entry reclamation and LRU eviction count. The delete+re-record
 *   of an expired nonce inside `check` is part of the miss path and is
 *   *not* an eviction.
 *
 * Counters reset to zero on `clear()`.
 */
export interface ReplayCacheStats {
  size: number;
  hits: number;
  misses: number;
  evictions: number;
}

/**
 * Serializable snapshot of a {@link ReplayCache}, produced by
 * `exportSnapshot()` and consumed by `ReplayCache.restore()`.
 *
 * - `v`: snapshot format version. `2` is current (backlog #1412):
 *   entries are `[keyId, nonce, seenAt]` triples, so a restored
 *   cache keeps nonces scoped by signer instead of collapsing
 *   two tenants' same nonce into one entry. `restore` still
 *   accepts `v: 1` snapshots — entries `[nonce, seenAt]` pairs —
 *   and migrates them to the empty scope (""), the behavior
 *   keyid-less signatures had before scoping; any other version
 *   (including a missing `v`) is rejected instead of guessing.
 *   A `v: 2` snapshot cannot be read by a version of this library
 *   that only knows `v: 1` — upgrade both sides of a persisted
 *   snapshot together.
 * - `entries`: `[keyId, nonce, seenAt]` triples in LRU order (least
 *   recently seen first). `keyId` is the wire `keyid` scope the
 *   nonce was recorded under ("" for a keyid-less signature);
 *   `seenAt` is a unix-seconds timestamp in the same unit
 *   as `ReplayCacheOptions.now` / the `now` argument of `check` — the
 *   original first-seen time, *not* the export time, so a restored
 *   nonce keeps counting down its original TTL instead of getting a
 *   fresh window. Only entries still live at export time are included.
 *
 * The observability counters (`hits`/`misses`/`evictions`) are *not*
 * part of the snapshot: a restored cache starts them at zero.
 *
 * The snapshot is plain JSON data (`JSON.stringify` it to persist it),
 * but it is **not signed and not integrity-protected**: anyone who can
 * rewrite the persisted snapshot can delete tracked nonces and reopen
 * the replay window for them. Treat it as trusted configuration —
 * store and transport it only where you would store the verifier's own
 * trust decision — and for an integrity-protected form, use the signed
 * envelope instead (see {@link ReplayCacheSignedSnapshotEnvelope} and
 * `ReplayCache.exportSignedSnapshot()` /
 * `ReplayCache.restoreSignedSnapshot()`): the unsigned snapshot stays
 * unsigned, the envelope is the opt-in that catches a rewrite.
 *
 * A snapshot covers a single process across its own restart only:
 * two processes restoring the same snapshot afterwards diverge, and
 * nonces recorded by one are invisible to the other. Multi-instance
 * deployments still need shared storage behind the `NonceStore`
 * interface.
 */
export interface ReplayCacheSnapshot {
  v: 2;
  entries: Array<[keyId: string, nonce: string, seenAt: number]>;
}

/**
 * Integrity-protected form of a {@link ReplayCacheSnapshot}, produced
 * by `ReplayCache.exportSignedSnapshot(secret)` and consumed by
 * `ReplayCache.restoreSignedSnapshot(envelope, secret, opts?)` (see
 * those methods for the exact contract). Same envelope shape as the
 * JWKS signed snapshot (`JwksSignedSnapshotEnvelope`).
 *
 * - `v`: envelope format version. Only `1` exists; restore rejects
 *   any other value (including a missing `v`) instead of guessing.
 * - `snapshot`: the wrapped {@link ReplayCacheSnapshot}, exactly as
 *   `exportSnapshot()` produces it (live nonces only, with their
 *   original first-seen timestamps).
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
 * secret — not confidentiality: the nonces inside are not secrets
 * (they are wire-visible values from signed requests), and the
 * envelope itself is plain JSON. A caller that needs the snapshot
 * kept private must encrypt it separately; this envelope does not.
 */
export interface ReplayCacheSignedSnapshotEnvelope {
  v: 1;
  snapshot: ReplayCacheSnapshot;
  expiresAt?: string;
  mac: string;
}

/**
 * Options for {@link ReplayCache.exportSignedSnapshot} (and the
 * per-label {@link exportSignedSnapshotsByLabel}), backlog #1104:
 * an optional expiry for the envelope. Exactly one of `expiresAt` /
 * `maxAgeMs` may be set; `now` is only used with `maxAgeMs`. The
 * resolved timestamp is written into the envelope and covered by
 * its MAC, so it cannot be extended without the secret. An envelope
 * exported with neither option never expires.
 */
export interface ReplayCacheSignedSnapshotExportOptions {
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
 * Options for {@link ReplayCache.restoreSignedSnapshotsByLabel}:
 * the {@link ReplayCacheOptions} of every restored cache, plus an
 * optional expected label set.
 *
 * - `expectedLabels`: when provided, the envelope map must contain
 *   exactly these labels. An unknown/extra label, or a missing
 *   expected label, fails the whole restore. This is the label
 *   binding the per-label MAC cannot provide on its own: the MAC
 *   covers a label's snapshot, not the label name, so without an
 *   expected set a persisted file could gain a copied envelope
 *   under a label the deployment never had (the copied MAC still
 *   verifies). When omitted, any label set is accepted — each label
 *   is still individually MAC-verified, so a forged label cannot be
 *   smuggled in without the secret.
 */
export interface ReplayCacheSignedSnapshotsByLabelOptions
  extends ReplayCacheOptions {
  expectedLabels?: readonly string[];
}

/**
 * Export the signed snapshot envelope of every cache in `caches`,
 * keyed by the same labels (`VerifyAllOptions.replayCacheByLabel`
 * shape): `{ [label]: ReplayCacheSignedSnapshotEnvelope }`. A
 * multi-signature deployment persists one envelope per label and
 * restores them together with
 * {@link ReplayCache.restoreSignedSnapshotsByLabel} — a rewritten
 * entry in any label's persisted snapshot is caught at restore
 * instead of silently reopening that label's replay window.
 *
 * The input is caller configuration and is validated strictly: a
 * non-object map, an empty label, or a value that is not a
 * `ReplayCache` throws a configuration `Error` before any envelope
 * is produced. The secret is validated the same way as
 * {@link ReplayCache.exportSignedSnapshot} (non-empty string or
 * `Buffer`). An empty map exports to an empty map. `opts` optionally
 * bounds every envelope's life (see
 * {@link ReplayCacheSignedSnapshotExportOptions}): one `expiresAt` /
 * `maxAgeMs` applies to all labels.
 */
export function exportSignedSnapshotsByLabel(
  caches: Record<string, ReplayCache>,
  secret: string | Buffer,
  opts?: ReplayCacheSignedSnapshotExportOptions,
): Record<string, ReplayCacheSignedSnapshotEnvelope> {
  const secretBytes = signedSnapshotSecretBytes(secret);
  if (
    typeof caches !== "object" ||
    caches === null ||
    Array.isArray(caches)
  )
    throw new Error(
      "ReplayCache: signed snapshot export expects a label -> ReplayCache object",
    );
  const envelopes: Record<string, ReplayCacheSignedSnapshotEnvelope> = {};
  for (const label of Object.keys(caches)) {
    if (label === "")
      throw new Error(
        "ReplayCache: signed snapshot label must be a non-empty string",
      );
    const cache = caches[label];
    if (!(cache instanceof ReplayCache))
      throw new Error(
        `ReplayCache: signed snapshot export: caches["${label}"] must be a ReplayCache`,
      );
    envelopes[label] = cache.exportSignedSnapshot(secretBytes, opts);
  }
  return envelopes;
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
 * `ReplayCacheSignedSnapshotExportOptions` (backlog #1104):
 * `expiresAt` must already be a canonical ISO-8601 UTC string,
 * `maxAgeMs` must be a positive finite number and is resolved
 * against `now` (default `Date.now()`), the two are mutually
 * exclusive, and `now` without `maxAgeMs` is a configuration error.
 * Returns `undefined` when the caller set neither (no expiry).
 */
function resolveSignedSnapshotExpiresAt(
  opts: ReplayCacheSignedSnapshotExportOptions | undefined,
): string | undefined {
  if (opts === undefined) return undefined;
  if (typeof opts !== "object" || opts === null || Array.isArray(opts))
    throw new Error(
      "ReplayCache: exportSignedSnapshot options must be an object",
    );
  const { expiresAt, maxAgeMs, now } = opts;
  if (expiresAt !== undefined && maxAgeMs !== undefined)
    throw new Error(
      "ReplayCache: exportSignedSnapshot options must not combine expiresAt and maxAgeMs",
    );
  if (now !== undefined && maxAgeMs === undefined)
    throw new Error(
      "ReplayCache: exportSignedSnapshot option now is only used with maxAgeMs",
    );
  if (
    now !== undefined &&
    (typeof now !== "number" || !Number.isFinite(now))
  )
    throw new Error(
      "ReplayCache: exportSignedSnapshot option now must be a finite number of milliseconds since the epoch",
    );
  if (expiresAt !== undefined) {
    if (!isCanonicalIsoTimestamp(expiresAt))
      throw new Error(
        "ReplayCache: exportSignedSnapshot option expiresAt must be a canonical ISO-8601 UTC timestamp string",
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
        "ReplayCache: exportSignedSnapshot option maxAgeMs must be a positive finite number",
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
 * check from a restore options object's `now` clock function
 * (default the wall clock in seconds — the same convention as
 * `ReplayCacheOptions.now`). A non-function clock, or one that does
 * not return a finite number, fails with a configuration error
 * before any snapshot parsing.
 */
function signedSnapshotRestoreNowSec(
  nowOpt: (() => number) | undefined,
): number {
  if (nowOpt === undefined) return Math.floor(Date.now() / 1000);
  if (typeof nowOpt !== "function")
    throw new Error(
      "ReplayCache: invalid signed snapshot envelope: restore option now must be a function",
    );
  const now = nowOpt();
  if (typeof now !== "number" || !Number.isFinite(now))
    throw new Error(
      "ReplayCache: invalid signed snapshot envelope: restore option now must return a finite number of unix seconds",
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
      `ReplayCache: signed snapshot envelope expired at ${expiresAt}`,
    );
}

/**
 * Canonical JSON for snapshot MACing: object keys sorted
 * recursively (so a JSON round-trip that reorders keys still
 * verifies), array order preserved (reordering entries would change
 * which nonce wins a duplicate, so it must change the MAC), and
 * primitives via `JSON.stringify`. A non-JSON value (notably
 * `undefined`, which `JSON.stringify` would silently drop) throws
 * instead of being silently normalized — a MAC computed over a
 * silently altered document would be worse than no MAC.
 * Same semantics as the JWKS signed snapshot's canonical form.
 */
function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isFinite(value))
      throw new Error(
        "ReplayCache: cannot canonicalize a non-finite number for snapshot signing",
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
    `ReplayCache: cannot canonicalize a non-JSON value of type ${typeof value} for snapshot signing`,
  );
}

/**
 * Validate a signed-snapshot secret and return its bytes. A secret
 * is a non-empty string (UTF-8) or a non-empty `Buffer` — the same
 * input shapes as `keys.secretKey`, but deliberately without that
 * helper's 32-byte floor: this MAC is integrity protection for a
 * list of already wire-visible nonces, and the backlog contract for
 * this helper rejects only an empty secret, so a shorter caller
 * secret is the caller's risk to take (use a long random secret;
 * the envelope never records how long it was). An empty or
 * wrongly typed secret is a caller-configuration error, thrown
 * before any cache state is touched.
 */
function signedSnapshotSecretBytes(secret: unknown): Buffer {
  if (typeof secret === "string") {
    if (secret.length === 0)
      throw new Error(
        "ReplayCache: signed snapshot secret must not be empty",
      );
    return Buffer.from(secret, "utf8");
  }
  if (Buffer.isBuffer(secret)) {
    if (secret.length === 0)
      throw new Error(
        "ReplayCache: signed snapshot secret must not be empty",
      );
    return secret;
  }
  throw new Error(
    `ReplayCache: signed snapshot secret must be a non-empty string or Buffer, got ${typeof secret}`,
  );
}

/** HMAC-SHA256 (hex) over the canonical JSON of a snapshot — or,
 * when `expiresAt` is present, over the canonical JSON of
 * `{ expiresAt, snapshot }`, so the expiry timestamp is inside the
 * MAC coverage and cannot be extended without the secret. Envelopes
 * without `expiresAt` MAC exactly as before, so envelopes exported
 * before this field existed still verify. */
function computeSnapshotMac(
  snapshot: ReplayCacheSnapshot,
  secretBytes: Buffer,
  expiresAt?: string,
): string {
  const macInput =
    expiresAt === undefined ? snapshot : { expiresAt, snapshot };
  return createHmac("sha256", secretBytes)
    .update(canonicalJson(macInput), "utf8")
    .digest("hex");
}

export class ReplayCache implements NonceStore {
  private readonly maxEntries: number;
  private readonly ttlSecValue: number;
  private readonly clock: () => number;
  /** (scope, nonce) -> first-seen-at (unix seconds), as one JSON-encoded
   * composite key (see `scopedKey`). Insertion order = LRU order. */
  private readonly seenAt = new Map<string, number>();
  private hits = 0;
  private misses = 0;
  private evictions = 0;

  constructor(opts: ReplayCacheOptions = {}) {
    // A non-object opts (null, a string, a number, ...) must fail with
    // a named configuration Error, not a bare TypeError from the first
    // property read below — `opts = {}` only covers `undefined`
    // (backlog #1349). The same guard is repeated at the top of the
    // signed-restore entry points, which read `opts` before they
    // reach this constructor.
    assertObjectParam("ReplayCache", "opts", opts);
    const maxEntries = opts.maxEntries ?? 10_000;
    const ttlSec = opts.ttlSec ?? 3600;
    if (!Number.isInteger(maxEntries) || maxEntries < 1)
      throw new Error("ReplayCache: maxEntries must be a positive integer");
    if (!Number.isFinite(ttlSec) || ttlSec <= 0)
      throw new Error("ReplayCache: ttlSec must be a positive finite number");
    this.maxEntries = maxEntries;
    this.ttlSecValue = ttlSec;
    this.clock = opts.now ?? (() => Math.floor(Date.now() / 1000));
  }

  /**
   * Resolve the current time (unix seconds) for one clock read: an
   * explicit `now` argument wins, otherwise the injected clock is read.
   * Either way the value must be a finite number — a `NaN` reading
   * would make every `t - prev < ttlSec` comparison false, so a seen
   * nonce would look expired and the replay check would silently stop
   * working (backlog #1288). A bad value throws a configuration
   * `Error` before any cache state is read or changed, so a failed
   * call leaves no residue (in particular no `NaN`-timestamped entry
   * is ever recorded). The `size` getter, `exportSnapshot()`, and
   * `restore()` read the clock through this same helper.
   */
  private resolveNow(now?: number): number {
    if (now !== undefined) {
      if (typeof now !== "number" || !Number.isFinite(now))
        throw new Error(
          `ReplayCache: now must be a finite number of seconds since the epoch, got ${typeof now === "number" ? String(now) : typeof now}`,
        );
      return now;
    }
    const t = this.clock();
    if (typeof t !== "number" || !Number.isFinite(t))
      throw new Error(
        `ReplayCache: clock must return a finite number of seconds since the epoch, got ${typeof t === "number" ? String(t) : typeof t}`,
      );
    return t;
  }

  /**
   * Combine a scope (`keyid`, "" when the signature carries none)
   * with a nonce into one map key (backlog #1412). The pair is
   * encoded as JSON so no separator game can collide two different
   * pairs: `["a", "b\0c"]` and `["a\0b", "c"]` encode differently,
   * where a naive `scope + "\0" + nonce` join would merge them.
   * `splitScopedKey` reverses it for `exportSnapshot()`.
   */
  private static scopedKey(scope: string, nonce: string): string {
    return JSON.stringify([scope, nonce]);
  }

  private static splitScopedKey(key: string): [string, string] {
    const pair: unknown = JSON.parse(key);
    if (
      !Array.isArray(pair) ||
      pair.length !== 2 ||
      typeof pair[0] !== "string" ||
      typeof pair[1] !== "string"
    )
      throw new Error("ReplayCache: corrupt internal scoped key");
    return [pair[0] as string, pair[1] as string];
  }

  /**
   * Validate a scope argument: it must be a string when provided —
   * a non-string scope must never be recorded under a coerced key,
   * the same rule `check` applies to nonces. The empty string is
   * legal: it is the scope of a keyid-less signature (and the
   * default when the caller omits `scope`), so unscoped callers
   * keep the old single-namespace behavior among themselves.
   */
  private static assertScope(scope: unknown): string {
    if (scope === undefined) return "";
    if (typeof scope !== "string")
      throw new Error("ReplayCache: scope must be a string");
    return scope;
  }

  /**
   * Atomically check-and-record: returns `true` when the nonce was already
   * seen within the TTL (i.e. this is a replay); otherwise records the
   * nonce and returns `false`.
   *
   * The entry is keyed by the (`scope`, `nonce`) pair (backlog #1412):
   * `verifyRequest` passes the signature's wire `keyid` as `scope`
   * ("" when it carries none), so two signers sharing one cache no
   * longer collide on the same nonce string — a tenant's legitimate
   * nonce cannot be consumed by another tenant's signature, and an
   * attacker cannot plant a victim's nonce with their own key. The
   * same nonce under the same scope still replays, exactly as
   * before; a direct caller that omits `scope` gets the "" scope,
   * i.e. the old single-namespace behavior among unscoped callers.
   *
   * Expired entries are treated as unseen and reclaimed. On a replay hit
   * the entry's recency is refreshed but its original first-seen timestamp
   * is kept, so repeated replays cannot extend the tracking window.
   * Accepts an explicit `now` (unix seconds) so callers can share their
   * own clock with the cache; defaults to the injected clock.
   *
   * An empty or non-string nonce throws a configuration `Error`, the
   * same caliber as `has()`/`release()` — a non-string nonce must never
   * be recorded under a coerced key, which would let `check(123)` and
   * `check("123")` disagree about whether the nonce was seen. The
   * `now` argument (and the injected clock it defaults to) must be a
   * finite number of unix seconds: a non-finite reading throws a
   * configuration `Error` before anything is recorded (backlog #1288).
   */
  check(nonce: string, now?: number, scope?: string): boolean {
    if (typeof nonce !== "string")
      throw new Error("ReplayCache: nonce must be a non-empty string");
    if (nonce === "")
      throw new Error("ReplayCache: nonce must be non-empty");
    const key = ReplayCache.scopedKey(
      ReplayCache.assertScope(scope),
      nonce,
    );
    const t = this.resolveNow(now);
    const prev = this.seenAt.get(key);
    if (prev !== undefined) {
      if (t - prev < this.ttlSecValue) {
        // Refresh LRU recency (delete + re-insert moves it to the tail)
        // while keeping the original first-seen timestamp.
        this.seenAt.delete(key);
        this.seenAt.set(key, prev);
        this.hits++;
        return true; // replay
      }
      // Expired: drop and fall through to re-record with a fresh timestamp.
      // This is the miss path (an expired record means "unseen"), not an
      // eviction — the delete is immediately followed by a re-record.
      this.seenAt.delete(key);
    }
    this.prune(t);
    this.seenAt.set(key, t);
    this.misses++;
    return false;
  }

  /**
   * Read-only probe: returns `true` when the nonce was already seen
   * within the TTL, `false` otherwise — without recording anything.
   *
   * Unlike `check()`, this never mutates the cache: an unseen nonce is
   * not recorded (a later `check()` still sees it as first-seen), a
   * seen nonce's LRU recency is not refreshed, expired entries are
   * treated as unseen without triggering reclamation, and the
   * observability counters (`hits`/`misses`/`evictions`) are untouched.
   * Use it for diagnostics — e.g. a gateway pre-checking whether a
   * nonce was already seen — where the probe itself must not change
   * the replay verdict.
   *
   * Accepts an explicit `now` (unix seconds) like `check()`; defaults
   * to the injected clock. The TTL boundary matches `check()`: a nonce
   * seen exactly `ttlSec` ago counts as expired. An empty or
   * non-string nonce throws a configuration `Error`, the same caliber
   * as `check()`. The probe is scoped like `check()`: `has(nonce,
   * now, scope)` only reports the entry recorded under that scope —
   * a nonce seen under another `keyid` does not count.
   *
   * A non-finite `now` (explicit or from the injected clock) throws a
   * configuration `Error` (backlog #1288) — a probe must never report
   * a seen nonce as unseen because the clock read was `NaN`.
   */
  has(nonce: string, now?: number, scope?: string): boolean {
    if (typeof nonce !== "string" || nonce === "")
      throw new Error("ReplayCache: nonce must be a non-empty string");
    const key = ReplayCache.scopedKey(
      ReplayCache.assertScope(scope),
      nonce,
    );
    const t = this.resolveNow(now);
    const prev = this.seenAt.get(key);
    if (prev === undefined) return false;
    return t - prev < this.ttlSecValue;
  }

  /**
   * Release one tracked nonce: returns `true` when the nonce was seen
   * within the TTL and is now forgotten, `false` when it was unseen or
   * already expired (in which case nothing changes — the expired entry
   * is left for the next recording `check()` to reclaim, exactly as a
   * `has()` probe leaves it).
   *
   * The use case is a verified request whose downstream processing
   * failed — e.g. the business write to the database failed after the
   * signature verified — and the caller wants the client to retry the
   * *same* request verbatim instead of minting a fresh nonce. Without
   * this, the retry would be misjudged `NONCE_REPLAY` until the TTL
   * ran out, and the only escape was `clear()`, which reopens the
   * replay window for every in-flight nonce at once.
   *
   * After a successful release the nonce is unseen again: `has()`
   * reports `false` and a later `check()` records it as first-seen.
   * The observability counters are untouched except `stats().size`,
   * which drops by one — a release is neither a hit, a miss, nor an
   * eviction, and it does not reset the counters the way `clear()`
   * does. It does not refresh the LRU recency of the remaining
   * nonces (the released entry no longer exists to be refreshed),
   * and a later `exportSnapshot()` no longer contains it.
   *
   * Safety boundary, and the reason this is an explicit method rather
   * than something the library does on its own: release reopens the
   * replay window for exactly that nonce, so only release a nonce
   * whose request was *never executed* — releasing a nonce after its
   * request ran lets the same signed request run twice. The library
   * never releases anything automatically.
   *
   * Accepts an explicit `now` (unix seconds) like `check()`; defaults
   * to the injected clock. The TTL boundary matches `check()`: a nonce
   * seen exactly `ttlSec` ago counts as expired and is not released.
   * An empty or non-string nonce throws a configuration `Error`, the
   * same caliber as `has()`. A non-finite `now` (explicit or from the
   * injected clock) throws a configuration `Error` (backlog #1288)
   * before anything is released. The release is scoped like
   * `check()`: `release(nonce, now, scope)` forgets only the entry
   * recorded under that scope — another signer's same nonce stays
   * tracked.
   */
  release(nonce: string, now?: number, scope?: string): boolean {
    if (typeof nonce !== "string" || nonce === "")
      throw new Error("ReplayCache: nonce must be a non-empty string");
    const key = ReplayCache.scopedKey(
      ReplayCache.assertScope(scope),
      nonce,
    );
    const t = this.resolveNow(now);
    const prev = this.seenAt.get(key);
    if (prev === undefined) return false;
    if (t - prev >= this.ttlSecValue) return false;
    this.seenAt.delete(key);
    return true;
  }

  /**
   * Number of live (unexpired) entries tracked, computed against the
   * cache's injected clock. If callers pass their own `now` to `check`
   * (as `verifyRequest` does with the verification time), give the cache
   * the same clock via `ReplayCacheOptions.now` for a consistent reading.
   * A clock returning a non-finite value throws a configuration `Error`
   * (backlog #1288) instead of reporting 0 live entries.
   */
  get size(): number {
    const t = this.resolveNow();
    let n = 0;
    for (const at of this.seenAt.values()) if (t - at < this.ttlSecValue) n++;
    return n;
  }

  /**
   * The configured tracking window, in seconds: a seen nonce stays
   * tracked for exactly this long after first sight (backlog #1411).
   * `verifyRequest` reads it to check that a nonce-carrying signature
   * cannot outlive the window that remembers its nonce — a signature
   * whose lifetime exceeds this value is a configuration error, not a
   * verification verdict. Read-only: the TTL is fixed at construction.
   */
  get ttlSec(): number {
    return this.ttlSecValue;
  }

  /** Drop all tracked nonces and reset the observability counters. */
  clear(): void {
    this.seenAt.clear();
    this.hits = 0;
    this.misses = 0;
    this.evictions = 0;
  }

  /**
   * Point-in-time observability snapshot `{ size, hits, misses, evictions }`
   * (see {@link ReplayCacheStats}). The returned object is a fresh copy —
   * mutating it does not affect the cache.
   */
  stats(): ReplayCacheStats {
    return { size: this.size, hits: this.hits, misses: this.misses, evictions: this.evictions };
  }

  /**
   * Export the live tracked nonces as a detached, JSON-serializable
   * {@link ReplayCacheSnapshot}: persist it before a restart and pass
   * it to `ReplayCache.restore()` at startup so the restart does not
   * reopen the replay window for nonces seen inside their TTL.
   *
   * Entries are `[keyId, nonce, seenAt]` triples in LRU order (backlog
   * #1412): the scope travels with the nonce, so a restored cache
   * keeps tenants apart exactly like the live one. Entries already
   * expired against this cache's clock are excluded.
   * The returned object (including every entry triple) is a fresh copy —
   * mutating it does not affect this cache. A clock returning a
   * non-finite value throws a configuration `Error` (backlog #1288)
   * instead of exporting an empty snapshot.
   */
  exportSnapshot(): ReplayCacheSnapshot {
    const t = this.resolveNow();
    const entries: Array<[string, string, number]> = [];
    for (const [key, at] of this.seenAt) {
      if (t - at < this.ttlSecValue) {
        const [scope, nonce] = ReplayCache.splitScopedKey(key);
        entries.push([scope, nonce, at]);
      }
    }
    return { v: 2, entries };
  }

  /**
   * Export the current snapshot wrapped in an HMAC-signed envelope
   * (see {@link ReplayCacheSignedSnapshotEnvelope}): `{ v: 1, snapshot,
   * mac }` where `mac` is HMAC-SHA256 over the canonical JSON of
   * the snapshot under `secret`. Persist the envelope (plain JSON)
   * before a restart and restore it with
   * {@link ReplayCache.restoreSignedSnapshot} — a process that
   * restarts keeps rejecting nonces seen inside their TTL, and anyone
   * who rewrites the persisted entries without the secret is caught
   * at restore instead of silently reopening the replay window.
   *
   * `opts` optionally bounds the envelope's life (see
   * {@link ReplayCacheSignedSnapshotExportOptions}): `expiresAt` (an
   * absolute canonical ISO-8601 UTC timestamp) or `maxAgeMs`
   * (relative to `opts.now`, default `Date.now()`). The timestamp
   * is written into the envelope and covered by the MAC, so it
   * cannot be extended without the secret; an envelope exported
   * with neither option never expires, exactly as before.
   *
   * The secret is never written into the envelope, and the envelope
   * is integrity protection only, not encryption: the nonces inside
   * are wire-visible values, so the envelope itself needs no secrecy,
   * but the secret must be kept where the snapshot writer keeps its
   * other signing-side secrets. An empty secret is a
   * caller-configuration error. The unsigned `exportSnapshot()`
   * path is unchanged: this envelope is opt-in, and a caller that
   * never signs keeps the old trusted-configuration semantics.
   */
  exportSignedSnapshot(
    secret: string | Buffer,
    opts?: ReplayCacheSignedSnapshotExportOptions,
  ): ReplayCacheSignedSnapshotEnvelope {
    const secretBytes = signedSnapshotSecretBytes(secret);
    const snapshot = this.exportSnapshot();
    const expiresAt = resolveSignedSnapshotExpiresAt(opts);
    const mac = computeSnapshotMac(snapshot, secretBytes, expiresAt);
    return expiresAt === undefined
      ? { v: 1, snapshot, mac }
      : { v: 1, snapshot, expiresAt, mac };
  }

  /**
   * Rebuild a cache from a snapshot produced by `exportSnapshot()`
   * (typically after a `JSON.parse` of the persisted form). `opts`
   * configures the *new* cache (`maxEntries`/`ttlSec`/`now`) and is
   * validated exactly like the constructor's.
   *
   * The input is untrusted data and is validated strictly: a non-object
   * snapshot, an unknown top-level field, a `v` other than `1` or `2`,
   * a non-array `entries`, or a malformed entry throws a
   * configuration `Error` — a corrupt snapshot fails loudly at
   * startup rather than silently disabling replay protection.
   * A `v: 2` entry must be a `[keyId, nonce, seenAt]` triple
   * (`keyId` a string, possibly "" for a keyid-less signature;
   * `nonce` a non-empty string; `seenAt` a finite non-negative
   * number). A `v: 1` entry must be the old `[nonce, seenAt]` pair
   * and is migrated to the empty scope (""), so a snapshot written
   * before keyId scoping (backlog #1412) restores with exactly the
   * behavior it had: its nonces block only unscoped (keyid-less)
   * replays, never a keyed signer's same nonce. Mixing versions is
   * impossible by construction — the version is one field for the
   * whole snapshot.
   *
   * Entries already expired against the new cache's clock are dropped.
   * If the surviving entries exceed `maxEntries`, the oldest by
   * `seenAt` are evicted first until the cache fits (ties break by
   * snapshot order, least recently seen first). Duplicate
   * (scope, nonce) pairs collapse to their last occurrence. TTLs keep
   * counting from each entry's original `seenAt` — restoring never
   * extends a nonce's tracking window. Observability counters start at zero: the load-time
   * drops above are not counted as `evictions`.
   *
   * This covers a single process across its own restart only; see
   * {@link ReplayCacheSnapshot} for the multi-instance limit.
   */
  static restore(snapshot: unknown, opts: ReplayCacheOptions = {}): ReplayCache {
    const fail = (detail: string): never => {
      throw new Error(`ReplayCache: invalid snapshot: ${detail}`);
    };
    if (typeof snapshot !== "object" || snapshot === null || Array.isArray(snapshot))
      fail("expected an object of the form { v: 1 | 2, entries: [...] }");
    const record = snapshot as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      if (key !== "v" && key !== "entries") fail(`unknown field "${key}"`);
    }
    if (record.v !== 1 && record.v !== 2)
      fail(
        `unsupported snapshot version ${JSON.stringify(record.v) ?? String(record.v)} (expected 1 or 2)`,
      );
    const rawEntries: unknown = record.entries;
    if (!Array.isArray(rawEntries)) fail("entries must be an array");
    const entriesList = rawEntries as unknown[];
    const parsed: Array<[string, string, number]> = [];
    for (let i = 0; i < entriesList.length; i++) {
      const entry: unknown = entriesList[i];
      if (record.v === 1) {
        if (!Array.isArray(entry) || entry.length !== 2)
          fail(`entries[${i}] must be a [nonce, seenAt] pair`);
        const pair = entry as unknown[];
        const nonce: unknown = pair[0];
        const seenAt: unknown = pair[1];
        if (typeof nonce !== "string" || nonce === "")
          fail(`entries[${i}]: nonce must be a non-empty string`);
        if (typeof seenAt !== "number" || !Number.isFinite(seenAt) || seenAt < 0)
          fail(`entries[${i}]: seenAt must be a finite non-negative number (unix seconds)`);
        parsed.push(["", nonce as string, seenAt as number]);
      } else {
        if (!Array.isArray(entry) || entry.length !== 3)
          fail(`entries[${i}] must be a [keyId, nonce, seenAt] triple`);
        const triple = entry as unknown[];
        const keyId: unknown = triple[0];
        const nonce: unknown = triple[1];
        const seenAt: unknown = triple[2];
        if (typeof keyId !== "string")
          fail(`entries[${i}]: keyId must be a string`);
        if (typeof nonce !== "string" || nonce === "")
          fail(`entries[${i}]: nonce must be a non-empty string`);
        if (typeof seenAt !== "number" || !Number.isFinite(seenAt) || seenAt < 0)
          fail(`entries[${i}]: seenAt must be a finite non-negative number (unix seconds)`);
        parsed.push([keyId as string, nonce as string, seenAt as number]);
      }
    }

    const cache = new ReplayCache(opts);
    // The new cache's clock is read through the same finite-number
    // guard as every other clock read (backlog #1288): a clock
    // returning NaN would otherwise silently keep expired entries.
    const t = cache.resolveNow();
    // Drop entries whose TTL already ran out against the new clock, and
    // collapse duplicate (scope, nonce) pairs to their last occurrence
    // (position and timestamp), mirroring the recency refresh in `check`.
    const live = new Map<string, number>();
    for (const [scope, nonce, at] of parsed) {
      if (t - at >= cache.ttlSec) continue;
      const key = ReplayCache.scopedKey(scope, nonce);
      live.delete(key);
      live.set(key, at);
    }
    let kept = [...live.entries()];
    if (kept.length > cache.maxEntries) {
      const excess = kept.length - cache.maxEntries;
      const drop = new Set(
        kept
          .map((_, i) => i)
          .sort((a, b) => kept[a]![1] - kept[b]![1] || a - b)
          .slice(0, excess),
      );
      kept = kept.filter((_, i) => !drop.has(i));
    }
    for (const [key, at] of kept) cache.seenAt.set(key, at);
    return cache;
  }

  /** Alias of {@link ReplayCache.restore} (snapshot naming). */
  static fromSnapshot(snapshot: unknown, opts: ReplayCacheOptions = {}): ReplayCache {
    return ReplayCache.restore(snapshot, opts);
  }

  /**
   * Rebuild a cache from a signed envelope produced by
   * {@link ReplayCache.exportSignedSnapshot} (typically after a
   * `JSON.parse` of the persisted form). `opts` configures the *new*
   * cache (`maxEntries`/`ttlSec`/`now`) and is validated exactly
   * like the constructor's. The returned cache is a fresh object —
   * nothing is installed into any existing cache, so a failed
   * restore leaves the caller's caches untouched.
   *
   * Restore is fail-closed in the same order as the unsigned path,
   * with authenticity checked first: an envelope with an unknown
   * field (including a smuggled `secret`), a version other than
   * `1`, a malformed `mac`, or a MAC that does not match the
   * snapshot under `secret` throws a descriptive configuration
   * `Error` and no cache is produced — a tampered entry, a tampered
   * `seenAt`, or a wrong secret all fail here, before any snapshot
   * parsing, so a tampered envelope can never partially install. A
   * MAC-valid envelope whose snapshot is itself malformed then
   * fails through the same strict snapshot validation as
   * {@link ReplayCache.restore}, again with no cache produced. The
   * MAC comparison is constant-time over equal-length hex digests; a
   * wrong-length `mac` is rejected as malformed before comparison.
   *
   * An envelope carrying `expiresAt` is additionally checked for
   * expiry after the MAC verifies and before any snapshot parsing:
   * when the restore clock (`opts.now`, default the wall clock in
   * unix seconds — the same clock the new cache runs on) is past
   * `expiresAt`, restore throws
   * `ReplayCache: signed snapshot envelope expired at …`; restoring
   * at exactly `expiresAt` still succeeds. A non-canonical
   * `expiresAt` fails the envelope before the MAC is even computed,
   * so a forged expiry can never smuggle itself past the MAC check
   * by being unparseable. An envelope without `expiresAt` never
   * expires, exactly as before.
   *
   * On success the semantics are exactly {@link ReplayCache.restore}'s:
   * expired entries are dropped, over-capacity snapshots keep the
   * newest entries, TTLs keep counting from each entry's original
   * `seenAt`, and the observability counters start at zero.
   */
  static restoreSignedSnapshot(
    envelope: unknown,
    secret: string | Buffer,
    opts: ReplayCacheOptions = {},
  ): ReplayCache {
    // The expiry check below reads `opts.now` before the unsigned
    // restore (and its constructor guard) runs, so a non-object opts
    // would otherwise die as a bare TypeError here (backlog #1349).
    assertObjectParam("ReplayCache", "opts", opts);
    const secretBytes = signedSnapshotSecretBytes(secret);
    const fail = (detail: string): never => {
      throw new Error(`ReplayCache: invalid signed snapshot envelope: ${detail}`);
    };
    if (typeof envelope !== "object" || envelope === null || Array.isArray(envelope))
      fail("expected an object of the form { v: 1, snapshot, mac }");
    const record = envelope as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      if (key !== "v" && key !== "snapshot" && key !== "expiresAt" && key !== "mac")
        fail(`unknown field "${key}"`);
    }
    if (record.v !== 1)
      fail(
        `unsupported envelope version ${JSON.stringify(record.v) ?? String(record.v)} (expected 1)`,
      );
    const mac = record.mac;
    if (typeof mac !== "string" || !/^[0-9a-f]{64}$/.test(mac))
      throw new Error(
        "ReplayCache: invalid signed snapshot envelope: mac must be a 64-character lowercase hex HMAC-SHA256 digest",
      );
    const snapshot = record.snapshot;
    if (typeof snapshot !== "object" || snapshot === null || Array.isArray(snapshot))
      fail('"snapshot" must be an object');
    const expiresAt = signedSnapshotExpiresAt(record, fail);
    const expectedMac = computeSnapshotMac(
      snapshot as ReplayCacheSnapshot,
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
        "ReplayCache: signed snapshot MAC mismatch: the snapshot was tampered with or the secret is wrong",
      );
    // MAC verified — expiry next, before any snapshot parsing, so a
    // stolen envelope cannot resurrect an expired nonce set.
    assertSignedSnapshotNotExpired(
      expiresAt,
      signedSnapshotRestoreNowSec(opts.now),
    );
    // MAC verified — now the same strict structural validation as restore().
    return ReplayCache.restore(snapshot, opts);
  }

  /** Alias of {@link ReplayCache.restoreSignedSnapshot} (snapshot naming). */
  static fromSignedSnapshot(
    envelope: unknown,
    secret: string | Buffer,
    opts: ReplayCacheOptions = {},
  ): ReplayCache {
    return ReplayCache.restoreSignedSnapshot(envelope, secret, opts);
  }

  /**
   * Rebuild one cache per label from a map of signed envelopes
   * produced by {@link exportSignedSnapshotsByLabel} (typically
   * after a `JSON.parse` of the persisted form): `{ [label]:
   * ReplayCache }`, ready to plug back into
   * `VerifyAllOptions.replayCacheByLabel`. `opts` configures every
   * restored cache (`maxEntries`/`ttlSec`/`now`, validated exactly
   * like the constructor's) and may additionally pin
   * `expectedLabels` (see
   * {@link ReplayCacheSignedSnapshotsByLabelOptions}).
   *
   * The restore is atomic: every label's envelope is MAC-verified
   * and restored into a scratch map first, and the map is only
   * returned when every label succeeded — any label failure (a
   * tampered entry, a tampered `seenAt`, a wrong secret, a malformed
   * envelope, an expired envelope, an unknown/extra or missing label against
   * `expectedLabels`) throws a descriptive configuration `Error`
   * and installs nothing, so a failed restore can never partially
   * reopen one label's replay window while leaving another
   * protected. Per-label failures surface the same errors as
   * {@link ReplayCache.restoreSignedSnapshot}; map-level failures
   * (a non-object map, an empty label, an unexpected/missing label)
   * are reported as `invalid signed snapshot envelopes`. An empty
   * map restores to an empty map.
   *
   * On success the semantics are exactly
   * {@link ReplayCache.restoreSignedSnapshot}'s per label: expired
   * entries are dropped, over-capacity snapshots keep the newest
   * entries, TTLs keep counting from each entry's original
   * `seenAt`, and the observability counters start at zero.
   */
  static restoreSignedSnapshotsByLabel(
    envelopes: unknown,
    secret: string | Buffer,
    opts: ReplayCacheSignedSnapshotsByLabelOptions = {},
  ): Record<string, ReplayCache> {
    // `opts.expectedLabels` is read below before any per-label
    // restore (and its constructor guard) runs, so a non-object opts
    // would otherwise die as a bare TypeError here (backlog #1349).
    assertObjectParam("ReplayCache", "opts", opts);
    const secretBytes = signedSnapshotSecretBytes(secret);
    const fail = (detail: string): never => {
      throw new Error(
        `ReplayCache: invalid signed snapshot envelopes: ${detail}`,
      );
    };
    if (
      typeof envelopes !== "object" ||
      envelopes === null ||
      Array.isArray(envelopes)
    )
      fail("expected an object mapping label -> signed snapshot envelope");
    const record = envelopes as Record<string, unknown>;
    const labels = Object.keys(record);
    for (const label of labels) {
      if (label === "")
        fail("label must be a non-empty string");
    }
    const expected = opts.expectedLabels;
    if (expected !== undefined) {
      if (
        !Array.isArray(expected) ||
        expected.some(
          (label) => typeof label !== "string" || label === "",
        )
      )
        throw new Error(
          "ReplayCache: expectedLabels must be an array of non-empty label strings",
        );
      if (new Set(expected).size !== expected.length)
        throw new Error(
          "ReplayCache: expectedLabels must not contain duplicates",
        );
      const expectedSet = new Set(expected);
      for (const label of labels) {
        if (!expectedSet.has(label)) fail(`unexpected label "${label}"`);
      }
      for (const label of expected) {
        if (!Object.prototype.hasOwnProperty.call(record, label))
          fail(`missing expected label "${label}"`);
      }
    }
    // Restore into a scratch map: any label failure throws before
    // anything is returned, so a failed restore installs nothing.
    const restored: Record<string, ReplayCache> = {};
    for (const label of labels) {
      restored[label] = ReplayCache.restoreSignedSnapshot(
        record[label],
        secretBytes,
        opts,
      );
    }
    return restored;
  }

  /** Alias of {@link ReplayCache.restoreSignedSnapshotsByLabel} (snapshot naming). */
  static fromSignedSnapshotsByLabel(
    envelopes: unknown,
    secret: string | Buffer,
    opts: ReplayCacheSignedSnapshotsByLabelOptions = {},
  ): Record<string, ReplayCache> {
    return ReplayCache.restoreSignedSnapshotsByLabel(envelopes, secret, opts);
  }

  /**
   * Make room for one new entry: reclaim expired entries first, then evict
   * the least recently seen ones. Map iteration order is insertion order,
   * so the head is always the oldest entry. Every entry dropped here
   * counts as an eviction for observability.
   */
  private prune(t: number): void {
    if (this.seenAt.size < this.maxEntries) return;
    for (const [nonce, at] of this.seenAt) {
      if (t - at >= this.ttlSecValue) {
        this.seenAt.delete(nonce);
        this.evictions++;
      }
      if (this.seenAt.size < this.maxEntries) return;
    }
    while (this.seenAt.size >= this.maxEntries) {
      const oldest = this.seenAt.keys().next();
      if (oldest.done) break;
      this.seenAt.delete(oldest.value);
      this.evictions++;
    }
  }
}
