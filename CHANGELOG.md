# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the version below is the version declared in `package.json`. Every entry
summarizes one or more commits in this repository's `git log`, grouped by
change type; no entry describes a feature that is not in the history.

## [Unreleased]

### Added

- JWKS rotation under cancellation gains its missing pins and a capability section (backlog #1814): the `JwksRefreshOptions` cancellation contract was exercised by the abort-signal suites but its rotation-critical corners were pinned by no test naming the type — a pre-aborted `refresh()` refusing to join an in-flight refresh (and `refreshIfStale()` returning `false` without joining), an abort landing on a slow `304` leaving freshness, `notModified`, and `conditionalRefreshes` unmoved with the remembered `ETag` surviving for the retry, an abort firing before a fetch failure beating both the wrapped failure and the retry policy, an abort landing inside the backoff sleep itself starting no new attempt, the flight owner's abort rejecting every joiner while counting one failure, `refreshIfStale()` validating malformed options before its freshness shortcut, a spent signal refusing reuse after its refresh settled, and the options shape itself (explicit `signal: undefined` inert, unknown keys ignored so a misspelled key means no cancellation). Nine new tests in `test/jwksRefreshOptions.test.ts` pin these against gated fetches and an injected clock; two mutation checks in an isolated scratch copy confirm the pins bite (removing the pre-aborted check turns the no-join pins red, and removing the pre-swap abort check turns the slow-`304` pin red). The README gains a "JWKS rotation under cancellation" section: the check order (options validation, pre-aborted check, single-flight join), an abort-landing-point matrix, the two honest limits (a custom `fetchImpl` result can be refused but not interrupted; cancellation is per-flight, not per-caller), and a worked rotation timeline whose figures were reproduced by a probe run before being written down. Test count 3712 → 3721; no library code changes.

- A release-grade signing client SDK (backlog #1825): `createSigningClient({ keyResolver, signingKey, signDefaults, verifyDefaults, retry })` in the new `src/signingClient.ts` wraps `signRequest` / `verifyRequestAsync` behind one configured client. Transient key-resolver infrastructure failures — a resolver that throws/rejects or exceeds `retry.resolverTimeoutMs` — retry with exponential backoff plus jitter (`min(maxDelayMs, baseDelayMs * 2^(n-1)) + floor(randomImpl() * jitterMs)`, defaults 3 attempts / 100 ms / 2000 ms / 100 ms), with `sleepImpl` / `randomImpl` injectable for deterministic tests; exhaustion throws `KEY_RESOLVER_UNAVAILABLE` / `KEY_RESOLVER_TIMEOUT` instead of a misleading verdict. Cryptographic and policy verdicts, definitively unknown keyids (`KEY_RESOLUTION_FAILED`), and non-`KeyObject` resolver returns (`VERIFICATION_ERROR`) are never retried. Failures are typed `SigningClientError`s whose `.code` reuses the `VerifyFailureCode` set verbatim plus four client codes (full stable list exported as `SIGNING_CLIENT_ERROR_CODES`); `verifyOrThrow` attaches the verdict as `.verifyResult`, signing failures surface as `SIGNING_CONFIGURATION_ERROR`, and client/call misconfiguration as `CLIENT_CONFIGURATION_ERROR`. The package now ships dual entries: the `exports` map routes `import` to `dist/src/`, `require` to a real CommonJS build under `dist/cjs/src/` (compiled from a `{"type":"commonjs"}` staging scope because TypeScript 7's NodeNext emit follows the nearest package type; `scripts/build-cjs.mjs`), and `types` to the ESM declarations, with `main` / `module` mirroring the CJS / ESM entries; the tarball `files` whitelist narrows to `dist/src` + `dist/cjs`, and `npm run pack:check` (plus `test/packContents.test.ts`) verifies the `npm pack --dry-run` file list carries both entries and leaks no test/bench output. The README gains a "Signing client SDK" section (install boundary — not published to the public npm registry, pack-verified only — quickstart, retry-semantics table, client error-code table). Test count 3666 → 3688 (18 client tests, 2 pack tests, 2 new dual-entry tests in the reworked `test/packageExports.test.ts`); `tsc --noEmit` clean. A mutation check (scratch copy: verdict failures also retried) turns the zero-retry verdict tests red.

- `JwksAutoRefreshOptions` gains shape-level option pins (backlog #1808): the two-field contract behind `startAutoRefresh()` — `onError`'s swallow semantics and the `setIntervalImpl` injection surface — was documented in JSDoc but pinned by no test naming the type. `test/jwksAutoRefreshOptions.test.ts` now nails the validation order (`intervalMs`, then `onError`, then `setIntervalImpl`, then the already-running check — a malformed option reports its own error even while a timer runs, and a rejected start leaves the store startable), explicit `undefined` as exactly absent against `null` rejected by the function checks (and a `null` options object throwing `TypeError` after the interval check), a throwing `setIntervalImpl` or a throwing `unref()` propagating before the timer is stored, a missing or non-function `unref` skipped, the interval reaching the implementation verbatim, an old `stop()` never clearing a later timer (including after `clear()`), restart after `stop()` keeping `stats()` counting, `stop()` during an in-flight refresh still installing the snapshot, a throwing `onError` not stopping the next tick's retry, `onError` receiving the refresh error verbatim, a non-Error refresh rejection contained as an `Error` for `onError` while a direct `refresh()` rejects with the raw value, and a successful tick never calling `onError`. The README's `JwksAutoRefreshOptions` table states the same contract. Test count 3647 → 3666; no production code changes. A mutation check (scratch copy: the tick rethrows instead of reporting to `onError`, and separately the non-Error containment removed) turns exactly the corresponding new tests red.

- The README gains an "Async key resolver types" section (backlog #1805): `AsyncKeyResolver` — the `(keyId) => KeyObject | undefined | Promise<KeyObject | undefined>` lookup behind every asynchronous verification — was named in JSDoc and exercised across the async test suites but never appeared in the README as a type, so a gateway wiring a JWKS fetch, a Vault, or a KMS into verification had to read `src/verify.ts` to learn the contract. A new section after "Memoize key resolver types" tabulates it case by case: the invocation position (the claimed `keyid` passed as parsed, at most once per label, after the header gates, parsing, and signature-base rebuild and before any crypto, so an earlier gate failure never invokes the resolver, and a keyid-less signature fails with `KEY_RESOLUTION_FAILED` / `signature carries no keyid to resolve` without a lookup, the identity-checked `singleKeyFallback` opt-in excepted), the synchronous return (a sync resolver is assignable and keeps working unchanged, and a resolved key is verified exactly like a static `key` — wrong key `SIGNATURE_MISMATCH`, kind/alg incompatibility `ALG_NOT_ALLOWED`, `expectedKeyId` after crypto, and a resolved sub-floor HMAC secret throwing the same configuration error a static short secret throws), the promised return (awaited with no library timeout, so latency bounding stays in the resolver's own layer), `undefined` (unknown `keyid` failing closed with `KEY_RESOLUTION_FAILED`, never a silent fallback to another key), a throw or rejection (contained to `VERIFICATION_ERROR` with the fixed reason `key resolver threw an error`, the resolver's error never copied into the result, a runtime non-function in the single-label slot landing in the same containment while per-label `keyResolvers` entries are validated as functions up front), and a non-`KeyObject` resolution (contained to `VERIFICATION_ERROR` under the same duck-typed `type` shape test `candidateKeys` validation applies, the offending value never copied — with the honest boundary recorded that a `{ type: "public" }` lookalike passes the shape test and is then thrown out by the cryptographic layer, so the shape test is a containment guard, not a proof of key validity). The rules around the table record the exactly-one key-source exclusivity with its configuration throws, per-label independence with the throwing twins' `.verifyResults`, failed resolution never recording a nonce (the sync replay check runs only after crypto passes), and memoization composing without changing any verdict. A worked example (a retired `keyid` refused, then a throwing resolver contained with its secret nowhere in the verdict) was verified verbatim, and the Quickstart async-verification paragraph now cross-references the section. Every row was checked against `src/verify.ts` and against live behaviour (23 probe assertions: async and sync round-trips, the exact `KEY_RESOLUTION_FAILED` and `VERIFICATION_ERROR` reasons, throw/reject containment with no secret leakage, six non-key shapes, the lookalike boundary, wrong-key and wrong-kind verdicts, resolver-not-called for keyid-less and earlier-gate requests, the exclusivity throws, the per-label function validation, a 300ms resolver completing under no library timeout, and the resolved sub-floor HMAC throw). Documentation only; no code or test changes, and the test count is unchanged.

- The README gains a "Replay cache signed snapshot envelope types" section (backlog #1802): `ReplayCacheSignedSnapshotEnvelope` — the `{ v: 1, snapshot, expiresAt?, mac }` container behind every integrity-protected replay snapshot — had its four fields' semantics only in JSDoc, while #1790 tabulated the inner snapshot and the signed-snapshot option types tabulated the option bags around it, so a new section after "Replay cache signed snapshot option types" tabulates the envelope field by field: `v` as the envelope format version (only `1`, a missing `v` or the string `"1"` refused rather than guessed at with the JSON-rendered value in the message, the unknown-field scan beating a bad `v`, the version itself not a MAC input, and its version space unrelated to the wrapped snapshot's `v: 2`), `snapshot` as the wrapped `ReplayCacheSnapshot` (only shallowly object-checked before the MAC, with the strict snapshot parse applying unchanged after authenticity and expiry pass, so a MAC-valid envelope over a malformed snapshot still fails closed at the parse step — and, as a runtime widening beyond the type, a legacy `v: 1` snapshot inside an envelope restores migrated to the empty scope because the inner parse is `restore()`'s, though export never produces it), `expiresAt?` as the optional absolute expiry (canonical ISO-8601 UTC or refused before the MAC is computed, absent — including an explicit `undefined` member — never expiring and MACing over the snapshot alone exactly as pre-field envelopes, present covering `{ expiresAt, snapshot }` so extension, stripping, and addition to a legacy envelope are all MAC mismatches rather than expiry verdicts, expired only strictly past `expiresAt` with sub-second granularity, a past timestamp accepted at export), and `mac` as the lowercase hex HMAC-SHA256 (shape-checked against `/^[0-9a-f]{64}$/` before the `snapshot` and `expiresAt` checks, compared in constant time over the decoded bytes, with a tampered snapshot, a tampered `expiresAt`, and a wrong secret deliberately indistinguishable). The rules around the table pin the MAC coverage and canonical JSON (keys sorted recursively, `entries` array order preserved because it decides duplicate winners and LRU order, non-finite and non-JSON values refused by the canonicalizer in place of a mismatch), the fixed restore validation order (`opts` object before the secret, the secret before the envelope, unknown fields before `v`, a MAC mismatch beating both the expiry verdict and a broken clock, the clock resolved even for a never-expiring envelope but only after the MAC passes, an expired envelope beating a malformed snapshot, a malformed snapshot beating a bad `ttlSec`, and restore producing a fresh cache or none), export shape and secret handling (secret validated first, then the live snapshot with its clock read, then the expiry options; member order with `expiresAt` between `snapshot` and `mac`; detached output; string and `Buffer` secrets MACing identically with deliberately no 32-byte floor), what the MAC does not bind (no cache, label, or restore-configuration binding — restore-side `maxEntries`/`ttlSec` govern — and only bounded anti-rollback: replaying an older envelope re-blocks released nonces and drops newer ones, but entries keep their first-seen `seenAt` and already-expired entries drop at load, so a rollback cannot resurrect a nonce past its TTL), the trust division against the unsigned snapshot (no cross-acceptance in either direction, integrity only and not encryption, one process across its own restart only), and restore semantics identical to the unsigned restore on a fresh cache, including the success path reading `opts.now` twice (once for the envelope expiry, once for entry liveness). A worked example (two scoped nonces, an expiry extension refused as a MAC mismatch, restore at exactly `expiresAt` succeeding and one second later expiring) was verified verbatim, and the nonce bullet, the snapshot-types trust rule, and the signed-snapshot option-types introduction now cross-reference the section. Every row was checked against `src/replay.ts` and against live behavior (75 probe assertions). Documentation only; test counts are unchanged.

- `ReplayCacheOptions` gains direct pins and a README option table (backlog #1799): the three constructor fields behind every `ReplayCache` — `maxEntries`, `ttlSec`, and `now` — had their defaults, rejection wording, and validation order only in JSDoc, while the surrounding behavior was pinned piecemeal (the non-object `opts` guard, bad-clock readings, replay verdicts). Twenty-seven new tests in `test/replayCacheOptions.test.ts` pin the options shape itself: the defaults (`ttlSec` 3600 by getter and by the exact 4599/4600 boundary, `maxEntries` 10_000 exercised at full scale with the 10_001st insert evicting the least recently seen pair, the wall-clock `now`), explicit-`undefined` fallback per field and in part, the `??` seam that defaults a runtime `null` field instead of refusing it, each field's refusal wording (`maxEntries` must be a positive integer — `0`, fractions, `NaN`, `"3"` all refused, `1` legal; `ttlSec` must be a positive finite number, fractions legal) and the fixed validation order (opts shape, then `maxEntries`, then `ttlSec`), unknown-key tolerance (a `ttlsecs` typo silently keeps the default), options copied at construction, the read-only `ttlSec` getter, LRU order (a hit moves its pair to the tail keeping first sight, a `has()` probe refreshes nothing, expired entries reclaimed before live ones under capacity pressure, below-capacity expiries lingering uncounted with re-recording counted as a miss rather than an eviction, capacity counting `(keyid, nonce)` pairs), the exact `ttlSec` boundary across `check` / `has` / `release` / `size` / `exportSnapshot` with hits never extending the window, fractional TTL and clock readings kept as-is, the clock contract (never read at construction, read per operation, explicit `now` bypassing even a throwing clock, non-finite readings failing closed with no residue, a throwing clock propagating its own error, and the honest seam that a non-function `now` constructs and surfaces as a bare `TypeError` at the first read), and the restore entry points validating in the same order while restore-side capacity and TTL govern the loaded entries. A mutation check (scratch copy with the `ttlSec` default changed 3600 → 3601) turns exactly the 7 default-sensitive tests red. The README gains a "Replay cache option types" section before "Replay cache snapshot types" tabulating the three fields with the same semantics, the rules around the table (validation order, `??` defaults and the typo trap, expired-first LRU reclamation, restore-side application), and a worked example whose outputs were verified verbatim; the nonce bullet and the snapshot-types validation rule now cross-reference it. Every row was checked against `src/replay.ts` and against live behavior (118 probe assertions). Test counts move 3620 → 3647.

- The README gains a "JWKS signed snapshot envelope types" section (backlog #1796): `JwksSignedSnapshotEnvelope` — the `{ v: 1, snapshot, expiresAt?, mac }` container behind every integrity-protected JWKS snapshot — had its four fields' semantics only in JSDoc, while #1772/#1787 tabulated the option bags around it and #1784 the inner snapshot, so a new section between "JWKS signed snapshot option types" and "JWKS key store snapshot types" tabulates the envelope field by field: `v` as the format version (only `1`, a missing `v` or the string `"1"` refused rather than guessed at, the unknown-field scan beating a bad `v`, and the version itself not a MAC input), `snapshot` as the wrapped `JwksKeyStoreSnapshot` (only shallowly object-checked before the MAC, with the strict snapshot parse applying unchanged after authenticity and expiry pass, so a MAC-valid envelope over a malformed snapshot still fails closed), `expiresAt?` as the optional canonical-ISO expiry (a non-canonical value — `null`, an offset form, missing milliseconds — failing before the MAC is computed; absent, including an explicitly `undefined` member, never expiring and MACing over the snapshot alone so pre-expiry envelopes still verify; present, inside the MAC coverage so extending, stripping, or adding it without the secret is a MAC mismatch; expired only strictly past the timestamp, at sub-second granularity), and `mac` as the 64-character lowercase-hex HMAC-SHA256 (shape-checked before the `snapshot`/`expiresAt` checks so a wrong-length digest is malformed before comparison, compared in constant time, with tampering and a wrong secret deliberately indistinguishable). The rules around the table record the canonical-JSON MAC coverage (recursive key sorting so member reordering verifies, array order preserved so a `keys` reorder mismatches, non-JSON values inside the snapshot throwing canonicalize errors instead of a mismatch), the fixed restore validation order (secret, envelope shape, unknown-field scan including a smuggled `secret`, `v`, `mac` shape, `snapshot` object, `expiresAt` canonical, MAC, clock resolution even for legacy envelopes, expiry, snapshot parse) with atomic installation, the export member order and detachment, what the MAC does not bind (no store/URL audience, and no anti-rollback — replaying an older envelope resurrects retired keys with freshness from its original `fetchedAtSec`, bounded only by `expiresAt` or `maxStaleSec`), the trust division against the unsigned snapshot including the two forms' refusal to cross-accept, and the integrity-only (not encryption) posture for an `oct` entry inside. A worked example shows the member order, MAC shape, and a tampered-expiry mismatch end to end. Every row was checked against `src/jwks.ts` and against live envelope behaviour (51 probe assertions: export shapes and MAC inputs recomputed independently, member/array reordering, expiry boundary and tamper/strip/add cases, every validation-order seam, canonicalize failures, cross-acceptance refusals, atomicity, duplicate-kid counting, rollback and cross-URL restore, and the worked example's outputs). The Quickstart, the signed-snapshot option section, and the snapshot-types trust bullet now cross-reference the new section. Documentation only; no code or test changes, and the test count is unchanged.

- The README gains a `FetchRequestLike` input type table (backlog #1793): the fetch request adapter's input shape — the `req` of `fromFetchRequest(req, body?)` — had its three fields' semantics only in JSDoc, while #1754 tabulated the option bags around the adapters, so the adapter section now tabulates the input type itself before `FromNodeRequestOptions`: `method` and `url` as type-optional only so a missing value fails fast (`req.method is missing` / `req.url is missing`, never a silent default; the method otherwise verbatim), `url` in its two forms (absolute-form verbatim with the port kept, after the non-empty-authority, parse, and http(s)-scheme checks; origin-form rebuilt as `http://<host><path>` from the normalized `host` header, always `http` since this adapter has no scheme option), and `headers` as a required iterable of `[name, value]` pairs (a real `Headers` instance, a literal pairs array, and any other iterable equivalent, with null / record / string values refused by the named iterable error). The reading rules record the guard order (req shape, headers iterable, method, url, normalization, URL branch), the grouping convention (lowercased names in first-seen order, every group combined by `joinHeaderValues` with per-value trimming, singletons included), the `set-cookie` exception (a real `Headers` yields cookies as separate entries, which the adapter then groups and joins into a string that cannot be split back), the never-read extra fields (`req.body` included — the body stays the second positional argument), and the absent `trailers` field. A hand-built test-double example shows the origin-form rebuild and the case-insensitive grouping end to end, and the earlier "What `fromFetchRequest` does" paragraph now cross-references the table. Every row was checked against `src/nodeHttp.ts` and against live adapter behaviour (31 probe assertions: the guard messages and their order, method/url presence and verbatim rules, absolute-URL checks including the empty-authority and unparseable cases, the origin-form rebuild with a case-variant `HOST` header, grouping/trimming/order, separate `set-cookie` entries joining, real `Headers` / generator / real `Request` equivalence, and the body handling). Documentation only; no code or test changes, and the test count is unchanged.

- The README gains a "Replay cache snapshot types" section (backlog #1790): `ReplayCacheSnapshot` — the `{ v: 2, entries }` container behind every persisted replay cache — had its two fields' semantics only in JSDoc, while #1769 tabulated the signed-export options around it, so a new section before "Replay cache signed snapshot option types" tabulates the container field by field: `v` as the format version (`2` current with `[keyId, nonce, seenAt]` triples carrying the signer's scope, `v: 1` `[nonce, seenAt]` pairs still restoring migrated to the empty scope so their nonces block only keyid-less replays, any other value — a missing `v` or the string `"2"` included — refused rather than guessed at, one version field for the whole snapshot so the two entry shapes cannot mix, and a `v: 2` snapshot unreadable by a `v: 1`-only library), and `entries` as the triple array (empty valid, `keyId` a string with `""` as the real keyid-less scope, `nonce` non-empty, `seenAt` a finite non-negative unix-seconds first-sight timestamp with fractional values kept and no upper bound, so a future `seenAt` stays live until the clock advances `ttlSec` past it). The rules around the table record the fixed validation order (object shape, unknown-field scan beating a bad `v`, then `v`, the `entries` array, then each entry) with restore building a fresh `opts`-configured cache or none (the snapshot carries no configuration), export as live-only and LRU-ordered with a replay hit refreshing recency but never the first-seen `seenAt`, restore counting TTLs from first sight rather than from the restart (expired entries dropped, duplicate `(keyId, nonce)` pairs collapsing to their last occurrence, over-capacity snapshots dropping oldest by `seenAt` with snapshot-order ties, and the counters starting at zero with load-time drops not counted as evictions), the trust division (the unsigned snapshot as trusted configuration whose rewrite reopens the replay window, the signed envelope's canonical-JSON MAC verifying across JSON member reordering but breaking on an `entries` array reorder, integrity only since the nonces are wire-visible), and the single-process restart boundary with multi-instance deployments still needing shared `NonceStore` storage. A two-nonce worked example shows the scope travelling with each nonce across a JSON round trip. The nonce bullet in "What it implements" now cross-references the section, and a stale test count in the Reproducibility section is corrected (3603 -> 3620). Every row was checked against `src/replay.ts` and against live export/restore behaviour (33 probe assertions: export member order, LRU order with first-seen kept across a hit, detached export, the exactly-`ttlSec` expiry boundary, `v: 1` migration blocking only the empty scope and re-exporting as triples, missing/string/`3` version refusals, unknown-field precedence over a bad `v`, per-entry shape and field refusals with fractional `seenAt` accepted, duplicate last-wins, capacity eviction order with zeroed counters, TTL counting from `seenAt` with future timestamps kept, empty snapshots and JSON member-order irrelevance, configuration coming from `opts`, and the envelope wrapping the export byte for byte with array-order MAC sensitivity). Documentation only; no code or test changes, and the test count is unchanged.

- Direct test pins for the merged `JwksFromSignedSnapshotOptions` shape (backlog #1787): the intersection behind `JwksKeyStore.fromSignedSnapshot` — store configuration merged with the signed-restore options around the one shared `now` clock — had its halves pinned separately (#1772) but the merged surface itself unpinned, so the seam's validation order and bad-clock wording ownership could drift silently. The new `test/jwksFromSignedSnapshotOptions.test.ts` (17 tests) pins the single clock doing both jobs (exactly one read judges expiry at restore, then the same clock drives `isStale()` from the snapshot's `fetchedAtSec`, the inclusive `maxStaleSec` cutoff with its `staleResolutions` count, and a later option-less restore into the returned store), the fixed order across the seam (the options guard beating even a malformed `url`, constructor configuration beating an empty secret, a MAC mismatch, and an expired envelope, and a malformed snapshot under a valid MAC reporting expiry and clock failures before its parse refusal), the wording split (a non-function `now` throwing the constructor's message with the restore wording unreachable through this entry point, a non-finite reading throwing the restore wording after the MAC and even for never-expiring envelopes, a throwing clock propagating its own error, and a clock turning non-finite later surfacing the store-clock wording), unknown fields ignored so a misspelled `noww` leaves the wall clock judging a 2023 envelope expired, an explicitly `undefined` `now` falling back the same way, failure producing no store with the envelope byte-identical and retry succeeding, and the returned store resolving immediately with the merged `ttlSec`, endpoint, zeroed counters, and `fetchImpl` driving the next refresh. The README's "JWKS signed snapshot option types" section gains the merged-shape account (the shared clock, the seam's check order, the wording ownership, and the no-store-on-failure rule). A mutation check in an isolated scratch copy confirms the pins bite: making the restore side judge expiry with the real wall clock instead of the merged `now` turns the new tests red (scratch removed afterwards). Test count 3603 -> 3620; no library code changes.

- The README gains a "JWKS key store snapshot types" section (backlog #1784): `JwksKeyStoreSnapshot` — the `{ v: 1, fetchedAtSec, keys }` container behind every persisted JWKS snapshot — had its three fields' semantics only in JSDoc, while #1778 tabulated the `keys` element type, so a new section before "JWKS snapshot key types" tabulates the container field by field: `v` as the only format version (any other value, a missing `v`, or the string `"1"` refused rather than guessed at), `fetchedAtSec` as unix seconds of the original fetch (finite and non-negative, fractional kept, staleness and the `maxStaleSec` cutoff counting from it so restoring never renews freshness — and no upper bound, so a future timestamp reads as a negative age and extends freshness), and `keys` as the snapshot-key array (empty valid after a zero-key refresh, export in first-installed order, a repeated `kid` keeping its first position while serving the later entry). The rules around the table record the fixed validation order (object shape, unknown-field scan beating a bad `v`, then `v`, `fetchedAtSec`, the `keys` array, then each key) with atomic restore (a failed restore leaves keys, freshness, and `stats()` exactly as they were, `duplicateKids` counted only on success, the static forms producing no store), export requiring a successful refresh and returning detached values in `v` / `fetchedAtSec` / `keys` order with JSON member order irrelevant at restore, restore replacing only keys and freshness (endpoint, fetch implementation, TTL, and clock unchanged, counters keep running, the effective TTL falling back to `ttlSec` without an inherited `max-age`, the remembered `ETag` cleared so the next refresh is unconditional), the trust division (the unsigned snapshot as trusted configuration whose rewrite substitutes verification keys, the signed envelope's canonical-JSON MAC verifying across JSON member reordering but breaking on a `keys` array reorder, integrity only so an `oct` secret stays readable in both forms), and the single-process restart boundary. The Quickstart snapshot paragraph now cross-references the section. Every row was checked against `src/jwks.ts` and against live export/restore behaviour (45 probe assertions: export-before-refresh refusal, member order and detached export, the `>= ttl` staleness boundary, zero-key snapshots restoring fresh but resolving nothing, unknown-field precedence over a bad `v`, missing/string/`2` version refusals, negative/`NaN`/infinite/string `fetchedAtSec` refusals with fractional and future values accepted, duplicate-`kid` later-wins with first-position re-export and success-only counting, a failed restore leaving the prior snapshot intact, TTL fallback and counter survival across restore, the post-restore unconditional refresh, JSON member-order irrelevance against array-order MAC sensitivity, and `restore` / `fromSnapshot` equivalence). Documentation only; no code or test changes, and the test count is unchanged.

- The README gains a "SignAlg types" section (backlog #1781): `SignAlg` — the closed eight-member union behind every signature this library mints or accepts — was described algorithm by algorithm across the Quickstart and "What it implements" prose but never collected as a type, so an integrator choosing an algorithm had no single place pairing each member with its key shape and dispatch rule. The new section after "Key generation" tabulates all eight members (`ed25519`, `hmac-sha256`, `hmac-sha512`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `ecdsa-p521-sha512`, `rsa-pss-sha512`, `rsa-v1_5-sha256`) with the sign-side and verify-side key each requires and its signature form: the HMAC length floors paired with the hash and enforced on both sides with constant-time compare, the three ECDSA raw r‖s limb widths pinned separately so no curve's signature can be re-read as another's, PSS's probabilistic 64-byte-salt form against v1.5's deterministic one over the same RSA material with the 2048-bit modulus floor on both sides. The rules around the table record the dispatch contract the prose left scattered: algorithm names matched exactly with no case folding (a miscased `ED25519` throws `unsupported alg` at sign time and returns `UNSUPPORTED_ALG` at verify time), key-shape mismatches failing before crypto (a thrown configuration error on the sign side, an `ALG_NOT_ALLOWED` verdict on the verify side's default path so a foreign signer cannot force an exception, throwing only under the `algFallback: "infer"` opt-in), `"infer"` as a key-shape derivation rather than a ninth algorithm (secret → `hmac-sha256` and RSA → `rsa-pss-sha512`, never `hmac-sha512` or `rsa-v1_5-sha256`, written to the wire identically to an explicit `alg`), and `allowedAlgs` as a pre-crypto policy gate that also covers the effective algorithm of `alg`-less signatures. The "Algorithms" bullet in "What it implements" now cross-references the section. Every row was checked against `src/sign.ts`, `src/verify.ts`, and `src/keys.ts` and against live sign/verify behaviour (44 probe assertions: all eight members round-tripping with the verbatim wire `alg` parameter and pinned signature lengths, the six `infer` mappings, miscased-alg verdicts on both sides, sign-side shape-mismatch and floor refusals, the `allowedAlgs` gate in both directions, a P-256 signature under an Ed25519 key failing, v1.5 determinism against PSS probabilistic output, cross-padding and cross-curve signatures failing under the other member's `alg`, the RSA JWK carrying no `alg`, the `allowedAlgs` gate covering an `alg`-less signature's effective algorithm, the verify-side HMAC floor refusing a 40-byte secret under `hmac-sha512`, 1024-bit RSA refused for both RSA members, and a miscased `allowedAlgs` entry throwing as a configuration error). Documentation only; no code or test changes, and the test count is unchanged.

- The README gains a "JWKS snapshot key types" section (backlog #1778): `JwksSnapshotKey` — the six-member union behind every persisted JWKS snapshot (the five public JWK shapes plus the HMAC `oct` shape, each intersected with a mandatory `kid`) — had its dispatch and protection rules only in JSDoc, so a new section after "JWKS signed snapshot option types" tabulates each member with its `kty` / `crv` dispatch to the matching importer, its material members and decoded lengths, and its nature (public material versus the `oct` entry carrying the shared secret itself, which makes any snapshot containing one secret-grade, signed envelope included since the MAC is integrity, not encryption). The reading rules record what the prose left scattered: `kid` as a non-empty string checked before import (kid-less entries fatal at restore, unlike `refresh()`), duplicate `kid`s resolving later-wins with the `duplicateKids` repeat count, unknown `crv` / `kty` failing loudly with the supported set named and every per-key failure wrapped as `keys[<i>] for kid "…"` while the existing snapshot stays untouched, private `"d"` material refused by all six importers, the `oct` length floor at import (32 bytes, 64 under `HS512`, other `alg` values refused, `k` canonical unpadded base64url), public `alg` deliberately not re-checked at restore (the `oct` floor-selecting `alg` excepted) and never surviving re-export — along with accepted `use` / `key_ops` annotations and any importer-ignored extra members, while wrong usage values are still refused and the snapshot top level rejects unknown fields outright — the `alg`-free contrast with `JwksDocumentKey`, EC re-export dispatch by named curve with a loud failure for anything else, and the detached export with the `oct` secret round-tripping byte for byte. The Quickstart snapshot paragraph now cross-references the section, and its envelope caveat names the readable-`oct` exception instead of calling every key inside public. Every row was checked against `src/jwks.ts` and `src/keys.ts` and against live restore/export behaviour (39 probe assertions: all six families resolving and re-exporting with exact member sets and order, decoded lengths, the detached copy, kid-less and empty-`kid` refusals, duplicate-`kid` later-wins with its counter, unknown/missing `crv` and unknown `kty` wording with the wrapped kid context, `"d"` refusals on public and `oct` entries, the 16-byte and HS512 40-byte floor refusals with the 64-byte acceptance, the unsupported-`alg` refusal, mismatched public `alg` importing and dropping on re-export, `use: "enc"` refused, a non-object entry refused, and a failed restore leaving the prior snapshot byte-identical). Documentation only; no code or test changes, and the test count is unchanged.

- Benchmark now covers the pure Signature-Agent sign-side member paths (backlog #1775): the Web Bot Auth member's sign/verify rows (#1639) bundle member serialization and dictionary merging with ed25519 cryptography, and #1766 priced the parse/validation halves, so the sign-side costs were still invisible — two new rows price them directly, `serializeSignatureAgentMember (3 members)` (one pass serializes three fixed members — plain, well-known and escape-heavy — and re-pins each output verbatim) and `appendSignatureAgentMember (create + merge)` (one pass runs a create plus a one-member merge and re-pins each merged value verbatim). Outside timing the rows pin the other halves: the escape order (backslashes first, so a quote's own escape is never re-escaped), the empty URI as an empty String Item, the label passed through verbatim (the serializer validates nothing — `assertSignatureAgentLabel` is the guard the sign-side entry points run before serializing), non-ASCII characters passed through unescaped, and every corpus member decoding back to its original URI through `extractSignatureAgent`; and for the merge, a third member joining a two-member dictionary, a parameterized existing member preserved verbatim, a bare boolean member accepted as an existing dictionary, the merged header reading back per label, and the caller-named refusals for a duplicate label and a non-Dictionary existing value (the legacy bare-String form, an uppercase member key, an empty value, a trailing comma). Measured 2026-12-16 the rows came in at 940,434 ops/sec (1.06 µs/op) and 310,865 ops/sec (3.22 µs/op) in this run. A mutation check in an isolated scratch copy confirms the self-checks pin the rows: changing one pinned expected serialization makes the bench exit 1 with the `serializeSignatureAgentMember` self-check error (scratch removed afterwards). The README Benchmarks prose, table, measurement-date footnote, and notes gain the rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Direct test pins for the JWKS signed-snapshot option shapes (backlog #1772): `JwksSignedSnapshotExportOptions` and `JwksSignedSnapshotRestoreOptions` carried the signed envelope's expiry contract — mutual exclusion, the millisecond export clock versus the seconds restore clock, the inclusive expiry boundary — only in JSDoc, with the round-trip behaviour pinned but the option shapes themselves unpinned. The new `test/jwksSignedSnapshotOptions.test.ts` (23 tests) pins the export shape (omitted, empty, and explicitly-undefined fields exporting a never-expiring envelope with the exact `[v, snapshot, mac]` key set, a set expiry inserting `expiresAt` between `snapshot` and `mac`), `maxAgeMs` resolution (`maxAgeMs` + pinned `now` rendering the verbatim `2023-11-14T23:13:20.000Z`, `now` 0 as a real epoch reading, fractional `maxAgeMs` truncating to whole milliseconds, an unpinned `maxAgeMs` landing inside the wall-clock window, a past `expiresAt` accepted at export), and every refusal verbatim with its fixed order (secret, then snapshot existence, then options shape, then mutual exclusion winning over a malformed `expiresAt`, `now` without `maxAgeMs` winning over the `expiresAt` form, `now` finiteness beating a bad `maxAgeMs`, the canonical-timestamp and positive-finite refusals), plus unknown fields ignored so a misspelled `expiresat` silently never expires, and a refused export leaving the store byte-identical. The restore pins cover the store-clock default (boundary-inclusive, expired leaving snapshot and freshness untouched), the override winning in both directions, the sub-second boundary (`…20.500Z` restoring at `…20.5` seconds, expiring at `…20.501`) and the millisecond-clock trap, the function/finite clock refusals verbatim with a negative reading restoring, the clock being resolved even for never-expiring envelopes, the MAC-then-clock-then-parse ordering, the broken-store-clock guard message distinct from the restore-option one, empty/`undefined`/misspelled-`noww` fallbacks with the instance restore's unguarded `null` options surfacing as `TypeError`, and `fromSignedSnapshot` judging expiry with the same clock that then runs the store. The README gains a "JWKS signed snapshot option types" section tabulating both shapes field by field with the check orders and unit trap, cross-referenced from the Quickstart snapshot paragraph. Two mutation checks in an isolated scratch copy confirm the pins bite: removing the mutual-exclusion check turns the exclusion pin red, and making the expiry boundary exclusive turns three boundary pins red (scratch removed afterwards). Test count 3580 -> 3603; no library code changes.

- The README gains a "Replay cache signed snapshot option types" section (backlog #1769): the two option shapes behind the signed replay-snapshot envelope — `ReplayCacheSignedSnapshotExportOptions` and `ReplayCacheSignedSnapshotsByLabelOptions` — had their fields, mutual-exclusion rules, and validation order only in JSDoc, so a new section after "Memoize key resolver types" tabulates them: the export options (`expiresAt` as a canonical ISO-8601 UTC round-trip string with past values accepted at export, `maxAgeMs` as a positive finite number truncating to whole milliseconds, and `now` as a millisecond number usable only with `maxAgeMs` — flagged against the restore-side seconds clock), with the fixed check order (secret, options shape, mutual exclusion, `now` rules, `expiresAt`, `maxAgeMs`), unknown fields ignored at runtime so a misspelled `expiresat` silently exports a never-expiring envelope, the per-label export resolving the expiry per envelope (identical under a pinned `now`, possibly milliseconds apart unpinned) and an empty map never resolving the options at all; and the restore options (the inherited `ReplayCacheOptions` capacity, TTL, and seconds clock applied to every restored cache, plus `expectedLabels` pinning the exact label set — the binding the per-label MAC cannot give, since the MAC covers a snapshot, not its label name), with the full restore check order (options guard, secret, map shape, empty labels, `expectedLabels` shape and duplicates, unexpected before missing, then per-label envelope, MAC, expiry, and constructor checks, so a MAC mismatch beats a bad `ttlSec`), the atomic scratch-map restore, the empty-map validation blind spot, and the misspelled-`expectedlabels` pinning trap. The secret contract is stated alongside: a non-empty string or `Buffer` with deliberately no 32-byte floor, never written into the envelope, with unknown envelope fields rejected at restore. Every row was checked against `src/replay.ts` and against live export/restore behaviour (89 probe assertions: canonical-form refusals, mutual-exclusion and check-order precedence, fractional `maxAgeMs` truncation, secret shapes and precedence, the exact-expiry restore boundary, tampered versus malformed `expiresAt`, per-label expiry resolution, empty-map option blind spots on both sides, copied-envelope acceptance without `expectedLabels` and refusal with it, unexpected-before-missing ordering, atomic rejection, and counter restart). Documentation only; no code or test changes, and the test count is unchanged.

- Benchmark now covers the pure Signature-Agent parse and validation paths (backlog #1766): the Web Bot Auth member's sign/verify rows (#1639) bundle parsing and URI validation with ed25519 cryptography, so the gateway-side costs were invisible — two new rows price them directly, `extractSignatureAgent (2 members)` (one pass extracts both members of a fixed two-member dictionary and re-pins each label's value, the absent `invalidReason`, and the two-field result shape) and `assertSignatureAgentUri (3 URIs)` (one pass validates three fixed `https` URIs, one per sign-side caller). Outside timing the rows pin the refusal halves: absence and parameterized-member-ignored reads, the legacy bare-String form, non-https/non-String/malformed members named with their pinned reasons, and the guard's caller-named refusal for non-https, relative, empty and non-string values. Measured 2026-12-15 the rows came in at 67,410 ops/sec (14.83 µs/op) and 664,961 ops/sec (1.50 µs/op) in this run. The JWKS fetchTimeoutMs bench row's server-side request pins now allow at most one counted fetch per attempt (a client abort can precede the loopback server-side count on a loaded host); the client-side `refreshFailures` pins stay exact. A mutation check confirms the self-checks pin the rows: changing one pinned expected value makes the bench exit 1 with the extractSignatureAgent self-check error (restored afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Direct test pins for the `VerifyErrorOptions` construction shape (backlog #1763): `VerifyErrorOptions` is the options bag every throwing entry point fills in before raising a `VerifyError`, but its shape was previously exercised only implicitly, so the error surface could drift without any alarm — and writing the pins surfaced exactly that drift (see Fixed below). The new `test/verifyErrorOptions.test.ts` (18 tests) pins the full field set through a `Required<VerifyErrorOptions>` fixture (adding an interface field breaks compilation until it is pinned here), every field's verbatim passthrough onto the instance, the exact enumerable own-key set in declaration order (`code`, `reason`, `label`, `keyId`, `alg`, `nonce`, `tag`, `signatureAgent`, `created`, `expires`, `verifyResults`, `name`), `message === reason` with `name` `"VerifyError"` and the matching stack first line, code and reason as independent passthroughs (no code-to-message rewriting), omitted and explicitly-`undefined` optionals reading as `undefined` with the key still present, the `signatureAgent` passthrough including the rejected member string on `INVALID_SIGNATURE_AGENT`, `verifyResults` as a detached array copy (elements shared, `[]` distinct from absent), construction snapshotting the options bag, the `Error`-subclass/`isVerifyError` surface, and both JSON shapes (full and minimal). Three end-to-end pins close the loop through `verifyRequestOrThrow`: a tampered Signature-Agent throws `SIGNATURE_MISMATCH` carrying the evil wire claim with every wire field and no `verifyResults`, a hand-minted http member throws `INVALID_SIGNATURE_AGENT` carrying the rejected string, a missing `signature-input` throws with every optional `undefined`, and the success identity carries the same wire fields. The README Error codes section gains the `VerifyErrorOptions` construction table (every field, the `""`-label rule for failures no single label owns, the present-but-undefined and JSON-omission rules). Two mutation checks in an isolated scratch copy confirm the pins bite: removing the `signatureAgent` assignment turns 7 of 18 red, and removing the `verifyResults` copy turns the detached-copy pin red (scratch removed afterwards). Test count 3562 -> 3580.

- Direct test pins for `BodyInput` digest equivalence (backlog #1760): the body shapes every digest entry point accepts — `string | Buffer | Uint8Array` — promised to hash the same bytes for the same content, but no test locked the three forms against each other, so a normalization drift (a string encoded as something other than UTF-8, a `Uint8Array` view hashing its whole backing store) would have surfaced only as unexplained `BODY_DIGEST_MISMATCH` failures in production. The new `test/bodyInputDigest.test.ts` (17 tests) pins each form against hand-pinned golden values, not merely against the other forms: a JSON payment body under sha-256 and sha-512 through both `contentDigest` and the legacy `digest`, the sha-512 default, the empty body in all three forms, a multibyte UTF-8 body (accented latin, an astral emoji, CJK; byte length pinned at 41 against its shorter UTF-16 length so the fixture cannot pass vacuously), binary bytes a UTF-8 string cannot express as `Buffer` and `Uint8Array`, a subarray hashing only its viewed slice and a `byteOffset` window hashing only its window, `bodyToBuffer` passing a `Buffer` through by identity while copying a `Uint8Array` detached from its backing store, and the named refusals for non-`BodyInput` shapes. Four end-to-end pins close the loop: a request signed with one form verifies against each other form of the same bytes, and one flipped byte in the `Uint8Array` form still fails with `BODY_DIGEST_MISMATCH`, so the equivalence is byte-exactness rather than leniency. The README's Body binding bullet now states the `BodyInput` contract explicitly. Test count 3545 -> 3562; no library code changes.

- Direct test pins for the `ParsedSignatureInput` return shape and the `ResolveComponentOptions` registry contract (backlog #1757): `parseSignatureInput` is the parse layer every verifier path rebuilds from and the CLI demo exposes its result directly, but its shape was previously exercised only implicitly, so a refactor could drift the field set, the absent-parameter semantics, or the order/case preservation rules without any alarm. The new `test/parsedSignatureInput.test.ts` (21 tests) pins the exact three-field return shape in order (`label`, `componentIds`, `params`), the full six-parameter set with pinned values and types, parameter keys following wire order, absent parameters being truly absent (key not present, reading yields `undefined`, a parameterless member parsing to `{}`), covered-component order with bases and parameter names lowercased while parameter values and parameter order stay verbatim, unknown parameters consumed but never surfacing, quoted-string unescaping, integer parameters carried as read at the parse layer, the empty-list `[]` parse, per-label selection with the label echoed verbatim, whitespace insensitivity, fresh detached results across parses, and a signer-minted `Signature-Input` parsing to the exact pinned shape. Six further pins lock `ResolveComponentOptions` through its two entry points: omitted/empty registries keeping the Dictionary → List → Item trial order, a registered field parsing only as its registered type (with the exact `;sf` refusal for a Dictionary value registered as a List), case-insensitive registry field names, `;key` failing closed for List registrations with the exact named message while Dictionary registrations and unregistered fields select normally, plain and `;bs` components ignoring the registry, and the parsed shape feeding `buildSignatureBase` under the options. The README gains a "Signature-Input parse types" section tabulating `ParsedSignatureInput`, `SignatureParams`, and `ResolveComponentOptions` field by field, including the absent-key rule and the registry's `;sf` / `;key`-only reach. A mutation check in an isolated scratch copy confirms the pins bite: reversing the parsed `componentIds` order turns seven of the new tests red (scratch removed afterwards). Test count 3524 -> 3545; no library code changes.

- The README gains adapter option type tables (backlog #1754): the three option shapes behind the Node/fetch adapters — `FromNodeRequestOptions`, `FromNodeResponseOptions`, and `FromFetchResponseOptions` — had their fields and absent-value behaviour only in JSDoc, so a new block after the `fromFetchResponse` walkthrough tabulates every field: the request adapter's single `scheme` option (explicit value over the `:scheme` pseudo-header over the TLS-socket inference, case-insensitive and lowercased but never trimmed, non-HTTP values refused before URL assembly, the check still running — and the host requirement still enforced — for absolute-form request URLs, an empty `:scheme` refusing instead of falling back), the response adapters' request-identity fields (`request` taking precedence with the explicit pair ignored unvalidated, the pair's string guard and cannot-determine boundary, the bound request's `method` / `url` trusted as a `RequestLike` beyond the presence check, pair values taken verbatim and unparsed), and the fetch-only `finalUrl` (replacing the adapted URL while the `;req` binding stays on the sent request, type-guarded even with a bound request, empty or method-less uses landing on the cannot-determine error, the value itself unparsed) — plus the shared rules the prose left scattered: the pair path attaching no request so a covered `;req` component fails with `SIGNATURE_BASE_BUILD_FAILED`, the guard order (message shape, status, option types, `finalUrl`, cannot-determine), omitted and `null` option bags behaving identically with unknown fields ignored at runtime, `fromFetchRequest` taking no options at all, and body/trailers never being options (positional body, message-carried trailers). Every row was checked against `src/nodeHttp.ts` and against live adapter behaviour (scheme precedence and refusals, absolute-form handling, request/pair precedence and type guards, `finalUrl` replacement, guard ordering, and a signed `;req` round-trip through both the bound-request and pair paths). Documentation only; no code or test changes, and the test count is unchanged.

- The README gains a "Memoize key resolver types" section (backlog #1751): the two shapes behind `memoizeKeyResolver` — `MemoizeKeyResolverOptions` and the returned `MemoizedKeyResolver` — had their defaults, validation rules, and attached surface only in JSDoc (the `stats()` counting rules were already tabulated under "Stats types"), so a new section after "JWKS key store option types" tabulates them: the three options with their defaults (`ttlSec` 300, `maxEntries` 10,000, the wall clock) and validation rules (finite-positive TTL with fractional values accepted and the strictly-before expiry boundary, positive-integer capacity, function-typed `now` whose every reading must be finite), with the semantics the prose left scattered — room made only on insertion into a full cache, expired entries reclaimed in recency order stopping at one free slot before any LRU eviction, a hit refreshing recency without extending the TTL, non-full insertions sweeping nothing, the fixed construction-check order (resolver, then `ttlSec`, `maxEntries`, `now`), extra options ignored at runtime while a `null` options value throws a `TypeError` before validation, and per-wrapper process-local independence. The return-shape table pins the callable surface: the `keyId` used verbatim (case-sensitive, untrimmed) as the cache key, a hit returning the identical `KeyObject` instance, a miss counted before the resolver runs, `undefined` and thrown resolutions never cached (an expired entry reclaimed on that read stays reclaimed), the throw propagating unchanged from the memoizer while `verifyRequest` converges it to `VERIFICATION_ERROR` without the resolver's error text and an `undefined` return to `KEY_RESOLUTION_FAILED`, `stats()` as a fresh detached snapshot that throws under a broken clock, and `clear()` reading the clock before it resets anything. A closing paragraph records the async twin's shared shape (`MemoizeAsyncKeyResolverOptions` / `MemoizedAsyncKeyResolver`, same fields, defaults, and validation under the `memoizeAsyncKeyResolver` message prefix) and its three async-only differences: single-flight joiners counting as misses, the TTL running from resolution completion with a mid-flight clock break rejecting instead of caching, and `clear()` winning over an in-flight resolution. Every row was checked against `src/keys.ts` and against live wrapper behaviour (all construction refusals and their order, the default TTL and 10,000-entry bound exercised at full scale, hit/miss/unknown/throwing lookup paths with instance identity, the exact expiry boundary and hit-does-not-extend rule, LRU recency, expired-before-LRU reclamation, the one-slot reclamation stop, bad-clock survival of entries and counters across lookup/`stats()`/`clear()`, verbatim `keyId` handling, per-instance independence, the `verifyRequest` verdicts, and the async single-flight, completion-time TTL, clear-wins, and mid-flight clock paths). Documentation only; no code or test changes, and the test count is unchanged.

- The README gains a "JWKS key store option types" section (backlog #1748): the three option shapes behind `JwksKeyStore` — `JwksKeyStoreOptions`, `JwksRefreshOptions`, and `JwksAutoRefreshOptions` — had their defaults and validation rules only in JSDoc, so a new section after "JWKS document types" tabulates every field: the eleven store options with their defaults (`ttlSec` 300, `maxBodyBytes` 1,048,576, `fetchRetries` 0, `fetchBackoffMs` 1000, `fetchMaxRetryDelayMs` 60,000, the rest unset or defaulting to the global fetch / wall clock / `setTimeout` sleep) and validation rules (finite-positive TTLs, positive-integer timeout and body cap, non-negative-integer retries, function-typed `fetchImpl` / `now` / `sleepImpl`, boolean `requireHttps` refused over `http:` at construction), with the semantics the prose left scattered — `max-age` only shortening the TTL, the inclusive `maxStaleSec` boundary and its `staleResolutions` counting, the two-layer body limit and its `json()`-only blind spot, the redirect check passing unchecked when no final `url` is reported, retries limited to network errors / 5xx / 429 with `Retry-After` capped and malformed headers falling back to the fixed backoff, and the same options configuring the `restore()` / `fromSnapshot()` / `fromSignedSnapshot()` stores. The refresh table pins the single `signal` field: a pre-aborted `refresh()` throws with `stats()` unmoved while `refreshIfStale()` returns `false`, a mid-flight abort cancels the default fetch (winning over the `fetchTimeoutMs` deadline), interrupts retry waits, and counts once as a failure, a custom `fetchImpl` never receives the signal so its in-flight fetch completes and the abort lands before the swap, and a single-flight joiner's own signal is ignored. The auto-refresh table pins `onError` (tick failures reported, absent or throwing handlers swallowed so the timer never raises) and `setIntervalImpl` (the `unref`-once / `clear` handle contract), plus the `intervalMs` validation, the second-start refusal, and the returned `stop()` semantics (idempotent, own-timer only, `clear()` stops the timer, an in-flight tick still installs its snapshot). Every row was checked against `src/jwks.ts` and against live store behaviour (all constructor refusals, TTL shortening and the advisory resolve, the cutoff boundary and counters, the NaN-clock refusal, body-limit and redirect paths, retry/backoff/`Retry-After` recordings including the HTTP-date form, timeout and abort precedence against a loopback hang, pre-aborted and mid-flight aborts, single-flight joining, and the timer handle lifecycle). Documentation only; no code or test changes, and the test count is unchanged.

- The README gains a "JWKS document types" section (backlog #1745): the document layer above the single-key JWK shapes — `JwksDocument`, `JwksDocumentEntry`, `JwksDocumentKey`, and `BuildJwksDocumentOptions` — had their shapes only in JSDoc, so a new section after "JWK key types" tabulates the document, entry, and options shapes and the five-member union (each public shape plus its mandatory `kid` and fixed JWA `alg` literal: `EdDSA` / `ES256` / `ES384` / `ES512` / `PS512`), with the rules the prose left scattered: a member is exactly the bare exporter output plus `kid` and `alg` in that member order (usage members first when `includeUsage` is on; the bare helpers and the snapshot shape stay `alg`-free, and no member ever carries `d` or `k`), the RSA `PS512` label not fencing the key (`rsa-v1_5-sha256` verifies under the same published key, since refresh accepts either RSA value), input order preserved while resolution is by `kid`, the empty-array `{ keys: [] }` build, extra entry/options properties ignored at runtime with inputs never mutated, and the build-time refusal set (non-array entries, empty or duplicate `kid`, secret and private keys, unsupported shapes, malformed options). Every row was checked against `src/keys.ts` and against live builder/store output (member sets and order, decoded lengths, the `includeUsage` annotation, all refusal messages, the five-family store round-trip, the RSA v1.5-under-PS512 verification, and the reordered-document verification). Documentation only; no code or test changes, and the test count is unchanged.

- The README gains a "Stats types" section (backlog #1742): the three observability snapshots — `JwksKeyStoreStats`, `MemoizeKeyResolverStats`, and `ReplayCacheStats` — had their counting rules only in JSDoc, so a new section after the argument guards tabulates every field with its counting trigger: the JWKS table (once-per-`refresh()`-call counting across single-flight and retries, a 304 counting as a successful refresh and as both `conditionalRefreshes` and `notModified`, `duplicateKids` counting repeats in installed documents and restores only, stale refusals as a subset of misses), the memoizer table (raw `size` including unswept expired entries, throwing resolvers and async single-flight joiners counting as misses, expired-on-read counting as an eviction), and the replay table (live-only `size`, hits as detected replays that never extend the window, expired re-records as misses rather than evictions, `has()` / `release()` moving no counter) — plus a same-name comparison table for the two cache snapshots (`size` raw vs live-only, `hits` as the good outcome vs the bad one, the expired-on-read eviction asymmetry) and the lifetime rules (counters absent from snapshots, JWKS restores keeping the count while replay restores restart it, `clear()` resetting all three, cache `stats()` throwing on a broken clock while the JWKS one reads none). Every row was checked against `src/jwks.ts`, `src/keys.ts`, and `src/replay.ts` and against live counter readings (304 and duplicate-`kid` refreshes, stale refusal, expired-entry paths on both caches, async joiner misses, restore and clear behaviour). Documentation only; no code or test changes, and the test count is unchanged.

- The README gains verified-handler and signed-response type tables (backlog #1739): the handler narrative in the Quickstart described the receive→verify loop but never collected the shapes behind it, so a new block after the fetch-handler walkthrough tabulates `VerifiedRequestHandler` (the callback signature, `result.ok` always `true`, the multi-label aggregate with an empty `label` and `perLabelResults` in wire order), `CreateVerifiedHandlerOptions` and its async twin `CreateVerifiedHandlerOptionsAsync` (the `Omit<…, "label">` difference between the sync and async `verifyAllLabels` shapes, response signing staying synchronous), and `VerifiedHandlerSignResponseOptions` (`SignResponseOptions` minus `request`, which the wrapper supplies) — with the field rules the prose left scattered: `maxBodyBytes` defaulting to `DEFAULT_MAX_BODY_BYTES` (1,048,576) as a creation-time-checked positive integer with the 413-before-verification boundary, `signResponse` / `signResponses` mutual exclusion with the empty-array and duplicate-label creation refusals, buffered signing with 500 `INTERNAL_ERROR` and nothing unsigned on the wire, and the `verifyAllLabels` 401 codes (`MISSING_REQUIRED_LABEL`, `MISSING_SIGNATURE_INPUT`, the first failing label's code) plus the creation-time rejection of an empty `requiredLabels`. A second table covers the response types: `HttpResponseLike` (the input shape, array/undefined header values, `;tr`-only trailers), `SignedHttpResponse` (headers narrowed to `Record<string, string>`, input never mutated, `coveredComponents` as the detached copy of the list actually written — the appended label's own list after `addResponseSignature`), and `IncomingResponseLike` (`statusCode` as the field `@status` binds, `rawTrailers` precedence over `trailers`). Every row was checked against `src/nodeHttp.ts` and `src/response.ts` and against live signing output (header narrowing, the detached `coveredComponents` copy, the appended-label list). Documentation only; no code or test changes, and the test count is unchanged.

- The README gains a "JWK key types" section (backlog #1736): the eleven JWK shapes — `Ed25519PublicJwk` / `Ed25519PrivateJwk`, the P-256 / P-384 / P-521 public and private EC shapes, `RsaPublicJwk` / `RsaPrivateJwk`, and `HmacJwk` — each with its `kty` / `crv` literals, required members, and decoded byte lengths (32-byte ed25519 and P-256 members, 48-byte P-384, 66-byte P-521, the RSA CRT set `n`/`e`/`d`/`p`/`q`/`dp`/`dq`/`qi`), plus the two exporter option shapes `ExportPublicKeyJwkOptions` and `ExportSymmetricKeyJwkOptions`. The section records the boundary rules the prose previously left scattered: `use: "sig"` and `key_ops: ["verify"]` appear on public and symmetric shapes only with `includeUsage: true` and never on the exported private shapes, the bare RSA JWK carries no `alg`, and the symmetric `alg` option sets the secret-length floor (`"HS256"` → ≥ 32 bytes, `"HS512"` → ≥ 64 bytes) while an omitted `alg` leaves the member out of the JWK. Every row was checked against the interface definitions in `src/keys.ts` and against live exporter output (member sets, decoded lengths, the `includeUsage` annotation, the HS512 floor refusal, and the empty-`kid` refusal). Documentation only; no code or test changes, and the test count is unchanged.

- Direct test pins for the Signature-Agent helper surface (backlog #1733): the Web Bot Auth wire-shape helpers in `src/signatureAgent.ts` — `isHttpsUri`, `assertSignatureAgentUri`, `assertSignatureAgentLabel`, `serializeSignatureAgentMember`, `coversSignatureAgentComponent`, `isSignatureAgentCovered`, `appendSignatureAgentMember`, and `extractSignatureAgent` — were previously reached only indirectly through the sign/verify paths, so their own contracts had no direct pin. The new `test/signatureAgentHelpers.test.ts` (19 tests, imported from `src/signatureAgent.ts` directly since the helpers are not part of the public export surface) pins the `signature-agent` header constant, the https-only URI rule (scheme/host case normalized by the URL parser, surrounding whitespace trimmed by it, non-https/relative/malformed refused), both sign-side guards with their exact caller-named messages (`null` named explicitly, the label guard refusing uppercase labels that cannot be dictionary member keys), member serialization with `\"`/`\\` escapes round-tripping through the extractor, the sign-side coverage check binding the field by base name in bare, quoted, parameterized, and case-variant spellings while refusing lookalike names, the §5.2.2 attribution rule (bare field and the label's own `;key` member attribute; another label's member, a case-mismatched key value, and `;sf`/`;bs`/`;req` forms do not), member merging with its duplicate-label and non-dictionary refusals, and the extractor's four paths — absent, present-but-empty named invalid, the legacy bare-String form (parameters ignored, non-https echoed with its reason, unterminated reported never thrown), and the Dictionary form per label (parameters ignored per the draft, non-String members named invalid, another label's invalid member isolated) — plus case-insensitive header lookup and array-value joining. A mutation check confirms the pins bite: temporarily admitting `http` in `isHttpsUri` turns four of the new tests red (restored afterwards). Test count 3505 -> 3524; no library code changes.

- Direct test pins for the Dictionary Structured Field splitter (backlog #1730): `parseDictionaryEntries` — the parser the Signature-Agent paths are built on (`extractSignatureAgent` / `appendSignatureAgentMember`) — was previously reached only indirectly through the Signature-Agent verify path, so its own contract had no direct pin. The new `test/parseDictionaryEntries.test.ts` (12 tests, imported from `src/structuredFields.ts` directly since the helper is not part of the public export surface) pins the per-member `{key, value, params}` shape in wire order, parameter names in wire order with values excluded from both `params` and `value` (the `params.length` rule the Signature-Agent ignore-with-parameters behaviour rests on), bare-key members serializing as `?1` with and without parameters, inner lists keeping item parameters inside the strict `(...)` value while list parameters land in `params`, the strict serialization of every bare-item kind (integer leading zeros dropped, decimals padded to three fractional digits, string escapes round-tripping, Display Strings re-serialized after percent-decoding), optional-whitespace tolerance, the full dictionary key charset, duplicate keys reported in wire order with first-wins lookup, and the named refusals — empty/whitespace-only values, trailing characters and trailing commas, uppercase keys and parameter names, the legacy bare-String form refused as a dictionary, and non-string values rejected by the shared named guard (`null` named explicitly). A mutation check confirms the pins bite: reversing the parameter order in an isolated scratch copy turns two of the new tests red (scratch removed afterwards). Test count 3493 -> 3505; no library code changes.

- Direct test pins for the legacy `Digest` algorithm guard (backlog #1727): `assertDigestAlg` — the RFC 3230 guard that admits only `sha-256` / `sha-512` before any hashing runs — was previously reached only indirectly through `digest()`, so its own rejection surface had no direct pin, unlike its `assertContentDigestAlg` twin. The new `test/assertDigestAlg.test.ts` (8 tests, imported from `src/digest.ts` directly since the guard is not part of the public export surface) pins the two accepted names with the assertion narrowing feeding `digest()` cast-free, the weak/unknown rejections (`md5`, `sha-1`, `sha-384`, `sha-224`), uppercase and mixed-case spellings, the empty string and padded spellings, the non-string rejections (`undefined`, `null`, numbers, boolean, object, array) — each with its exact named message — the received-value rendering at the end of every message, an item-by-item agreement check against `assertContentDigestAlg` over a 20-value corpus (both guards accept or refuse every value together, messages mirroring modulo the header prefix), and that `digest()` refuses a bad `alg` with the guard's own message verbatim. A mutation check confirms the pins bite: temporarily admitting `md5` in the guard turns the new tests red (restored afterwards). Test count 3485 -> 3493; no library code changes.

- Benchmark now covers the default-limit guard paths (backlog #1724): the two default caps — `DEFAULT_MAX_SIGNATURE_LENGTH` (65,536 bytes, verify side) and `DEFAULT_MAX_BODY_BYTES` (1,048,576 bytes, handler side) — had tests and demo segments but no throughput rows, so two new rows price them — `verifyRequest DEFAULT_MAX_SIGNATURE_LENGTH (64KiB signature)`, one ed25519 `verifyRequest` over a `signature` header of exactly 65,536 bytes (the `sig1` member plus an unreferenced `pad` dictionary member sized to reach the cap) under the real default with no explicit limit option, and `createVerifiedFetchHandler DEFAULT_MAX_BODY_BYTES (scaled 1KiB)`, one in-process fetch-handler delivery of a signed body of exactly 1,024 bytes under an explicit scaled-down `maxBodyBytes` of 1,024 (the 1 MiB default applies the same boundary at full scale, pinned by `test/defaultMaxBodyBytes.test.ts`, and the scaled fixture keeps the bench from buffering a megabyte per pass) — each self-checking the accepted verdict on every measured pass. The boundary sizes are hand-pinned literals with both exported constants pinned to the same literals outside timing, where the one-past halves are asserted too: a 65,537-byte signature header is refused with `SIGNATURE_TOO_LARGE` and its pinned reason before any parsing or crypto, and a 1,025-byte body is answered 413 `BODY_TOO_LARGE` before verification with the business handler never called. Measured 2026-12-13 the rows came in at 4,920 ops/sec (203.25 µs/op) and 3,681 ops/sec (271.63 µs/op) in this run. A mutation check confirms the self-checks pin the rows: changing one pinned rejection reason makes the bench exit 1 with the default-cap self-check error (restored afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the sign-side identifier cap boundary paths (backlog #1721): the `MAX_TAG_LENGTH` / `MAX_COVERED_COMPONENTS` rows (#1703) priced two of the four sign-side caps, so two new rows complete the set — `signRequest MAX_KEY_ID_LENGTH (256-char keyId)`, one ed25519 `signRequest` with a 256-character `keyId`, and `signRequest MAX_NONCE_LENGTH (256-char nonce)`, one with a 256-character `nonce` — `created` pinned, guard, signature-base build and crypto together, self-checked on every pass against the emitted `signature-input` shape, with both boundary signatures verified outside timing and the pinned keyId / nonce echoed. The boundary sizes are hand-pinned literals with the exported constants pinned to the same literals outside timing, where the one-past halves are asserted too: a 257-character keyId and a 257-character nonce are refused with the exact named messages before any crypto runs, the input headers byte-identical after the refusals. Measured 2026-12-13 the rows came in at 9,015 ops/sec (110.93 µs/op) and 11,341 ops/sec (88.18 µs/op) in this run. A mutation check confirms the self-checks pin the rows: changing one pinned rejection message makes the bench exit 1 with the sign-side cap self-check error (restored afterwards). The same change hardens the `JwksKeyStore.refresh (fetchTimeoutMs 10, loopback hang)` row's outside-timing pins against host load: the priming and recovery refreshes retry, bounded and counted, when they reject with the pinned timeout error (on a loaded host even the loopback round trip can miss the 10ms deadline), and the pins expect the counted request/failure totals instead of assuming a quiet host; the timed passes' server-side fetch count becomes an upper bound (at most one fetch per pass — a client-side abort can fire before the loopback request is counted server-side on a loaded host, observed as 1 fetch counted over 2 passes), with the exact per-pass proof carried by the `refreshFailures` counter. The README Benchmarks prose, table, and measurement-date footnote gain the rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- The CLI demo gains a structured-field type registry segment (backlog #1718): `lookupStructuredFieldType` and `assertStructuredFieldTypes` — the registry contract behind every `;sf` / `;key` component — had unit tests but no demo, and the `;sf` segments reach the registry only through sign/verify, so its own rules were never visible. The demo now closes by calling both helpers directly on a fixed three-field registry (one field per RFC 9651 type, under mixed-case keys): each field resolves under a differently-cased spelling, an unregistered field and a no-registry lookup both return `undefined` and keep the Dictionary → List → Item trial order, the legal registry passes validation under the `signRequest` context, an illegal type (`"dict"`) is refused by name at validation time and a direct lookup of that entry fails closed with its own pinned message instead of falling back, and one field mapped under two spellings (`"X-Payment-Quota"` / `"x-payment-quota"`) is refused as a case-duplicate. Every expectation is a hand-pinned literal, never derived from the helpers under test, and the segment throws if a lookup or a refusal message drifts. Two new demo tests pin the registry, corpus, refusals, golden lines, segment order, and double-run determinism (test count 3483 -> 3485); no library code changes.

- The CLI demo gains a header-length precheck segment (backlog #1715): `checkSignatureHeaderLengths` — the pre-parse gate every verify entry point runs on the raw signature headers — had unit tests (#1394) but no demo, and the length-limit (#1700) and default-limit (#1709) segments reach it only through `verifyRequest`, so its own verdict shape was never visible. The demo now closes by calling the gate directly on fixed header pairs at explicit 96-byte caps: both headers exactly at the caps pass with an `undefined` verdict (not an ok result), one byte over the input or the signature cap returns the named `SIGNATURE_INPUT_TOO_LARGE` / `SIGNATURE_TOO_LARGE` verdict with its pinned reason instead of throwing, the input verdict wins when both headers are over, a 96-character input carrying one two-byte `é` measures 97 UTF-8 bytes and is refused the same way, missing headers pass untouched (absence stays the caller's `MISSING_*` checks to report), and the real 65,536-byte default boundary is walked at the gate. Every size and reason is a hand-pinned literal, never derived from the constants or the gate under test, and the segment throws if a fixture size or a verdict drifts. Two new demo tests pin the fixtures, verdicts, golden lines, segment order, and double-run determinism (test count 3481 -> 3483); no library code changes.

- The CLI demo gains a foundation segment (backlog #1712): `coveredComponentKey` and `bodyToBuffer` had unit tests and benchmark rows (#1679) but no demo, so a caller could not see the identity key a covered entry collapses to or the bytes a body form hashes as. The demo now closes by deriving identity keys for a fixed corpus — plain, quoted, upper-cased, whitespace-padded and `;req` / `;bs` / `;key="…"` parameterized entries, the quoting/case variants collapsing onto one key while `;req` and the two `;key` values stay distinct — and by normalizing the same 31-byte payment body from its string, `Buffer` and `Uint8Array`-subarray forms to one hand-pinned hex, the `Buffer` passing through as the same object and the subarray copying only its viewed slice (a copy probe pins that mutating a view afterwards cannot rewrite bytes already copied). Every expectation is a hand-pinned literal, never derived from the helpers under test, and the segment throws if a key or a hex form drifts. Two new demo tests pin the corpus, keys, hex forms, golden lines, segment order, and double-run determinism (test count 3479 -> 3481); no library code changes.

- The CLI demo gains a default-limit segment (backlog #1709): `DEFAULT_MAX_SIGNATURE_INPUT_LENGTH` (65,536 bytes) and `DEFAULT_MAX_BODY_BYTES` (1,048,576 bytes) had tests and a constants table but no demo, so the demo now walks both defaults — a `signature-input` header of exactly 65,536 bytes (a covered header name padded to reach the cap) signs and verifies, one byte past it is refused at verification with `SIGNATURE_INPUT_TOO_LARGE` before any parsing or crypto, and the body boundary is shown at a scaled-down explicit `maxBodyBytes` of 64 bytes through `createVerifiedFetchHandler` (a signed 64-byte body reaches the business handler, a 65-byte body is answered 413 `BODY_TOO_LARGE` before verification, the same boundary the 1 MiB default applies at full scale). The boundary sizes are hand-pinned literals, never derived from the constants, so a mutated default cannot resize the fixtures to match. Two new demo tests pin the constants, verdicts, refusal wording, golden lines, segment order, and double-run determinism (test count 3477 -> 3479); no library code changes.

- Benchmark now covers the verify-all unknown-option guard (backlog #1706): `VERIFY_ALL_OPTION_KEYS` was the one option allowlist without a throughput row — the sign/verify pair got theirs in #1685 — so a new row, `assertNoUnknownOptions verify-all (1 set)`, prices the fail-closed scan `verifyAllLabels` / `verifyAllLabelsAsync` run before any other validation: one measured op checks a fixed 12-key verify-all option set (shared verify fields plus the per-label maps) against the longest of the three allowlists, self-checking on every pass that the legal fixture passes. Outside timing the row pins the other halves: a misspelled per-label safety option (`requireNoncesByLabel`) and the single-label `label` key — deliberately absent from the verify-all allowlist — are rejected with the pinned named error, an unknown key set to `undefined` still counts as present, and a known per-label key set to `undefined` and an empty set pass. Measured 2026-12-12 the row came in at 567,737 ops/sec (1.76 µs/op). A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing one pinned rejection message makes the bench exit 1 with the verify-all self-check error (scratch removed afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the sign-side cap boundary paths (backlog #1703): two new rows price signing exactly at the caps — `signRequest MAX_TAG_LENGTH (256-char tag)`, one ed25519 `signRequest` with a 256-character `tag` on the default coverage, and `signRequest MAX_COVERED_COMPONENTS (64)`, one ed25519 `signRequest` covering 64 pad headers — `created` pinned, guard, signature-base build and crypto together, self-checked on every pass against the emitted `signature-input` shape. The boundary sizes are hand-pinned literals with the exported constants pinned to the same literals outside timing, where the one-past halves are asserted too: a 257-character tag and 65 covered components are refused with the exact named messages before any crypto runs, the input headers byte-identical after the refusals, and both boundary signatures verify. Measured 2026-12-12 the rows came in at 12,382 ops/sec (80.77 µs/op) and 2,602 ops/sec (384.25 µs/op). A mutation check confirms the self-checks pin the rows: changing one pinned rejection message makes the bench exit 1 with the sign-side cap self-check error (restored afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- The CLI demo gains a length-limit segment (backlog #1700): the `MAX_KEY_ID_LENGTH` / `MAX_NONCE_LENGTH` sign-side caps (256 characters) and the `DEFAULT_MAX_SIGNATURE_LENGTH` verify-side cap (65,536 bytes) had tests and a constants table but no demo, so the demo now signs and verifies with a keyid and nonce exactly at the caps, shows one character past either refused at signing with the pinned message, and shows a signature header one byte past the default cap refused at verification with `SIGNATURE_TOO_LARGE` before any parsing or crypto. The boundary lengths are hand-pinned literals, never derived from the constants, so a mutated cap cannot resize the fixtures to match. Two new demo tests pin the constants, verdicts, refusal wording, golden lines, segment order, and double-run determinism (test count 3475 -> 3477); no library code changes.

- `DEFAULT_MAX_BODY_BYTES` is now pinned by tests (backlog #1697): every existing `maxBodyBytes` test passed an explicit small cap, so the default 1 MiB flood bound that handlers, fetch handlers, and `verifiedFetch` inherit when the option is never set had no name-level pin and a careless edit to the constant would have moved it silently. Three new tests in `test/defaultMaxBodyBytes.test.ts` pin the constant to its literal 1,048,576 value and walk the no-option path at exactly that literal size — a signed body of exactly 1 MiB verifies through `createVerifiedFetchHandler` with no `maxBodyBytes` option, and a body one byte over is answered 413 `BODY_TOO_LARGE` before verification with the business handler never called. The fixture sizes are literals, not derived from the constant, so a mutated constant cannot resize them to match; a mutation check in an isolated scratch copy (doubling the constant) turns two of the three tests red. Test count 3472 -> 3475; no library code changes.

- The README gains an "Argument guards" table (backlog #1694): the five public `assert*` shape guards — `assertObjectParam`, `assertStringParam`, `assertStringArrayParam`, `assertLabelShape`, and `assertNoDuplicateCoveredComponents` — each with what it guards and the exact rejection condition, checked against `src/components.ts` and `src/sign.ts`. The parameter guards had bench rows but no documented contract, and the label/duplicate guards had no README mention at all, so wrapper authors applying the same checks had to read the source. The table also records the boundary cases: arrays are not objects, `null` is named explicitly, an empty string and an empty list pass, labels must be parseable tokens, and duplicate detection uses the normalized component identity key. Documentation only; no code or test changes.

- Benchmark now covers the parameter shape-guard paths (backlog #1691): three new rows price the guards every entry point runs before dereferencing its arguments — `assertObjectParam (4 objects)`, `assertStringParam (4 strings)` and `assertStringArrayParam (2 lists)` — one measured op checking four fixed request/options/headers objects, four fixed field-value/label strings, or two fixed lists (four component ids and three header values), with caller/param names mirroring real call sites and the legal fixtures self-checked on every pass. Outside timing the rows pin the other halves: null, an array and a bare string are not objects; null and a number are not strings, with null named explicitly; a non-array and a list carrying a non-string element are not string arrays, the offending element named by index; an empty list and an empty string pass. Measured 2026-12-12 the rows came in at 3,205,734 ops/sec (0.31 µs/op), 3,335,042 ops/sec (0.30 µs/op) and 1,832,482 ops/sec (0.55 µs/op). A mutation check in an isolated scratch copy confirms the self-checks pin the rows: changing one pinned rejection message makes the bench exit 1 with the parameter-guard self-check error (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- The README gains a verified-fetch type-surface table (backlog #1688): the public types behind `verifiedFetch` and the fetch handler wrapper — `VerifiedFetchOptions`, `VerifiedFetchSignOptions`, `VerifiedFetchVerifyOptions`, `VerifiedFetchInit`, `VerifiedFetchRedirect`, `VerifiedFetchFn`, `VerifiedFetchResponse`, `VerifiedFetchResult`, `VerifiedFetchHandler`, and `CreateVerifiedFetchHandlerOptions` (with its async twin) — each with its key fields and a one-line purpose, checked field by field against `src/verifiedFetch.ts` and `src/nodeHttp.ts`. The function itself was documented, but none of these type names appeared in the README, so callers wiring sign/verify options or reading the result shape had to read the source types. Documentation only; no code or test changes.

- Benchmark now covers the `assert*` option-guard paths (backlog #1685): two new rows price the guards every entry point runs before any other validation — `assertNoUnknownOptions (2 sets)`, one measured op scanning a fixed 8-key sign-side option set against `SIGN_OPTION_KEYS` and a fixed 10-key verify-side set against `VERIFY_OPTION_KEYS`, and `assertCoveredComponentsShape (2 lists)`, one measured op shape-checking the fixture's 4-entry request coverage and a 3-entry response coverage carrying `@status` — self-checking on every pass that both legal fixtures pass. Outside timing both rows pin the other halves of the contracts: a misspelled safety option on either side (`requireNonces`, `maxSignatureAge`) is rejected with the pinned named error while an empty set and a known key set to `undefined` pass; a non-array covered list, an empty entry and a non-string entry are named errors under the caller's own name; and the sibling `assertNoDuplicateCoveredComponents` / `assertLabelShape` guards reject a repeated component (including the quoted/upper-cased spelling) and a label containing a space, while distinct parameterized forms and a token label pass. Measured 2026-12-11 the rows came in at 586,856 ops/sec (1.70 µs/op) and 4,699,189 ops/sec (0.21 µs/op). A mutation check in an isolated scratch copy confirms the self-checks pin the rows: changing one legal fixture option key to a typo makes the bench exit 1 with the `assertNoUnknownOptions` self-check error (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- The README gains a "Key generation" table (backlog #1682): every key-material generator exported from the package entry point — `generateEd25519KeyPair`, `generateP256KeyPair`, `generateP384KeyPair`, `generateP521KeyPair`, `generateRsaPssKeyPair`, `generateRsaV15KeyPair`, and `generateHmacSecret` — with its key material (curve or 2048-bit RSA modulus, HMAC length floors), the RFC 9421 `alg` value it is minted for, and the public JWK shape its matching exporter emits, each value checked against `src/keys.ts`. The P-384, P-521, and RSA v1.5 generators previously had no README mention at all, so callers checking supported curves or padding had to read the source or demo. The prose also records that the two RSA generators mint identical material distinguished only by the `alg` parameter, and that `generateHmacSecret` returns a `Buffer` to wrap with `secretKey()`. Documentation only; no code or test changes.

- Benchmark now covers the `coveredComponentKey` and `bodyToBuffer` foundation paths (backlog #1679): two new rows price the public helpers every sign and verify pays before any cryptography — `coveredComponentKey (10 cases)`, one measured op deriving the identity key for a fixed ten-entry corpus (plain, quoted, upper-cased, whitespace-padded and `;req` / `;bs` / `;key="…"` / `;sf` / `;tr` parameterized forms), self-checking on every pass against hand-pinned keys, and `bodyToBuffer (3 forms)`, one measured op normalizing the same 31-byte fixture body from its string, `Buffer` and `Uint8Array`-subarray forms, self-checking on every pass against hand-pinned hex with the `Buffer` form pinned to pass through by identity. Outside timing both rows pin the other halves of the contracts: non-string covered entries and invalid body shapes are named configuration errors, `@method` and `@method;req` stay distinct identities while quoting/case variants collapse onto one key, an empty body is zero bytes, a non-ASCII string encodes as UTF-8, and the `Uint8Array` form is a copy. Measured 2026-12-11 the rows came in at 228,053 ops/sec (4.38 µs/op) and 960,871 ops/sec (1.04 µs/op). A mutation check in an isolated scratch copy confirms the self-checks pin the rows: changing one pinned identity key makes the bench exit 1 with the `coveredComponentKey` self-check error (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- The README gains an "Exported constants" table (backlog #1676): all 13 public constants exported from the package entry point — the header/body size caps (`DEFAULT_MAX_SIGNATURE_INPUT_LENGTH`, `DEFAULT_MAX_SIGNATURE_LENGTH`, `DEFAULT_MAX_BODY_BYTES`), the covered-component and sign-parameter length caps (`MAX_COVERED_COMPONENTS`, `MAX_TAG_LENGTH`, `MAX_NONCE_LENGTH`, `MAX_KEY_ID_LENGTH`), the key-strength floors (`MIN_RSA_MODULUS_BITS`, `MIN_HMAC_SECRET_BYTES`, `MIN_HMAC_SHA512_SECRET_BYTES`), and the unknown-option allowlists (`SIGN_OPTION_KEYS`, `VERIFY_OPTION_KEYS`, `VERIFY_ALL_OPTION_KEYS`, with their full key lists) — each with its current value checked against the source and a one-line purpose, so callers no longer have to read the source to find a default limit or an accepted option name. Documentation only; no code or test changes.

- The CLI demo gains an async or-throw segment (backlog #1673): `verifyAllLabelsOrThrowAsync` / `verifyResponseOrThrowAsync` — the exception-flow entry points an async server middleware actually calls — had tests and bench rows but no demo, so the demo now verifies the dual-signed request over an async `keyResolver` (asked for `demo-key-1`, then `gateway-key-1`, in wire order), shows a one-byte body tamper throwing the first label's `VerifyError` (`BODY_DIGEST_MISMATCH` on `sig1`, both labels failing in the attached `verifyResults`), and runs the response side over the dual-signed settlement response (merchant identity returned through its own async resolver; a 200 -> 500 status flip throws `SIGNATURE_MISMATCH`). Two new demo tests pin the constants, resolver order, verdicts, thrown codes, golden lines, segment order, and double-run determinism (test count 3470 -> 3472); no library code changes.

- The CLI demo gains a streaming-digest segment (backlog #1670): `contentDigestStream` / `digestStream` — the chunked hashing path for large bodies — had tests and bench rows but no demo, so the demo now feeds a fixed body as three chunks (14/18/24 bytes, splitting inside tokens) through an async iterable, prints both streamed digests byte-identical to the buffered `contentDigest` / `digest` over the whole body, and shows the signer emitting exactly the streamed digest as its `content-digest` header before the request verifies. Two new demo tests pin the constants, chunk split, digest equivalence, golden lines, segment order, and double-run determinism (test count 3468 -> 3470); no library code changes.

- `VerifyAllOptions.expectedSignatureAgentByLabel` adds the per-label form of the `Signature-Agent` pin (backlog #1667): in multi-party verification a label in the map is checked against its own agent-directory `https` URI, and any other label falls back to the global `expectedSignatureAgent`, so a merchant and a gateway publishing keys under different directories can each be pinned to their own — the identity counterpart to `expectedKeyIds` and `expectedTags`, which already had per-label maps. Each map value is held to the global pin's rule (an absolute `https` URI) and validated before any header is read, on both `verifyAllLabels` and `verifyAllLabelsAsync`; a malformed map or value is a named caller configuration error, the new key is registered in `VERIFY_ALL_OPTION_KEYS` so the unknown-option guard accepts it, and the response side inherits the map through `VerifyAllResponseOptions`. Writing the response-side test surfaced a pre-existing gap the same commit fixes: `addResponseSignature` never merged the appended label's `Signature-Agent` member into the header (unlike `addSignature`), so a second response signature minted with `signatureAgent` covered a `signature-agent;key="<label>"` member that was never emitted and could not verify; it now carries the merged dictionary exactly as the request side does. Ten new tests in `test/expectedSignatureAgentByLabel.test.ts` pin the contract: each label pinned to its own directory, swapped URIs failing both labels with pinned reasons, per-label override with global fallback, unchanged global-only behavior, an absent-label entry ignored, non-`https` and malformed-map configuration errors, the unknown-option guard accepting the new key while still rejecting a typo, async parity including the async configuration error, and response-side inheritance. A mutation check (per-label resolution ignoring the map) turns four of the new tests red; restored, all pass. `npm test` now runs 3468 tests (3458 + 10), `tsc --noEmit` is clean.

- The CLI demo gains a Signature-Agent segment (backlog #1664): the Web Bot Auth member from #1639 had tests and bench rows but no demo, so the demo now signs with `signatureAgent: "https://keys.example.com/jwks.json"`, prints the emitted `signature-agent` header and its `signature-agent;key="sig1"` coverage, verifies and prints the echoed `VerifyResult.signatureAgent`, then shows swapping the covered member refused with `SIGNATURE_MISMATCH` and a non-https agent URI refused on the sign side. Two new demo tests pin the constants, verdicts, golden lines, segment order, and double-run determinism (test count 3456 -> 3458); no library code changes.

- `JwksKeyStore.fromSignedSnapshot(envelope, secret, url, opts?)` adds the signed cold-start entry point (backlog #1661): a process restarting from a persisted signed envelope previously had to construct an empty store purely as a restore target for the instance `restoreSignedSnapshot`, while the unsigned form already had the static `restore`/`fromSnapshot` pair and `ReplayCache` already had both signed statics. The new static builds the store for `url` and restores the envelope into it in one call, so the returned store resolves and verifies immediately with no network access, staleness counting from the snapshot's original `fetchedAtSec` and the endpoint retained for later `refresh()` calls. `opts` is the exported `JwksFromSignedSnapshotOptions` — the store configuration (`fetchImpl`/`ttlSec`/`maxStaleSec`/`now`/…, validated exactly like the constructor's) merged with the signed-restore options; the two shapes share the one `now` clock (unix seconds), so a single injected clock both judges the envelope's `expiresAt` and runs the returned store. Validation is identical to the instance restore — authenticity first (unknown envelope field, unsupported version, malformed or mismatched MAC, wrong or empty secret), then envelope expiry (boundary inclusive), then strict snapshot validation — and any defect, including an invalid url or options, throws a descriptive error with no store produced, so a tampered or expired envelope can never partially install. The envelope format is unchanged: envelopes exported before this entry point existed restore through it as-is. Eight new tests in `test/jwksSignedSnapshot.test.ts` pin the contract: the export → JSON round-trip → static cold start verifying all three key types offline with zeroed stats, tampered envelope and wrong/empty secret rejection, expiry judged by the opts clock with the inclusive boundary, `maxStaleSec` gating resolution from `fetchedAtSec`, endpoint/`fetchImpl` retention proven by a later `refresh()`, invalid url/options named errors, Buffer-secret parity with the instance restore, and constructor defaults with no opts. A mutation check (removing the delegated restore) turns six of the new tests red; restored, all pass. `npm test` now runs 3456 tests (3448 + 8), `tsc --noEmit` is clean.

- `VerifyAllOptions.allowEmptyCoveredComponentsByLabel` adds the per-label form of the empty covered-component escape hatch (backlog #1658): in multi-party verification a label in the map is checked against its own `allowEmptyCoveredComponents` boolean, and any other label falls back to the global flag, so tolerating one legacy label's empty coverage (`sig1=();…`) no longer forces the global escape hatch open for every label. A mapped value overrides the global one in both directions — `true` tolerates that label only, and `false` keeps that label strict even when the global flag is `true` (nullish fallback, so a mapped `false` is honored, not treated as absent). Each value must be a boolean and the map itself a label→boolean object; anything else is a named caller configuration error thrown before verification, so a truthy non-boolean can never silently open the hatch for a label. The rejection reuses `EMPTY_COVERED_COMPONENTS` at the same pre-crypto check position (a rejected empty label never records its nonce), the new key is registered in `VERIFY_ALL_OPTION_KEYS` so the unknown-option guard accepts it, `verifyAllLabelsAsync` honors the map identically, and the response side inherits it through `VerifyAllResponseOptions`. Nine new tests in `test/allowEmptyCoveredComponentsByLabel.test.ts` pin the contract: per-label `true` tolerating only its label, per-label `false` overriding a global `true`, unchanged global-only behavior in both directions, unmapped-label fallback (including a map entry for an absent label), non-boolean values and malformed maps throwing named errors, the unknown-option guard accepting the new key while still rejecting a typo, async parity (including the async configuration error), and response-side inheritance. `npm test` now runs 3448 tests (3439 + 9), `tsc --noEmit` is clean.

- `VerifyOptions.expectedSignatureAgent` pins the Web Bot Auth agent directory (backlog #1655): after the cryptographic check passes, the `Signature-Agent` member attributed to the signature — the member it binds as this label's agent member (bare `signature-agent`, or `signature-agent;key="<label>"`, the draft's §5.2.2 coverage rule) — must equal the pinned `https` URI, or verification fails with the new code `SIGNATURE_AGENT_MISMATCH`, the identity counterpart to `expectedKeyId`'s key pin and `expectedTag`'s protocol pin. A signature with no member fails the pin, and so does a member the signature never bound that way: an unattributed member is unauthenticated wire content, not the signer's claim, so it cannot satisfy the pin even when its URI matches exactly. The check runs after the `INVALID_SIGNATURE_AGENT` validity check (a covered but malformed member still reports that code) and after crypto (a forgery still reports `SIGNATURE_MISMATCH`); the wire member is echoed on `signatureAgent` either way, so rejections stay auditable. The expected value itself must be an absolute `https` URI — anything else is a caller configuration error thrown before any header is read, on `verifyRequest`, `verifyRequestAsync`, `verifyAllLabels`, and `verifyAllLabelsAsync` (the response side inherits through delegation). The pin is global in `verifyAllLabels` — there is no per-label map yet — and unset means no check, so existing callers are unaffected. Eleven new tests in `test/expectedSignatureAgent.test.ts` pin the contract: the matching pin, the different-URI mismatch with pinned reason and echoed member, the missing member, the unattributed member that cannot satisfy the pin, the forged signature still reporting `SIGNATURE_MISMATCH`, the non-`https` configuration errors, the unset default, the async twin, the response-side inheritance, the `verifyAllLabels` global form, and the covered-but-invalid member keeping `INVALID_SIGNATURE_AGENT`. `npm test` now runs 3439 tests (3428 + 11), `tsc --noEmit` is clean.

- Benchmark now covers the `Signature-Agent` sign/verify paths (backlog #1654): two new rows measure the Web Bot Auth member landed in #1639 — `signRequest (ed25519, Signature-Agent)`, one measured op signing the shared payment fixture with `signatureAgent: "https://keys.example.com/jwks.json"` (a plain dictionary member with no parameters, as the current -01 draft requires; the backlog item was written against the -00 draft's `type=jwks_uri` member parameter, and there is no parameterized member to time because -01 removed member parameters and this library's signer mints none), self-checking on every pass that the minted `signature-agent` header is exactly the pinned member and the covered list binds it with `signature-agent;key="sig1"`, and `verifyRequest (ed25519, Signature-Agent)`, one measured op verifying the same pinned fixture, self-checking on every pass that the result is ok, the echoed `signatureAgent` is the pinned URI, and the member is covered. Outside timing both rows pin the other halves of the contract: swapping the covered member URI for another `https` URI is rejected with `SIGNATURE_MISMATCH` on both sides, a non-`https` URI is refused at sign time with the pinned configuration error, and a signature minted without the member still verifies with `signatureAgent` reported as `undefined`, since the member is opt-in. Measured 2026-12-10 the rows came in at 11,751 ops/sec (85.10 µs/op) and 5,539 ops/sec (180.54 µs/op) — the sign row above the same run's plain ed25519 sign row (9,536 ops/sec) and the verify row about level with the same run's plain ed25519 verify row (5,211 ops/sec), the expected shape for one small dictionary serialization and one echo comparison under ed25519 crypto, with the sign-side gap within the shared host's run-to-run noise. A mutation check in an isolated scratch copy confirms the self-checks pin the rows: changing the pinned echoed URI in the verify assertion makes the bench exit 1 with the `verifyRequest Signature-Agent` self-check error (scratch removed afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifyResponse` `requireStatus` path (backlog #1647): two new rows measure the opt-in status-presence gate — the accepting row (`verifyResponse requireStatus`, the `@status`-covering fixture under `requireStatus: true`) and the rejecting row (`verifyResponse requireStatus (reject)`, the status-less fixture under the same option, priced apart because the policy check fires before the signature base is rebuilt and before any crypto work runs). One measured op verifies one pinned ed25519 fixture with `requireStatus: true`, self-checking on every pass that the result is ok and `@status` is covered (accept) or exactly `{ ok: false, code: "MISSING_STATUS" }` with the pinned reason (reject); outside timing each row pins the other half of the contract, so neither measured path can be an empty one, and the same status-less response still verifies with the option unset, since the requirement is opt-in. The status-less fixture is signed over `content-digest` only, because `signResponse` with its default coverage always binds `@status` and cannot mint a status-less signature at all. Measured 2026-12-09 the rows came in at 4,481 ops/sec (223.15 µs/op) and 126,069 ops/sec (7.93 µs/op) — the accepting row about 14% slower than the same run's plain `verifyResponse` row (5,227 ops/sec), within the shared host's run-to-run noise, and the rejecting row about 28x the accepting row, the expected shape for a pre-cryptographic rejection. A mutation check in an isolated scratch copy confirms the self-checks pin the rows: changing the pinned expected reason from "... requireStatus is set" to "... is unset" makes the bench exit 1 with the `benchmarkVerifyResponseRequireStatus` self-check error (scratch removed afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `contentDigestStream` / `digestStream` streaming digest paths (backlog #1643): two new rows measure the streaming twins of the buffered `contentDigest` row — `contentDigestStream` (sha-512) and the legacy-`Digest` `digestStream` (sha-256) — over three fixed corpora (an empty stream, the shared 31-byte fixture body as a single chunk, and a 1 MiB body delivered in 32 chunks of 32 KiB), rotating one corpus per measured op. One measured op is one complete streaming hash, self-checked on every pass against a pinned literal for that corpus; each op builds a fresh async generator (single-use, exactly like a real request stream). Every expected value is a literal — never derived from `contentDigest` / `digest` at bench time — so a streaming bug that drops or reorders a chunk cannot hide behind a tautological check; the 1 MiB values were computed with `node:crypto` and cross-checked byte-for-byte against `openssl dgst -sha512/-sha256`, and the empty-stream values against `openssl dgst` over `/dev/null`. Measured 2026-12-09 the rows came in at 1,418 ops/sec (705.29 µs/op) and 2,500 ops/sec (399.96 µs/op). A mutation check in an isolated scratch copy confirms the self-checks pin the rows: changing the pinned expected sha-512 digest for the 1 MiB corpus makes the bench exit 1 with the `benchmarkContentDigestStream` self-check error (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- `Signature-Agent` interoperability with the IETF Web Bot Auth draft (backlog #1639): `SignOptions.signatureAgent` mints a Structured Fields Dictionary member `label="https://…"` on the `Signature-Agent` header and appends `signature-agent;key="<label>"` coverage unless the caller already covers the field; `VerifyResult.signatureAgent` echoes the wire member for the verified label, including on failure results, so rejections stay auditable. A present but malformed header, a non-string member, or a non-`https` member fails with the new code `INVALID_SIGNATURE_AGENT`, checked after the cryptographic check and after keyid/tag pinning, so a forged signature still reports `SIGNATURE_MISMATCH`. The check and the attribution both follow the draft's §5.2.2 coverage rule: they apply only when the signature binds the field as this label's agent member (bare `signature-agent`, or `;key="<label>"`) — a header the signature never bound that way (not covered, or covered only via a serialization form such as `;sf`) is ignored, not rejected or attributed, so pre-existing `;sf` users of the header name keep verifying. A member carrying parameters is ignored and treated as absent, per the draft; the legacy bare-String form is accepted and attributed to the covering label; a member for another label is not attributed to this label. The sign side requires an absolute `https` URI (empty, relative, non-string, and `http://` values fail fast), and a label that cannot be a lowercase RFC 8941 dictionary key is refused when `signatureAgent` is set. Directory/JWKS fetching is deliberately out of scope: the library never fetches the header URI itself. Spec drift, recorded honestly: the backlog item was written against the draft's -00 text, which had a member `type` parameter (`directory` / `jwks_uri` / `cimd`) and listed a `type=jwks_uri` round-trip in its acceptance list; the implementation follows the later -01 semantics instead, where members must not carry parameters and a verifier must ignore a parameterized member — verified against the draft text fetched 2026-12-09 (section 5.2.1: "Dictionary members MUST NOT carry parameters. A verifier MUST ignore a member that carries parameters."). Twenty-two new tests in `test/signatureAgent.test.ts` pin the contract — the sign→verify round-trip and `;key` coverage, URI tampering, the sign-side rejections, the verify-side non-`https` rejection, the absent header, the parameterized-member ignore, the legacy bare-String attribution, multi-label members, the invalid dictionary-key label, no duplicate coverage when the caller already covers the field, the malformed header (bare-covered) and the uncovered-malformed ignore, the other-label-only member, the non-string member, `verifyRequestOrThrow`, merging with a pre-set other-label member, the two §5.2.2 attribution pins (a well-formed uncovered member, and a member covered only under another label's key), and the response round-trip — plus one existing demo test updated for the new `signatureAgent: undefined` identity field. `npm test` now runs 3428 tests (3406 + 22), `tsc --noEmit` is clean. Two mutation checks in isolated scratch copies confirm the pins hold: neutralizing the `https` gate makes exactly the four https-gate tests fail (18/22 pass), and removing the coverage gate from the `INVALID_SIGNATURE_AGENT` rejection makes exactly the three scoping pins fail (the uncovered-malformed ignore and the two `;sf` round-trips in `test/structuredFieldDateDisplayString.test.ts`; scratch copies removed afterwards).

- Streaming content digests (backlog #1636): `contentDigestStream(stream, alg?)` and the legacy `digestStream(stream, alg)` hash an `AsyncIterable<Uint8Array>` chunk by chunk with `node:crypto` `createHash`, so a signer can digest a body too large to hold whole in memory — the result is byte-identical to `contentDigest` / `digest` over the same bytes, including an empty stream hashing like an empty body, and a Node `Readable` qualifies as the stream. A non-async-iterable stream, a non-`Uint8Array` chunk, or an unsupported algorithm is a caller configuration error (thrown, fail-fast); an error thrown mid-stream rejects with the stream's own error. Both are signing-side / gateway-side primitives only: `signRequest` and `verifyRequest` still need the whole body, and `verifiedFetch` does not stream-verify. Seventeen new tests in `test/contentDigestStream.test.ts` pin the contract — sha-512/sha-256 parity with the buffered helpers at several chunk boundaries (including one-byte chunks and a 2 MiB body pulled in exactly 32 chunks), the `Readable` shape, subarray slicing, empty-stream parity, and the rejection shapes. `npm test` now runs 3406 tests (3389 + 17), `tsc --noEmit` is clean. A mutation check in an isolated scratch copy confirms the pins hold: expecting the sha-256 digest from the sha-512 streaming test makes exactly that test fail (16/17 pass, scratch removed afterwards).

- `verifyResponse` gains an opt-in `requireStatus` (backlog #1633): `VerifyResponseOptions.requireStatus` (and the async twin on `VerifyResponseOptionsAsync`) rejects a response signature that does not cover `@status` with the new code `MISSING_STATUS` — a signature binding only `content-digest` verifies under any status code, so a 200-signed body could be replayed onto a 500 response. The check runs before the signature base is rebuilt and before any crypto work, like `requiredComponents`, so a forged status-less signature reports `MISSING_STATUS` rather than `SIGNATURE_MISMATCH`; a quoted `"@status"` from a foreign signer counts, while `@status;req` does not (it binds the triggering request's status, not the response's); a non-boolean value is a caller configuration error (fail-fast). The multi-label side composes through the global `requireStatus` and the per-label `requireStatusByLabel` map on `VerifyAllResponseOptions` / `VerifyAllResponseOptionsAsync` (a mapped value overrides the global flag in both directions, exactly like `requireNonceByLabel`), and `verifiedFetch` passes the option through untouched since its `opts.verify` is `VerifyResponseOptions`. Default behavior is unchanged (`false` / unset means no check), and there is no request-side twin: a request signature can never cover `@status`. Twenty new tests in `test/verifyResponseRequireStatus.test.ts` pin the gate on all four entry points plus the `verifyResponseOrThrow` and `verifiedFetch` passthroughs — the single-label rejection (code, reason, and wire fields), default-off and explicit-false pass-throughs, the tampered-status `SIGNATURE_MISMATCH` regression, the policy-before-crypto ordering on a forged signature, the no-body shape, the `@status;req` non-satisfaction, the unsigned-response `MISSING_SIGNATURE_INPUT` precedence, fail-fast on non-boolean values (global and per-label map, including a malformed map), the per-label isolation and global-override semantics, and the quoted-`"@status"` foreign wire fixture (hand-built with the exported `buildSignatureBase` / `signatureInputValue` helpers, since this library's own signer never emits the quoted form). `npm test` now runs 3389 tests (3369 + 20), `tsc --noEmit` is clean.

- Tests pin the global `candidateKeys` rotation list shared by two labels (backlog #1620): eleven new tests in `test/verifyAllCandidateKeys.test.ts` cover the one rotation branch the per-label `candidateKeysByLabel` tests never reached — one list, tried in order with first-full-pass semantics, per label. Merchant signs with the first candidate and gateway with the second, so each label lands on a different entry of the same list, on both the request side (`verifyAllLabels`, six tests) and the response side (`verifyAllResponseLabels`, five tests): both labels verify with the shared list; removing one label's key from the list rejects only that label with `SIGNATURE_MISMATCH` while the other still verifies; an empty global list throws the pinned configuration error; and `candidateKeys` together with a static `key` throws the pinned mutual-exclusion error. The tests also pin the real precedence rule the backlog item misstated: a `candidateKeysByLabel` entry *replaces* the global list for its label (it does not throw when combined with it) — verified against `src/verify.ts:3866` (`candidateKeysByLabel?.[label] ?? candidateKeys`) and the existing fallback test in `test/candidateKeysByLabel.test.ts`, which already passes both options at once — so a mapped-to-a-wrong-key merchant fails while the unmapped gateway still verifies off the global list. `npm test` now runs 3369 tests (3358 + 11), `tsc --noEmit` is clean. A mutation check in an isolated scratch copy confirms the pins hold: changing the pinned expected `SIGNATURE_MISMATCH` in the gateway-removal test to `VERIFICATION_ERROR` makes exactly that test fail (10/11 pass, scratch removed afterwards).

- `verifiedFetch` gains a `maxRedirects` redirect cap (backlog #1617): `VerifiedFetchOptions.maxRedirects` is a non-negative integer that bounds how many redirects `"follow"` chases — `0` refuses the first 3xx — where before the count was the underlying fetch's own (undici's 20), invisible to the caller, so a settlement callback that looped or bounced through open redirects could burn twenty hops before anything said no. When set, the helper takes over following itself: it passes `"manual"` to the fetch implementation and walks the chain hop by hop, counting each 3xx with a usable `location` header, and rejects with `verifiedFetch: redirect limit exceeded after <n> redirect(s) — the response at <url> redirects to <url>; raise opts.maxRedirects to follow further` instead of silently truncating the chain. The same signed request (method, headers, body) is re-sent unchanged to each hop — exactly what the default fetch does when it follows on its own — and verification still anchors on the request this call signed. A 3xx with no `location` header, one whose `location` cannot be parsed as a URL, and any non-redirect 3xx (e.g. 304) end the chain and are verified as the final response, the same as `"manual"` would hand them back. A `maxRedirects` passed with `"error"` or `"manual"` is a configuration error, thrown before any network happens — a cap on a policy that never follows is a caller contradiction, not a silent no-op — as is any non-integer or negative value; omitting it keeps the implementation's own limit. A configured `timeoutMs` bounds the whole redirect chain, not each hop, and each hop's body is read under the `maxBodyBytes` cap and discarded. Honest limit, documented in the JSDoc: the cap counts only hops the helper itself follows — a `fetchImpl` that follows redirects on its own, ignoring the `"manual"` it is passed, bypasses the count. Ten new tests in `test/verifiedFetchMaxRedirects.test.ts` pin the contract: cap 0 refuses the first 302 with the pinned wording and never hits the target, a two-hop chain follows within a cap of 2 with the signed headers on every hop and the landing response verified, one hop over a cap of 1 rejects with the pinned wording and never hits the next hop, four illegal values throw before any network, the cap with `"error"` / `"manual"` is a configuration error before any network, the fetch implementation receives `"manual"` under the cap and `"follow"` without it, a location-less 302 and an unparseable-location 302 are verified as the final response, a 304 with a location is not followed, and the cross-origin refusal still runs after a followed redirect. `npm test` now runs 3358 tests (3348 + 10), `tsc --noEmit` is clean. A mutation check in an isolated scratch copy confirms the wording pin: changing the pinned expected `after 1 redirect(s)` to `after 9 redirect(s)` makes the over-cap test fail (scratch removed afterwards).

- CLI demo gains an asynchronous throwing-verification segment (backlog #1616): `verifyRequestOrThrowAsync` / `verifyAllResponseLabelsOrThrowAsync` (#1472 / #1447) finally have an end-to-end demo — the four async throwing twins had benchmark rows (#1496 / #1499) and tests, but the demo only showed the sync `verifyRequestOrThrow` / `verifyAllResponseLabelsOrThrow` segments and the async `verifyRequestAsync` segment, never the "async verification failure throws" call shape. A fixed ed25519 key signs one request and one settlement response (the response covers `@status` and `content-digest`): the request verifies through `verifyRequestOrThrowAsync` (identity returned, label `sig1`, pinned keyid / nonce / `created`), the response through `verifyAllResponseLabelsOrThrowAsync` (one ok label), and the same response with `@status` flipped 200 -> 500 throws a `VerifyError` with `SIGNATURE_MISMATCH`, the thrown error's attached `verifyResults` matching a `verifyAllResponseLabelsAsync` contrast pass exactly. Only keyids, nonces and outcomes are printed, never key material, so the four new lines are byte-identical across runs. Two new demo tests pin the segment (identity / per-label results / thrown code, label, keyid, alg, nonce and attached `verifyResults`, plus the printed lines and their byte-identical double run). `npm test` now runs 3348 tests (3346 + 2), `tsc --noEmit` is clean.

- Benchmark now covers the `verifyAllResponseLabels` requireCreatedByLabel/requireExpiresByLabel path (backlog #1615): a new `verifyAllResponseLabels requireCreatedByLabel/requireExpiresByLabel (2 labels)` row measures the per-label freshness-existence form a multi-party receiver runs on the settlement-callback path when each signer must bound its own signature differently — the response-side twin of the request-side `verifyAllLabels requireFreshnessByLabel` row, and the last `VerifyAllOptions` per-label map pair with a request-side row but no response-side row (the existing response verify rows pass no freshness requirement, so the per-label map resolution and the post-cryptographic presence check were never a measured cost on the response side; the response path forwards to `verifyAllLabels`, so the gates were known to work but never priced on the response path). One measured op verifies three dual-label fixtures signed outside timing with `created` / `expires` pinned over the same settlement response fixture as the plain `verifyAllResponseLabels` row (merchant ed25519 + gateway hmac-sha256, `created` pinned at 1700000000, `expires` 600 seconds later, verified at the injected `created + 60`): the fully dated dual (both labels ok, with the pinned `created` / `expires` returned), the no-created-merchant dual (merchant exactly `MISSING_CREATED` with the pinned reason while the fully dated gateway label still verifies), and the no-expires-gateway dual (gateway exactly `MISSING_EXPIRES` with the pinned reason while the fully dated merchant label still verifies). Outside timing the row pins the opt-in halves: both undated duals verify with no option passed, and explicit `merchant: false` / `gateway: false` map entries likewise let them through. The merchant no-created fixture is hand-built with `buildSignatureBase` + `signatureInputValue` + a raw ed25519 sign over the exact `RequestLike` shape `verifyResponse` synthesizes internally, because `signResponse` always mints `created`; the gateway no-expires fixture needs no hand-building, since `expires` is never auto-minted. Measured 2026-12-08 it came in at 1,484 ops/sec (674.06 µs/op) — about 3.0x slower than the same run's plain `verifyAllResponseLabels` row (4,491 ops/sec), the expected shape for three duals per measured op instead of one, and in the same band as the same run's `replayCacheByLabel` response row (1,972 ops/sec); about 1.5x faster than the same run's request-side twin (997.7 ops/sec), also expected since the response fixture pays one ed25519 verify per dual plus a cheap HMAC while the request-side twin pays two ed25519 verifies per dual. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned expected `MISSING_CREATED` code to `SIGNATURE_MISMATCH` in the measured-pass assertion makes the bench exit 1 with the `benchmarkVerifyAllResponseLabelsRequireCreatedExpiresByLabel` self-check error (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `JwksKeyStore.refresh` `fetchTimeoutMs` timeout path (backlog #1614): a new `JwksKeyStore.refresh (fetchTimeoutMs 10, loopback hang)` row measures the fail-closed cost a gateway pays when its JWKS publisher goes quiet mid-refresh — one measured op refreshes a primed one-key store against a real loopback `http` server that holds the response (never a byte) under a pinned `fetchTimeoutMs` of 10ms, self-checking on every pass that the refresh rejects with exactly `JwksKeyStore: JWKS fetch timed out after 10ms`, makes exactly one fetch, counts exactly one more `stats().refreshFailures` and no more `stats().refreshes`, and leaves the snapshot and freshness untouched with the primed kid still resolving; the fetch and failure counts are pinned again after timing to exactly warmup + timed passes, so the row cannot be measuring a path that skips the timeout. Outside timing the row pins the priming refresh (one fetch, the kid resolves, exactly one `stats().refreshes`) and that a plain refresh afterwards still succeeds under the same `fetchTimeoutMs` configuration, so a timeout never wedges the store — the normal endpoint under the same deadline is the proof the row only prices the hung path. The 10ms deadline is a bench-only pin, not the demo's 50ms tiny deadline: at 50ms the standard 3,200 passes would cost ~160s of wall clock for a row whose number is the deadline floor, while 10ms keeps the row bounded at ~32s and still sits well above Node's ~1ms timer granularity (the same call the `verifiedFetch timeout` row makes); the timeout path itself is deadline-agnostic, and the unit tests pin the 50ms behaviour verbatim. Measured 2026-12-08 it came in at 94.1 ops/sec (10625.75 µs/op), against 93.9 ops/sec for the same run's `verifiedFetch timeout` row — the same 10ms deadline floor, and the expected shape: each pass pays the deadline wait, so the row prices the hung-endpoint bound, not CPU. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned expected timeout message to `JwksKeyStore: JWKS fetch timed out after 999ms` in the measured-pass assertion makes the bench exit 1 with the `benchmarkJwksRefreshFetchTimeout` self-check error (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `createVerifiedHandler` / `createVerifiedHandlerAsync` keyResolver paths (backlog #1613): two new rows measure the keyResolver twins of the loopback receive paths — the same pinned signed POST over the same loopback server as the static-key handler rows, except the key comes from a counting resolver over a fixed `keyid`→key map (the current gateway keyid plus one retired keyid), the shape a gateway runs while rotating keys. The sync row's resolver returns the key directly; the async row's yields one `setImmediate` tick first, the JWKS / Vault / KMS hop a gateway pays per delivery. One measured op sends the pinned POST and awaits the full 200 response, self-checking the 200 status and the exact body (keyid `gateway-key`, label `sig1` on the async row) on every pass; the counting resolver must be called exactly once per measured op, and the handler- and resolver-call counts are pinned after timing, so neither row can be measuring a path that skips the lookup or resolves twice. Outside timing both rows pin the fail-closed half: a delivery signed under an unknown keyid is answered 401 `KEY_RESOLUTION_FAILED` with the exact error body and never reaches the business handler, and the sync row additionally pins that a delivery signed under the retired keyid still verifies with that keyid returned, so the map resolves by `keyid` rather than by position. Measured 2026-12-08 the sync row came in at 2,400 ops/sec (416.69 µs/op) against 2,144 ops/sec for the same run's plain signed row, and the async row at 2,178 ops/sec (459.12 µs/op) against 1,810 ops/sec for the same run's plain async row — both rows land above their static-key twins in this run, within the shared host's run-to-run noise (the same run's plain signed row itself measured 2,144 ops/sec against 2,021 ops/sec in the table), so neither row shows a systematic cost for resolving the key per delivery. A mutation check in an isolated scratch copy confirms the self-checks pin the rows: changing the pinned expected `KEY_RESOLUTION_FAILED` to `SIGNATURE_MISMATCH` in the unknown-keyid assertion makes the bench exit 1 with the `benchmarkCreateVerifiedHandlerKeyResolver` self-check error (scratch removed afterwards). The README Benchmarks prose, table, and measurement-date footnote gain both rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifyResponseAsync` keyResolver path (backlog #1612): a new `verifyResponseAsync keyResolver (2 keyids)` row measures the async twin of the `verifyResponse keyResolver (2 keyids)` row — the two-keyid counting-resolver shape a gateway runs on the response side when its keys live behind an async store (KMS, Vault, JWKS fetch), the last `VerifyResponseOptionsAsync` key-source form with a sync row but no async row (the sync `verifyResponse` keyResolver row prices the same walk, and `verifyResponseAsync` delegates to `verifyRequest` via the async verify path, so the rotation was known to work but never priced on the async response path). One measured op verifies a pinned ed25519 settlement response (the same 200 response fixture as the plain `verifyResponseAsync` row, signed outside timing with `created` pinned at 1700000000) through an async resolver that yields one `setImmediate` tick per lookup, alternating keyids by pass parity and self-checking ok and the returned `keyId` is the kid that fixture was signed under; the counting resolver must be called exactly once per measured op, and the total call count is pinned after timing, so the row cannot be measuring a path that skips the lookup or resolves twice. Outside timing the row pins the fail-closed half: a fixture signed under an unknown kid returns exactly `KEY_RESOLUTION_FAILED` with the pinned reason, and a throwing async resolver is contained to `VERIFICATION_ERROR` with the fixed reason `key resolver threw an error` — the resolver's own error text (a fake secret token in the bench) never reaches the verdict. Measured 2026-12-08 it came in at 5,562 ops/sec (179.78 µs/op), against 4,824 ops/sec for the same run's plain `verifyResponseAsync` row and 5,955 ops/sec for the same run's sync `verifyResponse keyResolver` row — above its plain async twin and about 7% under its sync twin, so the async resolver adds no visible steady-state cost beyond the verification it wraps; the gap either way is within the shared host's run-to-run noise (the plain async row itself moved from 1,757 ops/sec in the 2026-11-29 run to 4,824 here), and the per-pass self-check here is lighter than the plain row's exact covered-components comparison. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned expected `KEY_RESOLUTION_FAILED` to `SIGNATURE_MISMATCH` in the unknown-keyid assertion makes the bench exit 1 with the `benchmarkVerifyResponseAsyncKeyResolver` self-check error (scratch removed afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifyResponse` candidateKeys rotation (backlog #1611): a new `verifyResponse candidateKeys (2 keys)` row measures the single-label key-rotation form a receiver runs on the response side while a signer rolls keys — the last `VerifyOptions` key-source form with a request-side row but no response-side row (the request-side `verifyRequest candidateKeys (2 keys)` row prices the same walk, and `verifyResponse` delegates to `verifyRequest`, so the rotation was known to work but never priced on the response path). One measured op verifies a pinned ed25519 fixture (the same 200 settlement response as the plain `verifyResponse` row, signed outside timing with `created` pinned at 1700000000 under the new key) with `candidateKeys: [old, new]`, self-checking ok and the returned `keyId` is the pinned kid. Outside timing the row pins the walk: the same fixture against `[old]` alone returns exactly `SIGNATURE_MISMATCH`, the old-key fixture still verifies against `[old, new]`, a fixture signed under a retired key mismatches, the old-key fixture against a list the old key was removed from is rejected, an empty `candidateKeys` list throws the pinned configuration error, and `candidateKeys` together with `key` throws the pinned mutual-exclusion configuration error. Measured 2026-12-08 it came in at 3,116 ops/sec (320.97 µs/op), against 5,953 ops/sec for the same run's plain `verifyResponse` row — about 1.9x slower, the expected shape: one measured op pays one failed cryptographic attempt against the stale entry before the second candidate passes — and in the same band as the same run's request-side twin (2,903 ops/sec). A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned expected `keyId` in the measured assertion makes the bench exit 1 (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `ReplayCache.restoreSignedSnapshot` path (backlog #1608): a new `ReplayCache.restoreSignedSnapshot (4 live)` row measures the sealed single-label snapshot path a single-process verifier runs at startup to rebuild its replay cache from the HMAC-signed envelope — the signed twin of the existing `ReplayCache.fromSnapshot` row, which restores one unsigned envelope, and the single-label twin of the `exportSignedSnapshotsByLabel` row, which seals and restores two labels at once. One measured op restores the pinned signed envelope (sealed outside timing from the same fixed-clock source cache as the `fromSnapshot` row, four live nonces at pinned `seenAt` values 3,500, 30, 20 and 10 seconds before the export instant, under a 3,600-second TTL) under a clock frozen at the export instant, self-checking on every pass that the envelope is version 1 with a 64-hex MAC, the snapshot entries are exactly the hand-pinned list, the restored cache holds exactly four entries with zeroed counters, every restored nonce still reports a replay, and the hit counter advances by exactly four with zero misses. Outside timing the row pins the expired-at-restore drop (a restore under a clock advanced 200 seconds past the export instant drops exactly the oldest entry — by then 3,700 seconds old — whose nonce records as fresh again, while a surviving nonce still replays) and the fail-closed half (rewriting one entry nonce or one entry `seenAt` rejects with the pinned MAC-mismatch message, a wrong secret rejects the same way, and the input envelope is untouched by the failed restores). Measured 2026-12-08 it came in at 37,699 ops/sec (26.53 µs/op) — about 2.6x faster than the same run's `fromSnapshot` row (14,445 ops/sec), with no direction claimed (the host was loaded during this run; the same run's other rows also land well below their table values), and about 13.4x faster than the same run's `exportSignedSnapshotsByLabel` row (2,823 ops/sec), the expected shape for one envelope and one cache instead of two. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned expected hit count (4 to 5) in the measured assertion makes the bench exit 1 with the `restored replay counters` self-check error (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifyAllResponseLabels` requireTagByLabel path (backlog #1606): a new `verifyAllResponseLabels requireTagByLabel (2 labels)` row measures the per-label tag-presence form a multi-party receiver runs on the settlement-callback path when only one signer must carry a tag — the response-side twin of the request-side `verifyAllLabels requireTagByLabel` row, and the last `VerifyAllOptions` per-label map with a request-side row but no response-side row (the existing response verify rows pass no tag requirement, so the per-label map resolution and the post-cryptographic tag-presence check were never a measured cost on the response side; the response path forwards to `verifyAllLabels`, so the gate was known to work but never priced on the response path). One measured op verifies two dual-label fixtures signed outside timing with `created` pinned over the same settlement response fixture as the plain `verifyAllResponseLabels` row (merchant ed25519 + gateway hmac-sha256, `created` pinned at 1700000000, verified at the injected `created + 60`) with `requireTagByLabel: { merchant: true }`: the tag-carrying dual (both labels ok, merchant tag returned at its pinned value) and the tag-less-merchant dual (merchant exactly `MISSING_TAG` with the pinned reason while the unmapped gateway label still verifies by falling back to the unset global). Outside timing the row pins the other three halves of the contract: the same tag-less dual verifies with no option passed, an explicit `merchant: false` map entry likewise lets it through, and a differently-tagged merchant fixture still verifies (requireTag checks presence, never value). Measured 2026-12-07 it came in at 1,975 ops/sec (506.28 µs/op) — about 1.9x slower than the same run's plain `verifyAllResponseLabels` row (3,728 ops/sec), the expected shape for two duals per measured op instead of one, and in the same band as the same run's `replayCacheByLabel` response row (1,874 ops/sec), the other two-dual-per-op response row; about 1.5x faster than the same run's request-side twin (1,328 ops/sec), also expected since the response fixture pays one ed25519 verify plus a cheap HMAC per dual while the request-side twin pays two ed25519 verifies per dual. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned expected tag in the measured assertion makes the bench exit 1 (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifiedFetch` `responseBody: "text"` path (backlog #1605): a new `verifiedFetch responseBody "text" (signed POST, loopback)` row measures the explicit-text form of the single-label round trip — the same signed POST over loopback and the same signed settlement response, but with `responseBody: "text"` spelled out instead of omitted. The decode branch is the same one the single-label row times with the option omitted (the option defaults to `"text"`), so the row prices the exact call shape a settlement caller runs when it passes the option explicitly, not a new branch. One measured op self-checks on every pass that the body is the decoded string equal to the signed settlement body and that the verification identity is the pinned one (label `sig1`, the pinned gateway keyid / `ed25519` / nonce, the pinned `created`, covered `@status content-digest`). Outside timing the row pins both halves of the contrast: the same call with `responseBody: "bytes"` returns the identical bytes as a `Buffer`, and a delivery whose body was flipped after signing still throws `BODY_DIGEST_MISMATCH` under `responseBody: "text"` — verification still runs on the text path. Measured 2026-12-07 it came in at 663.1 ops/sec (1508.02 µs/op), against 698.7 ops/sec (1431.25 µs/op) for the same run's single-label text row — about 5% slower in this run; no direction is claimed for the explicit option, which adds no verification work, and the gap sits within the shared host's run-to-run noise (the same run's single-label text row itself measured 698.7 ops/sec against 948.3 ops/sec in the table, its bytes row 831.8 against 354.2). A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned expected body makes the bench exit 1 (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifyResponse` requireExpires gate (backlog #1602): a new `verifyResponse requireExpires` row measures the single-label expiry-presence form a receiver runs on the response side to refuse a settlement callback whose signature carries no bounded lifetime — the last `VerifyOptions` presence opt-in with a single-label request-side row but no response-side row (the request-side `verifyAllLabels requireCreatedExpiresByLabel` rows price the per-label map, not the single-label gate, and `verifyResponse` delegates to `verifyRequest`, so the gate was known to work but never priced on the response path). One measured op verifies a pinned ed25519 fixture (the same response fixture as the plain `verifyResponse` row, signed outside timing with `created` pinned at 1700000000 and `expires` pinned at 1700000600, a 600-second lifetime, verified at the injected `created + 60`) with `requireExpires: true`, self-checking ok and the returned `expires` is the pinned value. Outside timing the row pins the rejecting half: an expires-less response under the option returns exactly `MISSING_EXPIRES` with the pinned reason, and the same response still verifies with the option unset. Unlike `created`, `expires` is never auto-minted, so the expires-less fixture is an ordinary `signResponse` call with `expires` omitted — no hand-built base is needed. Measured 2026-12-07 it came in at 5,025 ops/sec (199.01 µs/op), in the same band as the same run's plain `verifyResponse` row (5,993 ops/sec) and the same run's `verifyResponse requireCreated` row (5,427 ops/sec) — about 16% slower than the plain row in this run, within the shared host's run-to-run noise, since the gate is a post-cryptographic presence check and adds no verification work. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned expected `expires` in the measured assertion makes the bench exit 1 (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifyResponse` requireCreated gate (backlog #1601): a new `verifyResponse requireCreated` row measures the single-label created-presence form a receiver runs on the response side to refuse a settlement callback whose signature carries no `created` timestamp — the last `VerifyOptions` presence opt-in with a single-label request-side row but no response-side row (the request-side `verifyAllLabels requireCreatedExpiresByLabel` rows price the per-label map, not the single-label gate, and `verifyResponse` delegates to `verifyRequest`, so the gate was known to work but never priced on the response path). One measured op verifies a pinned ed25519 fixture (the same response fixture as the plain `verifyResponse` row, signed outside timing with `created` pinned at 1700000000) with `requireCreated: true`, self-checking ok and the returned `created` is the pinned value. Outside timing the row pins the rejecting half: a created-less response under the option returns exactly `MISSING_CREATED` with the pinned reason, and the same response still verifies with the option unset. The created-less fixture is hand-built with `buildSignatureBase` + `signatureInputValue` + a raw ed25519 sign over the exact `RequestLike` shape `verifyResponse` synthesizes internally, because `signResponse` always mints `created` (it defaults to now when omitted) — the same shape `test/responseRequireFreshness.test.ts` uses. Measured 2026-12-07 it came in at 5,635 ops/sec (177.46 µs/op), in the same band as the same run's plain `verifyResponse` row (5,303 ops/sec) and the same run's `verifyResponse requireTag` row (4,830 ops/sec) — slightly faster than the plain row, within the shared host's run-to-run noise, since the gate is a post-cryptographic presence check and adds no verification work. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned expected `created` in the measured assertion makes the bench exit 1 (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the single-label `verifyResponse` trailer (`;tr`) path (backlog #1600): a new `verifyResponse (;tr trailer)` row measures the trailer-bound form a gateway runs on the response side when the settlement id arrives as a chunked trailer rather than a header — the plain response verify rows never timed it (they cover no `;tr` component, so the trailer lookup and signature-base construction were never a measured cost on the single-label response path; the request side has the twin row, and the response side has only the dual-label trailer rows, which price two labels at once). One measured op verifies a pinned ed25519 fixture (the same response fixture as the plain `verifyResponse` row, signed outside timing with `created` pinned at 1700000000 and the trailer value pinned at `settle-1600-1`, covering `@status` / `content-digest` / `x-settlement-id;tr`), self-checking ok and the returned identity (alg, keyid, `created`, exact covered components) is the pinned one. Outside timing the row pins both rejecting halves: a forged trailer value returns exactly `SIGNATURE_MISMATCH` with the pinned reason, and a signature received without its trailers fails closed with `SIGNATURE_BASE_BUILD_FAILED` and the pinned reason. Measured 2026-12-07 it came in at 4,282 ops/sec (233.56 µs/op), in the same band as the same run's plain `verifyResponse` row (4,782 ops/sec) and the same run's `verifyResponse requireTag` row (5,192 ops/sec) — about 10% slower than the plain row in this run, within the shared host's run-to-run noise, since the trailer lookup and one more covered component are the only added work, and no direction is claimed for the trailer path. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned expected covered components makes the bench exit 1 with the `verifyResponse ;tr trailer` self-check error (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifiedFetch` `responseBody: "bytes"` path (backlog #1599): a new `verifiedFetch responseBody "bytes" (signed POST, loopback)` row measures the binary-body form of the single-label round trip — the same signed POST over loopback and the same signed settlement response, but with `responseBody: "bytes"`, so the body comes back as a raw `Buffer` a caller can keep verbatim (a signed PDF receipt, a protobuf payload) instead of the decoded string the default `"text"` mode returns. The existing `verifiedFetch` rows never timed this branch (they call with no `responseBody`, so the bytes branch was never a measured cost). One measured op self-checks on every pass that the body is a `Buffer` byte-identical to the signed settlement bytes and that the verification identity is the pinned one (label `sig1`, the pinned gateway keyid / `ed25519` / nonce, the pinned `created`, covered `@status content-digest`). Outside timing the row pins both halves of the contrast: the same call with no `responseBody` returns the identical bytes as a string, and a delivery whose body was flipped after signing still throws `BODY_DIGEST_MISMATCH` under `responseBody: "bytes"` — verification still runs on the bytes path. Measured 2026-12-07 it came in at 354.2 ops/sec (2823.50 µs/op), against 322.5 ops/sec (3100.59 µs/op) for the same run's single-label text row — about 10% faster in this run; no direction is claimed for the bytes branch, which adds no verification work, and the gap sits within the shared host's run-to-run noise (the same run's single-label text row itself measured 322.5 ops/sec against 948.3 ops/sec in the table, its multi-label row 329.0 against 723.0). A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned expected body makes the bench exit 1 (scratch removed afterwards). The README Benchmarks prose, table, path list, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifyResponse` requireTag gate (backlog #1598): a new `verifyResponse requireTag` row measures the single-label tag-presence form a receiver runs on the response side to refuse a settlement callback whose signature carries no tag — the last `VerifyOptions` opt-in with a single-label request-side row but no response-side row (the request-side `verifyAllLabels requireTagByLabel` rows price the per-label map, not the single-label gate, and `verifyResponse` delegates to `verifyRequest`, so the gate was known to work but never priced on the response path). One measured op verifies a pinned ed25519 fixture (the same response fixture as the plain `verifyResponse` row, signed outside timing with `created` pinned at 1700000000 and a pinned `tag`) with `requireTag: true`, self-checking ok and the returned tag is the pinned value. Outside timing the row pins the rejecting half: a tag-less response under the option returns exactly `MISSING_TAG` with the pinned reason, and the same response still verifies with the option unset. Measured 2026-12-06 it came in at 5,947 ops/sec (168.16 µs/op), in the same band as the same run's plain `verifyResponse` row (5,784 ops/sec) and the same run's `verifyResponse requireNonce` row (6,106 ops/sec) — slightly faster than the plain row, within the shared host's run-to-run noise, since the gate is a post-cryptographic string-presence check and adds no verification work. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned reason makes the bench exit 1 (scratch removed afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifyResponse` requireNonce gate (backlog #1597): a new `verifyResponse requireNonce` row measures the single-label nonce-presence form a receiver runs on the response side to refuse a settlement callback whose signature carries no nonce before it ever reaches the replay store — the last `VerifyOptions` opt-in with a single-label request-side row (#538) but no response-side row (the request-side `verifyAllLabels requireNonceByLabel` rows price the per-label map, not the single-label gate, and `verifyResponse` delegates to `verifyRequest`, so the gate was known to work but never priced on the response path). One measured op verifies a pinned ed25519 fixture (the same response fixture as the plain `verifyResponse` row, signed outside timing with `created` pinned at 1700000000 and a pinned `nonce`) with `requireNonce: true`, self-checking ok and the returned nonce is the pinned value. Outside timing the row pins the rejecting half: a nonce-less response under the option returns exactly `MISSING_NONCE` with the pinned reason, and the same response still verifies with the option unset. Measured 2026-12-06 it came in at 4,874 ops/sec (205.15 µs/op), in the same band as the same run's plain `verifyResponse` row (3,463 ops/sec) and the same run's `verifyResponse requireContentDigest` row (4,636 ops/sec) — slightly faster than the plain row, within the shared host's run-to-run noise, since the gate is a post-cryptographic string-presence check and adds no verification work. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned reason makes the bench exit 1 (scratch removed afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark row for the `signResponse` `alg: "infer"` signing path (backlog #1596): `benchmarkSignResponseAlgInfer` measures the response-side twin of the #1574 request-side row — one measured pass signs the shared 200 JSON settlement response once per supported key shape (secret, ed25519, P-256, P-384, P-521, RSA) with `alg: "infer"`, re-pinning the wire `alg` in `signature-input` against the hand-pinned expectation on every pass and re-pinning the response shape (`@status` + `content-digest` coverage) on every pass. Outside timing it pins the fail-closed half (a secp256k1 key throws the pinned `signRequest: alg "infer" cannot infer an algorithm` configuration error — the message keeps the shared core's `signRequest:` prefix even through the response wrapper, because `signResponse` delegates to `signRequestCore`), the wire-equality half for the deterministic algorithms (inferred bytes equal explicit-alg bytes with the same key for ed25519 and hmac-sha256; ECDSA and RSA-PSS randomize, so byte equality is not pinned for them), and the verify half (every shape's inferred signing verifies under the matching key with the inferred algorithm). Measured 2026-12-06 at 134.3 ops/sec (7448.62 µs/op), against 14,734 ops/sec for the same run's single-sign response row — the expected shape, since one pass performs six signs dominated by the P-521 (~3416 µs) and P-384 (~1628 µs) signs in the same run, whose per-algorithm rows sum to ~6717 µs against this row's ~7449 µs (separate measurements, so the totals track the shape rather than matching exactly). The same run's request-side infer row landed at 159.2 ops/sec (6281.12 µs/op) against its 186.8 table value, so absolute cross-row comparisons within this run are load-sensitive. A mutation check in an isolated scratch copy confirms the self-checks pin the row: corrupting the measured wire-`alg` expectation makes the bench exit 1 with the `benchmarkSignResponseAlgInfer` self-check error (scratch removed afterwards). The README Benchmarks table, path list, measurement-date footnote, and per-row paragraph carry the real number, and the test counts are unchanged (bench items add no tests).

- Benchmark row for the `signRequest` `alg: "infer"` signing path (backlog #1574): `benchmarkSignRequestAlgInfer` measures the sign-side inference cost the verify-side `algFallback: "infer"` row never priced — one measured pass signs the shared fixture once per supported key shape (secret, ed25519, P-256, P-384, P-521, RSA) with `alg: "infer"`, re-pinning the wire `alg` in `signature-input` against the hand-pinned expectation on every pass. Outside timing it pins the fail-closed half (a secp256k1 key throws the pinned `signRequest: alg "infer" cannot infer an algorithm` configuration error), the wire-equality half for the deterministic algorithms (inferred bytes equal explicit-alg bytes with the same key for ed25519 and hmac-sha256; ECDSA and RSA-PSS randomize, so byte equality is not pinned for them), and the verify half (every shape's inferred signing verifies under the matching key with the inferred algorithm). Measured 2026-12-04 at 186.8 ops/sec (5352.14 µs/op), against 13,921 ops/sec for the same run's single-sign end-to-end row — the expected shape, since one pass performs six signs dominated by the P-521 (~3131 µs) and P-384 (~1336 µs) signs in the same run. The host was loaded during this run (the same run's scenario `ed25519` sign row lands at 8,874 ops/sec against its 14,033 table value), so the absolute number is a loaded-host figure. A mutation check in an isolated scratch copy confirms the self-checks pin the row: corrupting the measured wire-`alg` expectation makes the bench exit 1 with the `benchmarkSignRequestAlgInfer` self-check error (scratch removed afterwards). The README Benchmarks table, path list, measurement-date footnote, and per-row paragraph carry the real number, and the test counts are unchanged (bench items add no tests).

- JWKS refresh fuzz coverage for hostile documents (backlog #1570): a new `test/jwksRefreshFuzz.test.ts` (10 tests, fixed seed 20261203, mulberry32) pins the either/or contract `JwksKeyStore.refresh()` never had proof for — a tampered, truncated, or poisoned JWKS document is either accepted only as a sanitized fixed point (every installed key resolves, no resolved key is a private key, the exported snapshot carries no `"d"` member, and the snapshot restores into a fresh store with identical kids and identical key material), or rejected only as a plain `Error` with a `JwksKeyStore: ` prefix while the previous snapshot stays byte-identical, `lastRefreshedAt` stays unmoved, and exactly one more `stats().refreshFailures` is counted. The corpus is 1,150 deterministic cases: corpus A, 700 structured mutations of five golden documents (three-key, all-six-families, annotated, `oct`-only, empty) covering deleted/renamed/wrong-typed fields, corrupted base64url members, duplicate kids, `use`/`key_ops` variants, `alg`/`exp`/`nbf` variants, kid variants, non-object entries and sabotaged `keys` (443 accepted / 257 rejected, median 0.16ms, worst 13.35ms); corpus B, 200 documents injecting a real `"d"` scalar into otherwise-valid entries across all six families, all rejected naming the private material (median 0.07ms, worst 14.08ms); corpus C, 100 `text()`-path bodies — truncated JSON, non-JSON text, throwing `text()`, and oversized bodies over the 1 MiB cap — all rejected (median 0.08ms, worst 10.25ms); corpus D, 150 hostile shapes and transport failures — non-object documents, non-array `keys`, HTTP 500/404/429/503/418, throwing `fetchImpl`/`json()`, a response without `json()` (68 accepted / 82 rejected, median 0.12ms, worst 7.01ms). Deterministic cases pin the 304/`ETag`/`Cache-Control: max-age` behaviour (a 304 keeps the snapshot and only advances freshness, a 200 without an `ETag` clears the remembered validator so only the next refresh is unconditional again, `max-age` shortens but never lengthens the TTL), the benign variants (kid-less and non-signing entries skipped, unknown members tolerated, duplicate kid later-wins, empty `keys` installs an empty snapshot), the exact `exp` (exclusive) / `nbf` (inclusive) boundaries against the injected clock, failure-preserves-snapshot-then-recovery, and the `Content-Length` precheck rejecting an over-cap body without reading it. The fuzz also surfaced one real bug, fixed in the same round (see Fixed): a degenerate RSA exponent that node:crypto imports but cannot re-export. `npm test` now runs 3346 tests (3336 + 10), `tsc --noEmit` is clean. Mutation verification was not performed this round: the isolated scratch-copy step was blocked by an execution-risk check, so the `"d"`-guard pinning is recorded here but not yet confirmed by a red mutant — a follow-up round should redo it.

- Opt-in `use` / `key_ops` signing-purpose annotation on the JWK exporters (backlog #1568): the five public-key exporters (`exportPublicKeyJwk`, `exportPublicKeyJwkP256` / `P384` / `P521` / `Rsa`), `exportSymmetricKeyJwk`, and `buildJwksDocument` (passed through to every entry) accept `{ includeUsage: true }`, which annotates the JWK with `use: "sig"` + `key_ops: ["verify"]` (RFC 7517 §4.2/§4.3) — the same declaration the importers (#1560) and `JwksKeyStore.refresh()` (#940) accept for a verification key, so a strict consumer that filters published keys on `use` no longer drops a key this library published as "purpose unknown". By default the bare shape is emitted, unchanged (a non-boolean `includeUsage` is a caller-configuration error). The JWK interfaces gain optional `use?: "sig"` / `key_ops?: ["verify"]` members, and `ExportPublicKeyJwkOptions` / `BuildJwksDocumentOptions` are exported from the package entry point. A new `test/jwkExportUsage.test.ts` (11 tests) pins the annotation per family — exact shape plus importer round-trip, bare-shape default (including explicit `includeUsage: false`), annotated `buildJwksDocument` entries, an annotated JWKS document refreshing into `JwksKeyStore` and verifying both an ed25519 and an HMAC-signed request, `use: "enc"` / `key_ops` without `"verify"` still refused, and non-boolean `includeUsage` rejected. `npm test` now runs 3336 tests (3325 + 11), `tsc --noEmit` is clean. A mutation check in an isolated scratch copy confirms the pins hold: flipping the exported annotation from `"sig"` to `"enc"` makes the new tests go red (scratch removed afterwards).

- Benchmark row for the `verifiedFetch` `maxBodyBytes` rejection path (backlog #1563): `benchmarkVerifiedFetchMaxBodyBytes` measures the demo's #1561 pair under a pinned 64-byte cap — one oversized body rejected on the streaming path with the hand-pinned message and the stream's reader cancelled at the cap, one body exactly at the cap verified and returned verbatim — with a counting fetch that spies on the stream's cancel so the row pins the reader is cancelled at the cap and never cancelled for a body that fits. Outside timing it pins the `arrayBuffer` fallback path (same oversized rejection, same message) and the illegal caps (fail-fast before any fetch). Registered in the runner table after the timeout row. Measured 2026-12-03 at 332.3 ops/sec (3009.77 µs/op), against 797.0 ops/sec for the same run's single-label round trip. `npm test` still runs 3325 tests (bench-only change, no new tests), `tsc --noEmit` is clean. A mutation check in an isolated scratch copy confirms the pins hold: corrupting the pinned message expectation from 64 to 65 bytes makes the bench exit non-zero with the self-check naming both messages (scratch removed afterwards).

- CLI demo now covers the response-side `autoNonce` path (backlog #1562): a new segment after the dual-signed response segment has the merchant sign the settlement response with an explicit pinned nonce while the gateway and auditor labels are appended with `addResponseSignature` and `autoNonce: true` — each append mints its own fresh UUID v4 nonce, so all three labels verify in one `verifyAllResponseLabels` call with three distinct nonces, and a second append never reuses the first append's nonce. The minted nonces are shape-checked (UUID v4) and asserted distinct in the fixture, never printed in full, so the printed lines stay byte-identical between runs. `DemoResult` gains the segment's two fields and `test/demo.test.ts` gains two tests pinning the fields, the printed lines and segment position, and byte-identical lines across runs. `npm test` now runs 3325 tests (3323 + 2), `tsc --noEmit` is clean. A mutation check in an isolated scratch copy confirms the pins hold: dropping the `autoNonce` passthrough in `addResponseSignature` (so the appended labels carry no nonce) makes the new demo tests go red (scratch removed afterwards).

- Key-use gating on the public-key / symmetric JWK importers (backlog #1560): `importPublicKeyJwk`, the per-curve `importPublicKeyJwkP256` / `P384` / `P521` / `Rsa`, and `importSymmetricKeyJwk` now refuse a JWK whose `use` is present and not `"sig"`, or whose `key_ops` is present without `"verify"` — the same policy `importPrivateKeyJwk` already enforces with `"sign"`, and the same filter `JwksKeyStore.refresh()` applies before import (#940). Until now only the private importer and the JWKS refresh path were fail-closed, so a caller could hand an encryption-only public key (`use: "enc"` / `key_ops: ["encrypt"]`) or an encryption-only `oct` secret straight to a verifier with no complaint. A JWK carrying neither field is still accepted (both are optional, and most published verification keys declare neither); a malformed value (non-string `use`, non-array `key_ops`, non-string member) is refused rather than coerced. Every refusal is a plain `Error` with the caller's `invalid JWK:` prefix. A new `test/keyImportUseKeyOps.test.ts` (12 tests) pins the gate per family — `use: "enc"` and `key_ops` without `"verify"` refused, `"sig"` / `["verify"]` accepted with a byte-identical round-trip, no-fields accepted, malformed values fail-closed — and the key-import fuzz test's two comments that documented `use` / `key_ops` as tolerated extras are corrected (the fuzz corpus accept/reject split moves 208/880 to 173/915: the 35 extra-member cases that declared a non-verification purpose now reject with the known prefix, which the either/or contract accepts). The README keys section carries a one-paragraph purpose-gating note. `npm test` now runs 3320 tests (3308 + 12), `tsc --noEmit` is clean. A mutation check in an isolated scratch copy confirms the new tests pin the gate: flipping the shared `use` gate to accept makes 8 of the 12 new tests go red (the `key_ops`-only cases still pass; scratch removed afterwards).

- CLI demo now covers the `verifiedFetch` client-side `maxBodyBytes` cap (backlog #1561): a new segment after the binary-body segment fetches signed settlement bodies under a pinned 64-byte cap — a 44-byte healthy body verifies, a 64-byte body exactly at the cap still verifies (the boundary is inclusive), and an 86-byte oversized body is rejected with the pinned `verifiedFetch: response body exceeds maxBodyBytes (64 bytes); the body is rejected before verification, not truncated` message before any verification runs. The responder is an injected `fetchImpl` double serving real `ReadableStream` bodies, so the stream path is exercised: the oversized stream's reader is cancelled at the cap, the double verifies the signed request itself (the server confirms the request was signed even though the response was never verified), and a counting key resolver is consulted exactly twice — once per accepted body, never for the oversized response. `DemoResult` gains the segment's ten fields and `test/demo.test.ts` gains three tests pinning the fields, the printed lines and segment position, and byte-identical lines across runs. `npm test` now runs 3323 tests (3320 + 3), `tsc --noEmit` is clean. A mutation check in an isolated scratch copy confirms the pins hold: shrinking the cap to 32 bytes makes all three new tests go red (the healthy body is rejected at the 32-byte cap; copy removed afterwards). Note: enlarging the cap instead does not go red — the oversized stream is deliberately left unclosed so the cancellation is observable, so without a cap trip the read never settles and the demo exits silently (plain `node`) or hangs under the test runner; the cap is what terminates that stream.

- CLI demo now covers the `verifiedFetch` binary-body path (backlog #1555): a new segment after the timeout segment fetches a signed 24-byte binary settlement receipt (`%PDF-1.7` header plus NUL and lone continuation bytes, pinned as `DEMO_VERIFIED_FETCH_BYTES_BODY`) with `responseBody: "bytes"` and shows it coming back byte-identical (hex `255044462d312e370a25e2e3cf930a000102037f8081feff`) and verified under its own nonce, the same bytes in the default text mode failing to re-encode to the signed bytes, and a one-byte flip rejected with `BODY_DIGEST_MISMATCH` before the body is returned. The responder is an injected `fetchImpl` double, so no network happens; `DemoResult` gains the segment's six fields and `test/demo.test.ts` gains three tests pinning the fields, the printed lines and segment position, and byte-identical lines across runs. `npm test` now runs 3308 tests (3305 + 3), `tsc --noEmit` is clean.

- Key-import fuzz coverage for hostile JWK/PEM inputs (backlog #1553): a new `test/keyImportFuzz.test.ts` (8 tests, fixed seed 20261203, mulberry32) pins the either/or contract the key-loading entry points never had proof for — a tampered, truncated, or pasted JWK/PEM is either accepted only when the re-exported key round-trips byte-identically, or rejected only with a plain `Error` carrying a known prefix; it never escapes a `TypeError`/`ReferenceError`/`RangeError` and never silently accepts a wrong-curve or wrong-type key. The corpus is 1,563 deterministic cases built from fresh golden keys per run: 1,088 JWK cases (OKP/EC/RSA/oct, public + private, across `importPublicKeyJwk`, the per-curve `importPublicKeyJwkP256/P384/P521/Rsa`, `importSymmetricKeyJwk`, and `importPrivateKeyJwk` — random mutations plus hand-built synthetics per importer, 208 accepted / 880 rejected, median 0.01ms, worst 54.4ms), 452 PEM cases (`importPrivateKey`/`importPublicKey` — truncation, label swaps, base64 damage, non-object inputs, a huge-blob case), and 23 JWKS-document cases through `buildJwksDocument` (the publishing half of the JWKS round-trip). A mutation check in an isolated scratch copy confirms the fuzz pins a shape guard: neutralizing the `crv` check in `importPublicKeyJwk` (so a wrong-curve JWK is silently accepted) turns the JWK either/or contract test red (7/8 pass, exit 1; scratch removed afterwards). `npm test` now runs 3305 tests (3297 + 8), `tsc --noEmit` is clean.

- Benchmark now covers the `verifyAllResponseLabels` `candidateKeysByLabel` rotation path (backlog #1551): a new `verifyAllResponseLabels candidateKeysByLabel (2 labels)` row measures the response-side twin of the request-side `verifyAllLabels candidateKeysByLabel` row (#605) — the per-label rotation form a multi-party receiver runs on the settlement-callback path when each signer rotates keys on its own schedule, which the existing response verify rows never timed (they pass a single fixed key per label, so the per-label map resolution and the ordered candidate walk were never a measured cost on the response side; the response path forwards to `verifyAllLabels`). One measured op verifies three dual-label fixtures signed outside timing with `created` pinned over the same settlement response fixture as the plain `verifyAllResponseLabels` row: the new-secret dual (both labels ok, the gateway found at the second candidate, proving the walk reaches past the stale entry), the old-secret dual (both labels ok inside the rotation window), and the retired-merchant-list dual (merchant exactly `SIGNATURE_MISMATCH` while the gateway label still verifies, proving each label tries only its own candidate list). Outside timing the row pins the fallback half (the gateway label missing from the map verifies off the global `candidateKeys` rotation list) and the mutual-exclusion configuration error for `candidateKeysByLabel` combined with `keys`. Measured 2026-12-03 it came in at 364.4 ops/sec (2744.44 µs/op) — about 3.6x slower than the same run's plain `verifyAllResponseLabels` row (1,303 ops/sec), which is the expected shape: one measured op performs three dual-label verifications (six verifications in total, including two candidate walks). It also lands about 1.75x slower than the same run's request-side twin (639.1 ops/sec), in line with the plain-row response/request gap in the same run (1,303 against 2,077 ops/sec, about 1.6x). The host was loaded during this run (the same run's plain row lands at about 1,303 ops/sec against its about 3,910 table value), so treat the absolute number as a loaded-host figure and the ratios as the signal. A mutation check in an isolated scratch copy confirms the self-checks pin the row: removing the new gateway secret from the candidate list makes the bench exit 1 with the `benchmarkVerifyAllResponseLabelsCandidateKeysByLabel` self-check error (scratch removed afterwards). The README Benchmarks table, path list, measurement-date footnote, and per-row paragraph carry the real number, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifyResponse` `keyResolver` rotation path (backlog #1548): a new `verifyResponse keyResolver (2 keyids)` row measures the response-side twin of the request-side `verifyRequest keyResolver` row — the per-call lookup a settlement receiver pays on the callback path while a signer rolls keys, which the existing response verify rows never priced (they pass a single fixed `key`, so the lookup was never a measured cost on the response side, and the response path forwards to `verifyRequest`). One measured op verifies one pinned ed25519 fixture (signed outside timing over the same response fixture as the plain `verifyResponse` row, `created` pinned at 1700000000) through a counting `keyResolver` over a two-key Map keystore, alternating keyids by pass parity and re-pinning on every pass that the result is ok and the returned `keyId` is the kid that fixture was signed under; the counting resolver must be called exactly once per measured op, and the total call count is pinned after timing, so the row cannot be measuring a path that skips the lookup or resolves twice. Outside timing the row pins the fail-closed half: a fixture signed under an unknown kid returns exactly `KEY_RESOLUTION_FAILED` with the pinned reason, and a throwing resolver is contained to `VERIFICATION_ERROR` with the fixed reason `key resolver threw an error` — the resolver's own error text (a fake secret token in the bench) never reaches the verdict. That half required a one-line fix to land: the sync path in `src/verify.ts` copied the resolver's error message into `reason` (`key resolver threw: <message>`), while the async twin already used the fixed string and the docs already promised the same containment for both paths, so the sync path now uses the fixed reason too. Two new tests (`test/keyResolver.test.ts`, `test/responseKeyResolver.test.ts`) pin the no-leak verdict on both sides, and three existing tests that pinned the old leaking text move to the fixed reason with a #1548 note (`test/keyResolversPerLabel.test.ts`, `test/memoizeKeyResolver.test.ts`, `test/memoizeKeyResolverClock.test.ts`). Measured 2026-12-03 it came in at 4,592 ops/sec (217.76 µs/op), against 5,001 ops/sec for the same run's plain `verifyResponse` row — about 8% slower, the price of one counting-resolver call per measured op. A mutation check in an isolated scratch copy confirms the self-checks pin the row: expecting one more resolver call than the timed loop makes (`WARMUP + ITERATIONS + 1`) makes the bench exit 1 with the `benchmarkVerifyResponseKeyResolver` self-check error (scratch removed afterwards). The README Benchmarks table, path list, measurement-date footnote, and per-row paragraph carry the real number, and the test counts move 3295 → 3297.

- Benchmark now covers the `verifyRequest` `candidateKeys` rotation path (backlog #1545): a new `verifyRequest candidateKeys (2 keys)` row measures the single-label key-rotation cost a settlement receiver pays while a signer rolls keys — the last single-label `VerifyOptions` opt-in with a demo segment and tests but no bench row (the `verifyAllLabels candidateKeysByLabel (2 labels)` row prices the per-label map, never the global list). One measured op verifies a pinned ed25519 fixture signed under the new key against `candidateKeys: [old, new]`, re-pinning on every pass that the result is ok. Outside timing the row pins the walk: the same fixture against `[old]` alone returns exactly `SIGNATURE_MISMATCH`, so the measured acceptance can only come from the second candidate; the old-key fixture still verifies against the same `[old, new]` list (the window accepts the outgoing key at the first candidate); a fixture signed under a retired key returns `SIGNATURE_MISMATCH`; and `candidateKeys` together with `key` throws the pinned mutual-exclusion configuration error. Measured 2026-12-02 it came in at 3,011 ops/sec (332.17 µs/op), against 5,316 ops/sec for the same run's plain ed25519 verify row — about 1.8x slower, the expected shape: each pass pays one failed cryptographic attempt against the stale entry before the second candidate passes. A mutation check in an isolated scratch copy confirms the self-checks pin the row: removing the new key from the rotation list makes the bench exit 1 with the `benchmarkVerifyRequestCandidateKeys` self-check error (scratch removed afterwards). The README Benchmarks table, path list, measurement-date footnote, and per-row paragraph carry the real number.

- Benchmark now covers the `verifiedFetch` timeout path (backlog #1542): a new `verifiedFetch timeout (hang, loopback, 10ms)` row measures the fail-closed cost a settlement caller pays when the gateway peer hangs — the last `verifiedFetch` option with a demo segment (#1507) and tests but no bench row (the redirect-policy row prices the 302 rejection, never the deadline wait). One measured op signs the same settlement-instruction POST as the single-label row and calls `verifiedFetch` against the loopback settlement endpoint with a hanging `fetchImpl` (it waits on its signal and rejects with the signal's reason, what a real fetch does on abort, and never resolves on its own) under a small pinned `timeoutMs` of 10ms, re-pinning on every pass that the call rejects with exactly `verifiedFetch: request timed out after 10ms` (never a `VerifyError`) and that the abort reached the fetch through the merged signal. Outside timing the row pins the demo's two halves: a generous 5000ms deadline lets the same signed settlement round trip over the real loopback server verify normally, and the illegal deadlines 0, -1 and 1.5 each throw their hand-pinned configuration error before any fetch is attempted (the counting fetch is called zero times). Measured 2026-12-02 it came in at 93.4 ops/sec (10708.69 µs/op), against 904.9 ops/sec for the same run's single-label round trip and 2,067 ops/sec for the same run's redirect rejection row — about 9.7x and 22x slower per op, the expected shape: each pass pays the request signing plus the ~10ms deadline wait, so the row prices the hung-peer bound, not CPU. This run's host was lightly loaded (the same run's single-label row lands at 904.9 ops/sec against its 948.3 table value, and its redirect row at 2,067 against 1,592) — the row's number is the deadline floor plus per-pass overhead, not CPU. The 10ms deadline is a bench-only pin, not the demo's 50ms tiny deadline: at 50ms the standard 3,200 passes would cost ~160s of wall clock, while 10ms keeps the row bounded at ~32s and still sits well above Node's ~1ms timer granularity; the bench makes no wall-clock assertions, so a loaded host moves the figure toward the deadline floor without turning the row red. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned timeout message from 10ms to 11ms makes the bench exit 1 with the `benchmarkVerifiedFetchTimeout` self-check error (scratch removed afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `JwksKeyStore.refresh({ signal })` cancellation path (backlog #1537): a new `JwksKeyStore.refresh (signal, pre-aborted)` row measures the fail-fast form a gateway runs when it cancels a JWKS refresh before the refresh starts — `refresh()` with a signal that is already aborted — the last `JwksKeyStore.refresh` shape with no bench row (the loopback, single-flight, retry, Retry-After, Cache-Control max-age, and maxBodyBytes rows price the fetching paths, never the caller-cancelled one). One measured op calls `refresh()` with a freshly aborted signal on a primed one-key loopback store, self-checking the exact `JwksKeyStore: JWKS refresh aborted` error, zero fetches, the snapshot and freshness untouched, and the `stats()` counters unmoved. Outside timing the row pins the in-flight half — the loopback server holds the response, the bench aborts only once the request is known to be in flight, and the refresh rejects with the same pinned error, keeps the old snapshot and freshness, and counts exactly one more `stats().refreshFailures` — and that a plain refresh afterwards still succeeds, so cancellation never wedges the store. Measured 2026-12-02 it came in at 7,745 ops/sec (129.12 µs/op), about 4.8x faster than the same run's maxBodyBytes reject row (1,609 ops/sec) and about 18x faster than the same run's loopback row (423.1 ops/sec) — the expected shape for a path with no HTTP round-trip, no key import, and no crypto — and far slower than the same run's refreshIfStale fresh row (1,343,242 ops/sec), also the expected shape, since the cancellation is delivered by throwing an Error (the `abort()` call and the throw dominate the pass cost) where the fresh check is a clock comparison and a boolean return; a standalone probe of the same pass shape lands near 30 µs/op on this host right after the run, so the table figure also carries this run's host load. A mutation check in an isolated scratch copy confirms the self-checks pin the row: disconnecting the abort wiring (the timed passes call `refresh()` with no signal) makes the bench exit 1 with the `benchmarkJwksRefreshSignal` self-check error (scratch removed afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifyResponse` requireContentDigest gate (backlog #1534): a new `verifyResponse requireContentDigest` row measures the single-label digest-presence form a receiver runs on the response side to refuse a settlement callback whose non-empty body carries no `content-digest` header before any key resolution or crypto — the last `VerifyOptions` opt-in with a single-label request-side row (#1529) but no response-side row (the multi-label `verifyAllLabels content-digest` row prices the per-label body binding, not the gate, and `verifyResponse` delegates to `verifyRequest`, so the gate was known to work but never priced on the response path). One measured op verifies a pinned ed25519 fixture (the same response fixture as the plain `verifyResponse` row, signed outside timing with `created` pinned at 1700000000; the signer mints a sha-512 `content-digest` over the fixed settlement body and covers it) with `requireContentDigest: true`, self-checking ok and `content-digest` in the covered components. Outside timing the row pins the rejecting half: a digest-less response signed over `@status` only (the shape `test/verifyResponseRequireContentDigest.test.ts` uses — `signResponse` with its default coverage cannot mint a digest-less body) returns exactly `MISSING_CONTENT_DIGEST` with the pinned reason, and the same response still verifies with the option unset. Measured 2026-12-02 it came in at 4,365 ops/sec (229.10 µs/op), in the same band as the same run's plain `verifyResponse` row (3,677 ops/sec) — slightly faster here, within the shared host's run-to-run noise, since the gate runs before any crypto and adds no verification work. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned reason makes the bench exit 1 (scratch removed afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `verifyRequest` requireContentDigest gate (backlog #1529): a new `verifyRequest requireContentDigest` row measures the single-label digest-presence form a receiver runs to refuse a non-empty body with no `content-digest` header before any key resolution or crypto — the last `VerifyOptions` opt-in with no single-label row (the multi-label `verifyAllLabels content-digest` row prices the per-label body binding, not the gate). One measured op verifies a pinned ed25519 fixture (the signer mints a sha-512 digest over the fixed payment body and covers it) with `requireContentDigest: true`, self-checking ok and `content-digest` in the covered components. Outside timing the row pins the rejecting half: a hand-built digest-less signature (`buildSignatureBase` + `node:crypto` sign, the shape `test/requireContentDigest.test.ts` uses — `signRequest` cannot mint a digest-less body) returns exactly `MISSING_CONTENT_DIGEST` with the pinned reason, and the same signature still verifies with the option unset. Measured 2026-12-02 it came in at 5,517 ops/sec (181.24 µs/op), just below the same run's `requireNonce` row (5,675 ops/sec) — the expected shape for one full verification plus a pre-cryptographic gate. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing the pinned reason makes the bench exit 1 (scratch removed afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the `fromFetchRequest` inbound normalization path (backlog #1522): a new `fromFetchRequest + verifyRequest (inbound, gateway)` row measures the request-side mirror of the loopback `fromFetchResponse` row — the inbound normalization and verification a fetch-style gateway runs on every signed payment callback, and the twin of the `fromNodeRequest` adapt+verify row for the WinterCG / edge / undici shape. A real fetch `Request` is signed once outside timing with ed25519 (`created` pinned, verifier `now` injected 60s later), covering `@method` / `@authority` / `@path` / `@query` / `content-digest` / `x-forwarded-for` over a POST to the absolute payment URL with a port-bearing host, a multi-value `x-forwarded-for`, and a pinned sha-512 `content-digest` over the fixed charge body; every measured pass re-adapts the same `Request` and verifies it, asserting the hand-pinned normalization (method, verbatim URL with port and query, the five-header set with the offline-computed digest literal and the deterministic `signature-input` literal, the joined `x-forwarded-for`, no `trailers` field) and a passing verification with the pinned covered components. Outside timing the row pins a one-byte body tamper failing with `BODY_DIGEST_MISMATCH` and an `ftp://` absolute URL failing fast with the adapter's pinned scheme error (cross-checked with `test/adapterScheme.test.ts`). Measured 2026-12-01 it came in at 4,945 ops/sec (202.24 µs/op), against 6,166 ops/sec for the same run's `fromFetchResponse` row and 6,223 ops/sec for the same run's `fromNodeRequest + verifyRequest` row — about 20% slower per op than its fetch twin, the expected shape for six covered components against one `@status` plus the fetch `Headers` normalization and the per-op shape assertions. A mutation check in an isolated scratch copy confirms the self-checks pin the row: changing one base64 character in the pinned digest literal makes the bench exit 1 with the `benchmarkFromFetchRequest` self-check error (scratch removed afterwards). The README Benchmarks prose, table, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Response-side tests pin `addResponseSignature` inheriting `autoNonce` (backlog #1519): nine new tests in `test/addResponseSignatureAutoNonce.test.ts` cover the appended-label path the request-side suite (#1173) never reached — a merchant signature with an explicit nonce plus a gateway append with `autoNonce: true` gives the gateway a fresh UUID v4 nonce, distinct from the merchant's, and `verifyAllResponseLabels` verifies both labels with each nonce echoed; two successive `autoNonce` appends each get a different fresh nonce (three labels all verify); `autoNonce: true` with an explicit nonce throws the request-side mutual-exclusion wording; the default and `autoNonce: false` appends write no nonce; a dual-label response verified twice against one shared `ReplayCache` fails both labels with `NONCE_REPLAY` (one-nonce-per-label holds on the response side); tampering the gateway wire nonce fails only that label with `SIGNATURE_MISMATCH` (merchant unaffected); the append does not mutate the input response; and single-label `verifyResponse` on the gateway label echoes the generated nonce. A mutation check in an isolated scratch copy confirms the pins hold: stripping `autoNonce` from the `signResponse` delegation in `addResponseSignature` makes exactly the six nonce-dependent tests go red while the three nonce-independent tests and all 45 tests in the four adjacent response files stay green (scratch removed afterwards). README test counts move 3284 → 3293.

- Boundary tests pin the `verifiedFetch` `maxBodyBytes` exact-cap promise (backlog #1516): five new tests in `test/verifiedFetch.test.ts` cover the two read paths the JSDoc's "a body exactly at the cap still verifies" promise rested on with no test — a 10-byte signed body verifies over the stream (in two 5-byte chunks, so accumulation is exercised) and over the `arrayBuffer` fallback, a cap+1 body is rejected on both paths with the pinned `response body exceeds maxBodyBytes (10 bytes)` message, and `responseBody: "bytes"` at the cap returns the raw `Buffer` byte-for-byte. A mutation check in an isolated scratch copy confirms the pins hold: changing both strict `>` comparisons in `readResponseBodyCapped` to `>=` makes exactly the three at-cap tests go red while the two cap+1 tests and the rest of the file stay green (scratch removed afterwards). README test counts move 3279 → 3284.

- Response-side tests pin the `verifyAllResponseLabels` ByLabel delegation chain (backlog #1513): fourteen new tests in `test/verifyAllResponseLabelsByLabel.test.ts` cover the ten per-label option maps the request side already pinned — `requireTagByLabel`, `requireNonceByLabel`, `requiredComponentsByLabel`, `maxSignatureLengthByLabel`, `maxSignatureInputLengthByLabel`, `clockSkewToleranceSecByLabel`, `expiredToleranceSecByLabel`, `algFallbackByLabel`, `candidateKeysByLabel`, `allowedAlgsByLabel` — on a dual-signed settlement response (merchant ed25519 + gateway hmac-sha256), each asserting the other label is unaffected: a tag-less merchant is rejected with `MISSING_TAG` while the tagged gateway passes, a nonce-less merchant with `MISSING_NONCE` while the gateway's nonce is echoed, a merchant covering only `@status` with `MISSING_REQUIRED_COMPONENT` while the gateway's `x-settlement-id` coverage passes, a tight per-label signature / signature-input limit rejecting only its own label (`SIGNATURE_TOO_LARGE` / `SIGNATURE_INPUT_TOO_LARGE`, measured against the shared headers at runtime), a 120s clock skew rejected for the 5s merchant and accepted for the 300s gateway (`CREATED_IN_FUTURE`), a 30s-past-expiry signature rejected for the 0s merchant and accepted for the 120s gateway (`EXPIRED`), an alg-less P-256 merchant inferred to `ecdsa-p256-sha256` under per-label `infer` (and failing with `SIGNATURE_MISMATCH` without the map — the legacy ed25519 default returns false against a P-256 key, the same split the request-side twin pins), gateway hmac rotation through old/new candidate secrets with a wrong secret failing only the gateway (`SIGNATURE_MISMATCH`), and a merchant outside its alg whitelist failing with `ALG_NOT_ALLOWED` while the gateway passes. A mutation check in an isolated scratch copy confirms the pins hold: dropping all ten ByLabel maps from the `verifyAllResponseLabels` delegation makes exactly the eleven map-dependent tests go red while the three map-independent tests and all 37 tests in the three related response files stay green (scratch removed afterwards). README test counts move 3265 → 3279.

- Async verified handlers now have response-signing tests (backlog #1510): nine new tests in `test/nodeHttpVerifiedHandlerAsyncSignResponse.test.ts` cover the async signing path the two async handler files never reached — `createVerifiedHandlerAsync` with `signResponse` (ed25519) returns 200 and the response verifies via `verifyResponse` with label `sig1`, keyid `merchant-key`, alg `ed25519` and `@status` / `content-digest` coverage pinned; `signResponses` dual-label (merchant ed25519 + gateway hmac-sha256) verifies both labels via `verifyAllResponseLabels` in wire order; `verifyAllLabels` with per-label async resolvers plus `signResponse` verifies a dual-signed request and still signs the response; the fetch twin `createVerifiedFetchHandlerAsync` gets the single-label round trip plus the covered-header-never-set signing failure answered 500 with no signature on the wire; and both factories pin their creation-time checks naming the async factory (a public key or an RSA key with ed25519 as `signResponse` key fails the dry run, `signResponse` + `signResponses` together fail mutual exclusion). A mutation check in an isolated scratch copy confirms the pins hold: short-circuiting the async Node dispatch to hand the business handler the raw response instead of the signing wrapper makes exactly the three Node signing tests go red while the other 57 tests in the five related files stay green (scratch removed afterwards). README test counts move 3256 → 3265.

- CLI demo now covers the `verifiedFetch` timeout (backlog #1507): a new segment after the redirect-policy segment shows the three shapes of `timeoutMs` (#1460) on the payments line — a hung peer under a 50ms deadline, the same signed settlement response under a 5000ms deadline, and the illegal deadlines rejected before any fetch. The hung peer is an injected `fetchImpl` that waits on its signal and records the abort, so the tiny deadline ends the call with the pinned `verifiedFetch: request timed out after 50ms` rejection and the abort is observed reaching the fetch through the merged signal; the generous deadline returns the same gateway-signed settlement response (ed25519, pinned keyid / nonce / `@status content-digest` coverage) and verifies normally; the illegal values 0, -1 and 1.5 each throw the pinned configuration error verbatim with zero fetch calls. No real network happens in the segment — both peers are injected doubles — and the printed lines are byte-identical between runs (only the key pairs are fresh per run). The demo asserts every outcome against hand-pinned `DEMO_VERIFIED_FETCH_TIMEOUT_*` constants, and three new tests in `test/demo.test.ts` pin the `DemoResult` fields, the printed lines (including the segment's position between the redirect and allowed-algs segments), and cross-run byte identity; the redirect segment's printed-lines test and the two byte-identity tests that ended at the allowed-algs segment now end at the timeout segment (or, for the single-label verified-fetch test, at the multi-label segment) so each slice covers exactly its own segment. A mutation check in an isolated scratch copy confirms the pins hold: changing the pinned timeout message from 50ms to 51ms makes `runDemo()` throw its fixture assertion and all three new tests fail (scratch removed afterwards). README test counts move 3253 → 3256.

- Benchmark now covers the async-keyResolver verified-fetch path (backlog #1506): a new `verifiedFetch async keyResolver (signed POST, loopback)` row measures the async twin of the single-label `verifiedFetch` row — the same loopback settlement round trip (the client signs the fixed POST, the gateway signs the fixed 200 settlement response), except the response key comes from a counting async resolver (one `setImmediate` tick, the JWKS / Vault / KMS hop a gateway client pays per settlement call) through `verify.verifyAsync`, so each measured op pays the request signing, the loopback fetch, and `verifyResponseAsync` (the dry run, then the live verify). The `fetchImpl` is the global `fetch` injected explicitly, so the row does not depend on the ambient global. Every measured pass self-checks the pinned round-trip identity (200 status, the exact settlement body, label `sig1`, the pinned gateway keyid / `ed25519` / nonce / `created`, covered `@status content-digest`), and the resolver call count is pinned to exactly one per measured op, so the row cannot be measuring a path that skips the lookup. Outside timing the row pins the same halves as the single-label row (a probe round trip with the identity pinned and the resolver called exactly once, pinning that the dry run never calls it, and a tampered-body delivery failing with `BODY_DIGEST_MISMATCH` with the resolver called once for it), plus the fail-closed half its sync twin does not have: a throwing async resolver is contained to `VerifyError` `VERIFICATION_ERROR` with the reason `key resolver threw an error` and no leak of the resolver's error text, the resolver called exactly once. Measured 2026-11-30 it came in at 357.5 ops/sec (2797.33 µs/op), against 598.0 ops/sec (1672.14 µs/op) for the same run's sync single-label row — about 1.7× the per-op cost, the expected shape for the awaited lookup plus the dry-run pre-check — and still faster than the same run's multi-label row (294.7 ops/sec), which pays a second label's verification. A mutation check confirms the self-checks pin the row: breaking the pinned timed-loop resolver-call expectation makes the bench exit 1 with the `benchmarkVerifiedFetchAsync` self-check error (mutation restored afterwards, file verified byte-identical by sha256). The README Benchmarks prose, table, and measurement-date footnote gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the async verified-handler receive paths (backlog #1505): two new rows, `createVerifiedHandlerAsync (signed POST, loopback)` and `createVerifiedFetchHandlerAsync (signed POST, in-process)`, the async twins of the two sync receive rows — the same loopback POST and the same in-process fetch handler, except the key comes from a counting async resolver that yields one `setImmediate` tick before returning it, the JWKS / Vault / KMS hop a gateway pays per delivery. Each measured op is one handler call with the 200 status, the pinned label `sig1` / keyid, and the resolver call count self-checked; outside timing both rows pin the fail-closed half their sync twins do not have — a throwing async resolver is answered 401 `VERIFICATION_ERROR` with the exact error body and no leak (business handler never called), and the fetch row additionally pins a tampered signature answered 401 `SIGNATURE_MISMATCH` with the resolver still called once for it (key resolution precedes the crypto check). Measured 2026-11-30 on this host (Node v24.22.1, AMD EPYC 9D25): the Node row 2,995 ops/sec (333.88 µs/op) against 2,237 ops/sec for the same run's sync signed row, the fetch row 3,048 ops/sec (328.03 µs/op) against 2,955 ops/sec for its sync twin — both at or slightly above their sync twins, within shared-host run-to-run noise, so no systematic async cost is visible. A mutation check in an isolated scratch copy confirms the pins hold: changing the pinned probe label from `sig1` to `sigX` makes the bench exit 1 with the `benchmarkCreateVerifiedHandlerAsync` self-check error (scratch removed afterwards). README Benchmarks table, per-row paragraph, and measurement-date footnote move to the real numbers from this run.

- Response-side tests pin the `requireContentDigest` gate (backlog #1504): nine new tests in `test/verifyResponseRequireContentDigest.test.ts` cover the response-side twin of the request-side suite (#1457) — a digest-less body is rejected with `MISSING_CONTENT_DIGEST` (code and the shared reason string pinned verbatim), the default options still verify it (backward compatibility), a `content-digest` issued by `signResponse` (default coverage) verifies while a tampered body fails with `BODY_DIGEST_MISMATCH`, empty and absent bodies pass, a legacy `Digest` header does not satisfy the requirement, `verifyResponseAsync` honors the gate identically, and `verifyAllResponseLabels` applies the global flag to every label while a per-label `false` in `requireContentDigestByLabel` overrides it. Premise correction: the item's "response side 0 hits" was stale — the request-side file already pinned the two headline inheritance cases (`verifyResponse` single-label rejection and the per-label isolation) in its trailing section, so this file pins the remaining surface rather than duplicating them. A mutation check confirms the pins hold: dropping the body in the shared `responseToRequestLike` synthesis makes exactly the six gate-dependent tests fail while the three body-independent ones stay green (mutation restored afterwards). README test counts move 3244 → 3253.

- CLI demo now covers the required content-digest gate (backlog #1503): a new segment after the digest-algorithm identification segment shows the opt-in `requireContentDigest` gate (#1457) on the payments line — the same signed request in three shapes. The digest-less request is hand-signed with `buildSignatureBase` + `node:crypto` `sign` over `["@method", "@authority", "@path"]` (the same key, keyid, created and nonce as the main line, so the only wire difference is the absent `content-digest` header — `signRequest` always emits a digest when the body is covered, so it cannot mint this shape). Under the default options it still verifies (backward compatibility — the gate is opt-in); with `requireContentDigest: true` the same request is rejected with `MISSING_CONTENT_DIGEST` before any crypto runs; after the digest is re-issued with `signRequest` the same option verifies. The demo asserts all three outcomes against hand-pinned `DEMO_REQUIRE_CONTENT_DIGEST_*` constants (covered components, code, reason), and the re-issued request is pinned to reproduce the main line's wire form byte-for-byte (ed25519 is deterministic). Two new tests in `test/demo.test.ts` pin the `DemoResult` fields and the printed lines (including the segment's position between the digest-algorithm identification segment and inbound normalization). A mutation check in an isolated scratch copy confirms the pins hold: changing the pinned code from `MISSING_CONTENT_DIGEST` to `SIGNATURE_MISMATCH` makes `runDemo()` throw its fixture assertion and both new tests fail (scratch removed afterwards). README test counts move 3242 → 3244.

- Benchmark now covers the async memoized-resolver stats path (backlog #1502): a new `memoizeAsyncKeyResolver stats (3 keys)` row measures the detached four-counter snapshot a verifier's monitoring polls on every tick when its keys live behind an async store — the async twin of the `memoizeKeyResolver stats (3 keys)` row, over the identical construction script (a pinned four-key store under a three-entry capacity, injected `now` frozen at the stats instant: three keys cached, three hits, two lookups of an unknown keyid that is never cached, and a fourth key whose insertion LRU-evicts the oldest entry), so every measured pass re-pins the same hand-written `{ size: 3, hits: 3, misses: 6, evictions: 1 }` with the underlying resolver call count against the miss count. Outside timing the bench pins the detached-copy half (a returned snapshot overwritten with 999s leaves a re-read unchanged), the empty-resolver half (all-zero stats), and the cleared-resolver half (clear() resets all four counters, size 0). `stats()` itself is a synchronous read, so the timed loop is the sync `measure` — the row prices the counter read, not an await. Measured 2026-11-30 it came in at 3,166,464 ops/sec (0.32 µs/op), in the same band as the same run's sync stats reading (1,881,694 ops/sec), `JwksKeyStore.stats` (3,597,213 ops/sec) and `ReplayCache.stats` (3,321,402 ops/sec) — all pure detached copies of a few counters, with the spread tracking this shared host's run-to-run noise at sub-microsecond scale. A mutation check in an isolated scratch copy confirms the self-check pins the row: breaking the pinned hit expectation in the async assert makes the bench exit 1 (scratch removed afterwards). The README Benchmarks prose, table, and per-row paragraph gain the row; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- CLI demo now covers the async key-resolver memoization segment (backlog #1501): the async twin of the sync `memoizeKeyResolver` segment — a counting async resolver wrapped in `memoizeAsyncKeyResolver` (library-default 300s TTL, injected clock pinned to the fixed verify instant) serves one keyid three times in a row for exactly one underlying call (`stats()` `{ size: 1, hits: 2, misses: 1, evictions: 0 }`), re-resolves once after the injected clock advances 301s past the TTL (`stats()` `{ size: 1, hits: 2, misses: 2, evictions: 1 }`), and a second, throwing async resolver wrapped the same way fails both verifications with `VERIFICATION_ERROR` after one call each (rejections are never cached). The demo asserts every verification, code, reason, call count and `stats()` snapshot against hand-pinned `DEMO_ASYNC_MEMOIZED_*` constants, and two new demo tests pin the constants, the `DemoResult` fields and the printed lines (including the segment's position between the async keyResolver and async-response-keyResolver segments). A mutation check in an isolated scratch copy confirms the pins hold: changing the pinned repeat call count from 1 to 2 makes the demo guard throw and both new tests fail (scratch removed afterwards). README test counts move 3240 → 3242.

- Benchmark now covers the async throwing response verify paths (backlog #1499): new `verifyResponseOrThrowAsync (ed25519, @status)` and `verifyAllResponseLabelsOrThrowAsync (2 labels)` rows measure the accepting steady state a gateway pays when its keys live behind an async store and its settlement-response handler wants a throw instead of a result union — the async twins of the `verifyResponseOrThrow (signed response, @status)` and `verifyAllResponseLabelsOrThrow (tampered response, @status)` rows, over the same fixed ed25519-signed settlement response and dual-signed fixture (merchant ed25519 + gateway hmac-sha256, pinned `created`, verifier `now` injected), each label resolved through its own async resolver that yields one `setImmediate` tick. Every measured pass self-checks the pinned outcome (the single-label row returns the verified identity with label / keyid / alg / `created` / covered components; the dual-label row returns both labels ok in wire order with pinned label / keyid / alg / covered components), and the dual-label row pins each resolver's call count to exactly one call per measured op per label, so neither row can be measuring a path that skips a label's lookup. Outside timing the rows pin the fail-closed halves of their sync twins: the 200 -> 500 status flip throws `SIGNATURE_MISMATCH` for the `sig1` label on the single-label row, and for the first label (`merchant`) on the dual-label row with the full per-label array attached as `verifyResults` (both labels fail, because both cover `@status`). Measured 2026-11-30 the single-label row came in at 4,041 ops/sec (247.45 µs/op) and the dual-label row at 1,860 ops/sec (537.70 µs/op); against the same run's twins the single-label row sits above both its sync throwing twin (2,387 ops/sec) and its non-throwing async twin (3,499 ops/sec), while the dual-label row sits about 27% under its non-throwing async twin (2,560 ops/sec) — within this shared host's run-to-run noise (the same run's `verifyRequestOrThrowAsync` row measured 4,527 ops/sec against 1,711 ops/sec in the #1496 run, and the sync `verifyResponse` row 3,463 ops/sec against 4,104 ops/sec in the table), so the throwing wrappers show no systematic steady-state cost beyond the verification they wrap. A mutation check in an isolated scratch copy confirms the self-checks pin the rows: breaking the expected tamper code in the single-label row makes the bench exit 1 (scratch removed afterwards). The README Benchmarks prose, table, and per-row paragraph gain the two rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Benchmark now covers the async throwing verify paths (backlog #1496): new `verifyRequestOrThrowAsync (ed25519)` and `verifyAllLabelsOrThrowAsync (2 labels)` rows measure the accepting steady state a gateway pays when its keys live behind an async store and its handler wants a throw instead of a result union — the async twins of the `verifyRequestOrThrow (valid)` and `verifyAllLabelsOrThrow (2 labels)` rows, over the same fixed ed25519 request and dual-signed fixture (merchant ed25519 + gateway hmac-sha256, pinned `created`, verifier `now` injected), each label resolved through its own async resolver that yields one `setImmediate` tick. Every measured pass self-checks the pinned outcome (the single-label row returns the verified identity with label / keyid / alg; the dual-label row returns both labels ok in wire order with pinned label / keyid / alg and the merchant nonce echoed), and each resolver's call count is pinned to exactly one call per measured op per label, so neither row can be measuring a path that skips a label's lookup. Outside timing the rows pin the fail-closed halves of their sync twins: the one-byte-flipped signature throws `SIGNATURE_MISMATCH` on the single-label row, and the one-byte-flipped body throws `BODY_DIGEST_MISMATCH` for the first label (`sig1`) on the dual-label row while the attached `verifyResults` array still reports both labels failing with that code. Measured 2026-11-30 the single-label row came in at 1,711 ops/sec (584.49 µs/op) and the dual-label row at 3,324 ops/sec (300.87 µs/op); against the same run's twins both land in the same band — the dual-label row about 4% under its sync throwing twin (3,447 ops/sec) and just above its non-throwing async twin (3,124 ops/sec), and the single-label row above both its sync twin (973.5 ops/sec) and its non-throwing async twin (1,235 ops/sec) — within this shared host's run-to-run noise (the single-label async rows varied more than 3× between runs on this host), so the throwing wrappers add no visible steady-state cost beyond the verification they wrap. A mutation check confirms the self-checks pin the rows: breaking the expected keyid in the single-label row's measured-loop self-check makes the bench exit 1. The README Benchmarks prose, table, and per-row paragraph gain the two rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- CLI demo now shows the async verified handler (backlog #1493): the demo closes with a `createVerifiedHandlerAsync` segment — the Node `http` twin of the async verified-fetch-handler segment (#1484) — driving a counting async resolver (each call awaits one `setImmediate` tick first, so the async hop is real) through a keyid rotation end to end. The pre-rotation signed request reaches the business handler (200), the post-rotation one does too, the retired old keyid is refused 401 `KEY_RESOLUTION_FAILED`, a one-byte body tamper is refused 401 `BODY_DIGEST_MISMATCH` with the business handler never running, an over-large body is refused 413 `BODY_TOO_LARGE` before any verification runs (the resolver is never called for it), and an expired request is refused 401 `EXPIRED`; the resolver call counts pin the check order — 1 after the old request, 2 after the new one, 3 after the retired one, 4 after the tampered one (key resolution precedes the content-digest check inside `verifyRequestAsync`), still 4 after the oversized one, 5 after the expired one (key resolution precedes the freshness check). Only statuses, codes and call counts are printed, never key bytes, so the segment is byte-identical between runs. Three new tests in `test/demo.test.ts` pin the `DemoResult` fields, the printed lines, cross-run byte identity, and an isolated re-derivation of the rotation shape outside the demo; a mutation check confirms the tests pin the segment (disabling the rotation makes `runDemo()` throw its fixture assertion and 2 of the 3 new tests go red, while the isolated re-derivation stays green). The README demo tour, handler section, and async-verification section gain the segment, and the test counts move 3237 → 3240.

- Benchmark now covers the async key-resolver memoization path (backlog #1490): new `memoizeAsyncKeyResolver (hit)` and `memoizeAsyncKeyResolver (miss)` rows measure the per-request cost a verifier pays when its keys live behind a JWKS endpoint fetched on demand, a Vault, or a KMS — the async twins of the `memoizeKeyResolver (hit)` / `(miss)` rows, with the counting underlying resolver a plain async function (one microtask hop, no `setImmediate` tick), so the rows price the memoizer wrapper itself rather than a backing store's network cost. Every measured pass self-checks the pinned outcome (the hit returns the pinned `bench-key` object with `stats().hits` stepping by exactly one, the miss returns `undefined` with `stats().misses` stepping by exactly one), and after timing the hit's underlying resolver must still have been called exactly once while the miss's was called exactly warmup + timed iterations with the `misses` counter agreeing and the cache empty. Outside timing the rows pin the never-cached halves: the unknown keyid leaves no entry and a rejecting resolver is called again on a second lookup. Measured 2026-11-30 the hit row came in at 2,076,728 ops/sec (0.48 µs/op) and the miss row at 694,385 ops/sec (1.44 µs/op); against the same run's sync twins the hit is about 2.1x the per-op cost and the miss about 4.2x, the expected shape for one await (hit) plus awaiting the underlying async resolver (miss) — the absolute numbers are not comparable to the table's 2026-11-23 sync rows, since this run's host was under load. A mutation check in an isolated scratch copy confirms the self-checks pin the rows: breaking the expected hit increment makes the bench exit 1. The README Benchmarks prose, table, and per-row paragraph gain the two rows; the test counts are unchanged (bench items add no tests).

- CLI demo now shows the async verified fetch handler (backlog #1484): the demo closes with a `createVerifiedFetchHandlerAsync` segment — the fetch-handler twin of the async keyResolver segments — driving a counting async resolver (each call awaits one `setImmediate` tick first, so the async hop is real) through a keyid rotation end to end. The pre-rotation signed webhook reaches the business handler (200), the post-rotation one does too, the retired old keyid is refused 401 `KEY_RESOLUTION_FAILED`, a one-byte body tamper (amount 100 → 101, same length) is refused 401 `BODY_DIGEST_MISMATCH` with the business handler never running, and an over-large body is refused 413 `BODY_TOO_LARGE` before any verification runs (the resolver is never called for it); the resolver call counts pin the check order — 1 after the old request, 2 after the new one, 3 after the retired one, 4 after the tampered one (key resolution precedes the content-digest check inside `verifyRequestAsync`), still 4 after the oversized one. Only statuses, codes and call counts are printed, never key bytes, so the segment is byte-identical between runs. Four new tests in `test/demo.test.ts` pin the `DemoResult` fields, the printed lines, cross-run byte identity, and an isolated re-derivation of the rotation shape outside the demo; a mutation check in an isolated scratch copy confirms the tests pin the segment (disabling the rotation makes `runDemo()` throw its fixture assertion and the demo-based tests go red, while the isolated re-derivation stays green). The README demo tour and async-verification section gain the segment, and the test counts move 3220 → 3224.

- Benchmark now covers the multi-label async verify paths (backlog #1481): new `verifyAllLabelsAsync (2 labels)` and `verifyAllResponseLabelsAsync (2 labels)` rows measure the accepting steady state a gateway pays when merchant and gateway keys live behind separate async stores — the same dual-signed fixtures as the `verifyAllLabelsOrThrow` and `verifyAllResponseLabels` rows (merchant ed25519 + gateway hmac-sha256, pinned `created`, verifier `now` injected), with each label resolved through its own async resolver that yields one `setImmediate` tick. Every measured pass self-checks both labels ok in wire order with pinned label / keyid / alg (and the merchant nonce on the request row, covered components on the response row), and each resolver's call count is pinned to exactly one call per measured op per label, so neither row can be measuring a path that skips a label's lookup. Outside timing the rows pin the fail-closed halves of their sync twins: the one-byte-flipped body fails both request labels with `BODY_DIGEST_MISMATCH`, and the flipped gateway-signature byte fails exactly the gateway response label with `SIGNATURE_MISMATCH` while the merchant label still verifies. Measured 2026-11-29 the request row came in at 3,982 ops/sec (251.13 µs/op) and the response row at 3,637 ops/sec (274.99 µs/op); against the same run's sync twins the response row is about 16% slower (4,326 ops/sec), the expected shape for two awaits and two resolver ticks, while the request row lands slightly faster than its sync twin (3,156 ops/sec) — within this shared host's run-to-run noise (the single-label async rows varied more than 3× between runs on this host). A mutation check in an isolated scratch copy confirms the self-checks pin the rows: breaking the expected merchant nonce makes the bench exit 1. The README Benchmarks prose, table, and per-row paragraph gain the two rows; the other rows keep their earlier values, and the test counts are unchanged (bench items add no tests).

- Asynchronous key-resolver memoization (backlog #1478): new `memoizeAsyncKeyResolver(resolver, opts?)` in `src/keys.ts` (exported from `src/index.ts` with `MemoizeAsyncKeyResolverOptions` / `MemoizedAsyncKeyResolver`), the async twin of the sync `memoizeKeyResolver` (#94 / #164) for `verifyRequestAsync` / `verifyResponseAsync` callers whose keys live behind a JWKS endpoint fetched on demand, a Vault, or a KMS — the sync memoizer cannot wrap an async resolver, since a returned `Promise` would be cached as if it were a `KeyObject`. Same contract as the sync version: successful resolutions cached for `ttlSec` (default 300s), `undefined` and thrown/rejected resolutions never cached (a rejection still converges to `VERIFICATION_ERROR` in the async verifier, without leaking the resolver's error), `maxEntries` LRU bound (default 10_000, expired entries reclaimed first), a hit refreshes recency but never extends the TTL, and `stats()` / `clear()` in the same `{ size, hits, misses, evictions }` shape. Two async-only behaviours: concurrent lookups for the same `keyid` share one underlying resolution (single-flight — joiners count as `misses`, since they found no live entry), and the TTL runs from the moment the resolution completes, so a slow keystore fetch does not eat into the entry's lifetime; `clear()` also wins over a resolution already in flight (the late result is still returned to its waiters, but it is not cached). The injected clock is validated the same way as the sync memoizer (a non-finite reading throws before any cache state changes, including a clock that breaks mid-flight). Thirteen new tests in `test/memoizeAsyncKeyResolver.test.ts` cover the acceptance list: three consecutive async verifies issuing one underlying call, single-flight concurrency (one call, shared result, `stats()` pinning three misses), TTL boundary hit/expiry, unknown keyid never cached (`KEY_RESOLUTION_FAILED` twice), rejecting and synchronously throwing resolvers not cached with recovery then caching, `maxEntries` enforcement and LRU retention, hit-not-extending-TTL, invalid resolver/options, default 300s TTL, `stats()`/`clear()` counters (including a sync-returning resolver), and `clear()` during an in-flight resolution. A mutation check in an isolated scratch copy confirms the tests pin the caching: zeroing the TTL (entries expire on insert) makes exactly the ten caching-dependent tests go red while the unknown-keyid, invalid-options, and clear-during-flight tests stay green as designed. The README memoize section gains the async paragraph, and the test counts move 3207 → 3220.

- Asynchronous key resolution for the verified-fetch client (backlog #1475): new opt-in `verify.verifyAsync` on `VerifiedFetchVerifyOptions` (exactly the `verifyResponseAsync` options, minus `request`, with an optional `verifyAllLabels` inside it for the multi-label async path) lets the outbound client hand an asynchronous `keyid`→key lookup — a JWKS endpoint fetched on demand, a Vault, a KMS — directly to response verification instead of pre-fetching the key or synchronizing the resolver. Until now `verifiedFetch` only verified through the synchronous `verifyResponse` / `verifyAllResponseLabels`, so it was the last async holdout after `verifyRequestAsync` / `verifyResponseAsync` / `createVerifiedFetchHandlerAsync` (#1439 / #1447 / #1466); a synchronous resolver keeps working through `verifyAsync` too (`AsyncKeyResolver` accepts a sync return). The shape is fail-closed, mirroring the multi-label rule: setting `verifyAsync` means every verification option goes inside it — any other field left on the outer `verify` object is rejected before any network happens, because the sync path never reads it — and `verifyAsync` beside the sync `verifyAllLabels` is rejected the same way (async multi-label options go inside `verifyAsync.verifyAllLabels`, and any field left on `verifyAsync` outside `verifyAllLabels` is rejected the same way). A caller-supplied `verify.verifyAsync.request` is a configuration error, like `verify.request`. The pre-flight dry run is awaited the same way the live call is: the single-label dry run is over the synthetic unsigned response and never calls the resolver, while the multi-label dry run may consult the dry-run label's resolver once for the bogus signature, as the sync multi-label dry run may — and the live call verifies with `verifyResponseAsync` / `verifyAllResponseLabelsAsync`, so a failed label still throws the first failing label's code with the full per-label array attached. The sync paths are untouched: the async branches are twins of the sync handling, and the only sync-code change is the widened parameter type of the shared `dryRunLabelForVerifyAllResponse` picker (structural now, so both option shapes pass it). The library sets no timeout on the resolver — the README `verifiedFetch` section and the helper's JSDoc say so honestly (bound the latency in the resolver's own layer). Thirteen new tests in `test/verifiedFetchAsync.test.ts` cover the async round-trip (with a real `setImmediate` tick in the resolver, and exactly one resolver call, pinning that the dry run never calls it), sync-resolver compatibility, unknown keyid `KEY_RESOLUTION_FAILED`, a throwing resolver contained to `VERIFICATION_ERROR` without leaking its error text, a wrong-key response `SIGNATURE_MISMATCH`, the missing-key-source, unknown-option, stray-outer-field, competing-mode, caller-supplied-request, and stray-inner-field configuration errors (all before any network, with zero fetch calls), and the multi-label async path over a loopback server (dual-signed merchant/gateway round-trip with per-label async resolvers, the gateway resolver called exactly once and the merchant resolver at least once, pinning the dry-run label; one tampered label throwing the first failure with the good label still visible on the attached array). A mutation check in an isolated scratch copy confirms the tests pin the async dispatch: disabling the async live branch makes exactly the seven async-dependent tests go red while the six configuration and gate tests stay green. The README `verifiedFetch` section gains the async paragraph, and the test counts move 3194 → 3207.

- Async throwing twins for request verification (backlog #1472): new `verifyRequestOrThrowAsync(req, opts)` and `verifyAllLabelsOrThrowAsync(req, opts)` entry points (both exported from `src/index.ts`), the request-side mirror of the response-side `verifyResponseOrThrowAsync` / `verifyAllResponseLabelsOrThrowAsync` (#1447). Each awaits its async non-throwing twin and throws a `VerifyError` carrying the failing label's stable `.code` instead of returning `{ ok: false, ... }` — an async-keyResolver caller (JWKS fetched on demand, Vault, KMS) no longer has to hand-roll `if (!r.ok) throw` and risk dropping the code. On success the single-label twin returns the same verified identity shape `verifyRequestOrThrow` returns (`label`, `keyid`, `alg`, `nonce`, `tag`, `created`, `expires`, `coveredComponents`); the multi-label twin returns the per-label success results in wire order and attaches the full per-label array as `.verifyResults` on the thrown error — a detached copy, so a bad gateway co-signature never hides the merchant label that verified. An unsigned request returns `[]` without throwing on the multi-label twin, exactly as `verifyAllLabelsAsync` does, and caller configuration errors still throw a plain `Error`, never a `VerifyError`. No new option is introduced and no sync code changes: the twins only delegate, so the sync throwing entry points are untouched (pinned by a parity test comparing identities and error codes across the sync/async twins). Thirteen new tests — nine in `test/verifyRequestAsync.test.ts` (identity on success, tampered signature `SIGNATURE_MISMATCH`, tampered body `BODY_DIGEST_MISMATCH`, unknown keyid `KEY_RESOLUTION_FAILED`, resolver-throw and non-`KeyObject` containment to `VERIFICATION_ERROR` without leaking the resolver's error or the offending value, unsigned request `MISSING_SIGNATURE_INPUT`, configuration errors still naming `verifyRequestAsync` as plain `Error`s, sync/async throwing parity) and four in `test/verifyAllLabelsAsync.test.ts` (all-labels success, one tampered label throwing the first failure with the full array attached plus a detachment check, missing required label `MISSING_REQUIRED_LABEL` with the array attached, unsigned request returning `[]`) — cover the acceptance list. A mutation check in an isolated scratch copy confirms the tests pin the wiring: delegating the single-label twin to the sync `verifyRequest` makes seven of its tests go red (the async resolver is never awaited, so every async-dependent verdict changes, and configuration errors name `verifyRequest` instead of `verifyRequestAsync`), and dropping `verifyResults` from the multi-label twin makes its two attachment tests go red, while the unsigned-request, parity, and success tests stay green as designed. The README async-verification section and error-code section gain the twins, and the test counts move 3181 → 3194.

- The CLI demo now shows an asynchronous `keyResolver` for response verification end to end (backlog #1463): a new segment, placed last after the request-side async-keyResolver segment (#1450), drives a counting async resolver (each call awaits one `setImmediate` tick first, so the async hop is real) through a `keyid` rotation over `verifyResponseAsync` on a signed settlement response — the old keyid resolves and verifies before the rotation (1 async call), the new keyid resolves and the re-signed response verifies after it (2 calls), and the retired old keyid is refused with `KEY_RESOLUTION_FAILED` (3 calls). Three new demo tests pin the segment's `DemoResult` fields, its printed lines and their byte-identity between runs, and re-derive the rotation shape outside the demo with a fresh resolver; the neighboring request-side async lines test now expects the response twin next. A mutation check in an isolated scratch copy confirms the new tests pin the rotation wiring: with the rotation disabled (the generation never advances), the demo's own fixture assertion throws naming the response segment and 2 of the 3 new tests go red — the independent re-derivation test, which builds its own resolver, is correctly unaffected. The README demo section, async-verification section, and response section gain the segment, and test counts move 3165 → 3168.

- Fetch deadline for the verified-fetch client (backlog #1460): new opt-in `VerifiedFetchOptions.timeoutMs` bounds the fetch (time to first response) when the caller passed no `AbortSignal` — previously cancellation only worked through `init.signal` (#1112), so a signal-less caller had no way to bound the wait on a hung payment-gateway peer. Once the deadline elapses the fetch is aborted and the call rejects with `verifiedFetch: request timed out after <timeoutMs>ms`, a plain `Error`, never a `VerifyError`. Internally a dedicated `AbortController` merges the caller's abort and the deadline into one signal, so either can end a hung fetch, and the deadline also races the fetch promise itself, so an implementation that ignores its signal still cannot hold the call past the deadline (the race reports the timeout, never the fetch's own `AbortError`). Without `timeoutMs` the caller's signal passes through by identity, exactly as before; with both, whichever fires first ends the fetch, and a caller abort is reported as the fetch's own abort error, never as a timeout. The timer is cleared as soon as the fetch settles either way, so a settled call leaves no handle behind. The deadline bounds the fetch only: a slow body read after a fast first response is still governed by the caller's signal alone, and it is a client-side bound only — it does not extend the server's verification window (`created` / `expires` / freshness options still apply once the response arrives). A non-positive-integer `timeoutMs` is a configuration error, thrown before any network happens, like a bad `maxBodyBytes`. Seven new tests in `test/verifiedFetchTimeout.test.ts` cover the deadline firing on a hung injected `fetchImpl` (pinned message, the implementation seeing an aborted signal), a fast response verifying normally inside the deadline, eight illegal `timeoutMs` values failing fast with zero fetch calls, the caller's signal abort winning over a long deadline, the timer being cleared after settle (the merged signal still un-aborted 150 ms past a 50 ms deadline), the default global fetch being bounded against a hung loopback server, and the deadline not killing a slow body read (the caller's later abort wins with `AbortError`). A mutation check in an isolated scratch copy confirms the tests pin the wiring: neutering the deadline (the timer fires but neither rejects nor aborts) makes exactly the two deadline tests go red on the 5 s settle guard while the other five stay green. The README `verifiedFetch` section gains the `timeoutMs` paragraph, and the test counts move 3158 → 3165.

- Caller-required body binding (backlog #1457): new opt-in `VerifyOptions.requireContentDigest` rejects a request that carries a non-empty body (`string` / `Buffer` / `Uint8Array`) but no `content-digest` header with `MISSING_CONTENT_DIGEST` — previously the body-digest check only ran when the header was present, so a signed request with a body and no digest at all verified against headers alone and the body could be swapped freely after signing. The gate runs after the header parses and before the signature base is rebuilt, before any key resolution and before any crypto work, so a forged signature on a digest-less body reports `MISSING_CONTENT_DIGEST` rather than `SIGNATURE_MISMATCH`: it is a policy violation, not an authenticity verdict, like the `allowedAlgs` gate. An empty or absent body passes (there is nothing to bind); a legacy RFC 3230 `Digest` header does not satisfy the requirement — only `content-digest` does; when the header is present the existing digest check runs unchanged (a mismatched body still reports `BODY_DIGEST_MISMATCH`). Unlike `requiredComponents: ["content-digest"]`, which additionally forces the signer to cover the header, this only demands that a digest be present — the caller's choice when the signer is a third party whose covered-component list the verifier does not control. `VerifyAllOptions.requireContentDigestByLabel` partitions the requirement per label in `verifyAllLabels` / `verifyAllLabelsAsync` (a label in the map is checked against its own boolean, other labels fall back to the global flag, non-boolean map values are configuration errors), and `verifyResponse` / `verifyAllResponseLabels` inherit the check by delegating to the same functions; `verifyRequestAsync` has the same gate, and `verifyRequestOrThrow` throws `VerifyError` with the code. The key is registered in `VERIFY_OPTION_KEYS` / `VERIFY_ALL_OPTION_KEYS`, so a misspelled option still fails closed. Twenty-two new tests in `test/requireContentDigest.test.ts` cover the string/Buffer/Uint8Array digest-less rejections, the existing digest path (matching header verifies, tampered body `BODY_DIGEST_MISMATCH`), empty/absent bodies passing, default opt-out and explicit `false` unchanged, the forged-signature pre-crypto verdict, the legacy `Digest` header not satisfying the requirement, the `OrThrow` twin, the async entry point, the unknown-option fail-closed check, per-label isolation (merchant strict / gateway lenient, global fallback, per-label `false` overriding global `true`, non-boolean map value rejected, async twin), and response-side inheritance (single- and multi-label). The README Body binding bullet, per-label section, FAQ, Limitations, and error-code table gain the option, and the test counts move 3136 → 3158.

- Caller cancellation for the `refreshIfStale()` convenience wrapper (backlog #1454): `JwksKeyStore.refreshIfStale({ signal })` takes the same `JwksRefreshOptions` as `refresh()` and passes the caller signal through, so a manual polling loop can be cancelled the same way a direct `refresh()` can — on shutdown, or when the endpoint is being replaced. A signal already aborted when the call starts returns `false` without fetching (no refresh was attempted, so `stats()` does not move), instead of `refresh()`'s throw: a cancelled caller asked for no refresh, and `false` reports that none happened. An abort while the delegated refresh is running cancels the default fetch through the same `AbortController` the `fetchTimeoutMs` deadline uses, interrupts a retry backoff wait at once, and starts no new attempt; the refresh throws `JwksKeyStore: JWKS refresh aborted`, the previous snapshot and freshness timestamp stay untouched, and it counts once as a refresh failure. A non-`AbortSignal` signal, or a non-object options value, is a configuration error thrown before any fetch. The same two honest limits apply: a custom `fetchImpl` never receives the signal, so an in-flight custom fetch runs to completion and the abort is honoured before the snapshot is swapped; and a call that joins a refresh already in flight shares that refresh's outcome, so its own signal is ignored. `startAutoRefresh()` ticks still take no signal and never pass one through: the timer itself has none. Nine new tests in `test/jwksRefreshIfStaleSignal.test.ts` cover the pre-aborted zero-fetch case on never-refreshed, seeded-stale, and fresh stores (all returning `false` with stats untouched), the non-`AbortSignal` and non-object configuration errors, mid-fetch cancellation of the default fetch (including the signal reaching the fetch), abort during the retry backoff (one fetch, no second attempt), the live-signal happy path (stale returns `true`, fresh returns `false`, stats counting once per refresh), and the joiner case. The README JWKS section gains the `refreshIfStale` cancellation usage and the test counts move 3127 → 3136.

- Async key resolution for the verified Node handler (backlog #1451): new `createVerifiedHandlerAsync(verifyOpts, handler, opts?)` (plus the `CreateVerifiedHandlerOptionsAsync` type, both exported from `src/index.ts`) lets a webhook receiver hand an asynchronous `keyid`→key lookup — a JWKS endpoint fetched on demand, a Vault, a KMS — directly to the handler instead of hand-rolling `verifyRequestAsync` + body cap + freshness. It is a step-for-step mirror of `createVerifiedHandler`, which is untouched (verified by diff: the only sync-code change is the widened parameter types of the two creation-time dry-run asserts, and the parity test pins identical verdicts): the same `maxBodyBytes` cap (413 `BODY_TOO_LARGE` before any verification runs, the key resolver never called), the same `fromNodeRequest` adaptation (400 `MALFORMED_REQUEST`), the same 401 body `{ error: "signature verification failed", code }` with no reason or stack, the same opt-in `signResponse` / `signResponses` response signing (still synchronous — only the request-side key lookup is awaited), and the same creation-time validation, with errors naming `createVerifiedHandlerAsync`. The single-label `verifyOpts` is a `VerifyOptionsAsync` and `opts.verifyAllLabels` an `Omit<VerifyAllOptionsAsync, "label">`, so per-label `keyResolvers` may be asynchronous too; a synchronous resolver keeps working unchanged. The creation-time dry runs reuse the sync asserts — the single-label dry run is over an unsigned request and the multi-label dry run's dummy signature carries no `keyid`, so neither ever invokes the resolver. The library sets no timeout on the resolver — the README handler section and the factory JSDoc say so honestly (bound the latency in the resolver's own layer). Thirteen new tests in `test/nodeHttpVerifiedHandlerAsync.test.ts` cover the async round-trip (with a real `setImmediate` await in the resolver), sync-resolver compatibility, a throwing async resolver contained to `VERIFICATION_ERROR` without leaking its error text, unknown keyid `KEY_RESOLUTION_FAILED`, a resolver returning the wrong key failing with `SIGNATURE_MISMATCH`, the 413 path never calling the async resolver, the freshness window (`EXPIRED`) and `requiredComponents` (`MISSING_REQUIRED_COMPONENT`) honored, sync/async parity on good and tampered requests, creation-time errors naming the async factory (no key source, bad `maxBodyBytes`, unknown option), and the multi-label path via per-label async `keyResolvers` (dual-signed 200 with the aggregate `perLabelResults`, one tampered label 401). A mutation check in an isolated scratch copy confirms the tests pin the async wiring: delegating the async factory to the sync `verifyRequest` / `verifyAllLabels` makes the seven async-dependent tests go red while the six gate and configuration tests stay green. The README handler section gains the async usage and the test counts move 3114 → 3127.

- The CLI demo now shows an asynchronous `keyResolver` end to end (backlog #1450): a new segment, placed last after the JWKS single-flight segment, drives a counting async resolver (each call awaits one zero-delay tick first, so the async hop is real) through a `keyid` rotation over `verifyRequestAsync` — the old keyid resolves and verifies before the rotation (1 async call), the new keyid resolves and verifies after it (2 calls), the retired old keyid is refused with `KEY_RESOLUTION_FAILED` (3 calls), a never-served keyid is refused with the same code (4 calls), and a throwing async resolver is contained to `VERIFICATION_ERROR` with the library's own reason, never the resolver's error text. Three new demo tests pin the segment's `DemoResult` fields, its printed lines and their byte-identity between runs, and re-derive the rotation shape outside the demo with a fresh resolver; the neighboring JWKS single-flight lines test now expects the async segment next. A mutation check in an isolated scratch copy confirms the new tests pin the rotation wiring: with the rotation disabled (the generation never advances), the post-rotation verification fails with `KEY_RESOLUTION_FAILED` and the retired keyid resolves again, so 2 of the 3 new tests go red — the independent re-derivation test, which builds its own resolver, is correctly unaffected. The README demo section and async-verification section gain the segment, and test counts move 3111 → 3114.

- Async key resolution for response verification (backlog #1447): new `verifyResponseAsync(res, opts)` and `verifyAllResponseLabelsAsync(res, opts)` entry points (plus `verifyResponseOrThrowAsync` / `verifyAllResponseLabelsOrThrowAsync` throwing twins and `VerifyResponseOptionsAsync` / `VerifyAllResponseOptionsAsync` types, all exported from `src/index.ts`) let a response verifier hand an asynchronous `keyid`→key lookup — a JWKS endpoint fetched on demand, a Vault, a KMS — directly to verification instead of pre-fetching the key. Each is a step-for-step mirror of its sync twin (the sync functions are untouched — verified by diff: the only sync-code change is the additive extension of the caller-name unions in `assertHeaderLengthLimit`, `checkSignatureHeaderLengths`, `assertStatus`, and `requestComponentError`, and the parity tests pin identical verdicts): the same option keys (no new option is introduced, so the unknown-option check runs against the same `VERIFY_RESPONSE_OPTION_KEYS` / `VERIFY_ALL_RESPONSE_OPTION_KEYS` tables — no key-table sync was needed), the same verdict codes in the same check order (a response failing an earlier gate never invokes the resolver), the same `;req` binding against the attached triggering request, and the same sync `replayCache` (checked only after the cryptographic check passes, so a failed verification never records a nonce, per backlog #1444). An unknown `keyid` still fails with `KEY_RESOLUTION_FAILED`; a resolver that throws, or that resolves to a value that is not a `KeyObject`, is contained to `VERIFICATION_ERROR` without copying the resolver's own error (or the offending value) into the result, per label on the multi-label path. The library sets no timeout on the resolver — the README async-response section and SECURITY.md say so honestly (bound the latency in the resolver's own layer; no unbounded network fetch inside verification). Twenty new tests in `test/verifyResponseAsync.test.ts` cover the async round-trip (with a real await in the path), sync-resolver compatibility, keyid rotation, unknown keyid, throw and non-KeyObject containment (asserting the reason carries neither the thrown secret nor the offending value), resolver-not-called for a missing `signature-input`, tampered-status `SIGNATURE_MISMATCH`, sync/async parity (good, tampered, and too-old responses, single- and multi-label), `;req` round-trip and the no-request guard naming `verifyResponseAsync`, unknown-option and bad-status configuration errors naming the async entry point, both OrThrow twins, dual-label round-trip via per-label async `keyResolvers` and via the global async `keyResolver` fallback, per-label throw isolation, `requiredLabels` synthetic failures (including the unsigned-response `[]` case), and a tampered gateway label not blocking the merchant label. A mutation check in an isolated scratch copy confirms the tests pin the async wiring: delegating `verifyResponseAsync` to the sync `verifyRequest` makes the nine async-dependent single-label tests go red while the guard and configuration-error tests stay green. The README response section gains an async paragraph and the async-verification section points at the response twins, and test counts move 3091 → 3111.

- Benchmark now covers the single-label `verifyRequest` through a live `JwksKeyStore` path (backlog #1446): a new `verifyRequest JwksKeyStore (1 label)` row measures the accepting steady state a gateway pays when its keys live behind a JWKS endpoint — one measured op verifies one pinned ed25519 fixture through `keyResolver: store.resolve` (passed by reference) against a store restored offline from a fixed three-kid snapshot, self-checking on every pass that the result is ok, the returned `keyId` equals the pinned kid, and `store.stats().hits` grew by exactly one. Outside timing the bench pins the fail-closed half: an unknown kid fails with exactly `KEY_RESOLUTION_FAILED` and the pinned reason, a snapshot restored 1000 seconds past its 300-second TTL still resolves (`isStale()` is advisory only), and a store capped with `maxStaleSec: 600` still resolves exactly at the bound but refuses one second past it, surfacing as `KEY_RESOLUTION_FAILED`. Measured 2026-11-28 it came in at 5,593 ops/sec (178.78 µs/op), against 5,622 ops/sec (177.86 µs/op) for the same run's plain ed25519 verify row — the expected shape, since the store lookup is sub-microsecond against a ~178 µs verification. The README Benchmarks table and per-row paragraph gain the new row (153 rows); the other rows keep their 2026-11-23 values.

- Caller cancellation for JWKS refresh (backlog #1445): `JwksKeyStore.refresh({ signal })` (new exported `JwksRefreshOptions` type) lets the caller stop a refresh it started. A signal already aborted when the call starts throws `JwksKeyStore: JWKS refresh aborted` at once — no fetch is attempted, the snapshot and `lastRefreshedAt` are untouched, and `stats()` does not move, since no refresh was attempted. An abort while the refresh is running cancels the default fetch through the same `AbortController` the `fetchTimeoutMs` deadline uses (the caller's abort wins over the deadline, so the error is the aborted one, not the timeout one), interrupts a retry backoff wait at once — including a `Retry-After` wait — and starts no new attempt; the refresh throws the same aborted error, the previous snapshot and freshness timestamp stay untouched, and it counts once as a refresh failure. A non-`AbortSignal` signal, or a non-object options value, is a configuration error thrown before any fetch. Two honest limits are pinned by tests and documented in the class JSDoc, `refresh()`'s JSDoc, and the README: a custom `fetchImpl` never receives the signal, so an in-flight custom fetch runs to completion and the abort is honoured before the snapshot is swapped (and before a `304` advances freshness); and a call that joins a refresh already in flight shares that refresh's outcome, so its own signal is ignored. `refreshIfStale()` and `startAutoRefresh()` take no signal and never pass one through. Twelve new tests in `test/jwksRefreshAbortSignal.test.ts` cover the pre-aborted zero-fetch case on empty and seeded stores (stats untouched), the non-`AbortSignal` and non-object configuration errors, mid-fetch cancellation of the default fetch (including the signal reaching the fetch with no timeout configured), abort winning over a 5,000 ms timeout, abort during the fixed backoff and during a `Retry-After: 30` wait (one fetch, no second attempt), the custom-`fetchImpl` and body-read cases where the call runs to completion and the abort is honoured before the swap, the never-aborted happy path, and the joiner case. Two mutation checks in an isolated scratch copy confirm the tests pin the wiring: unlinking the caller signal from the fetch controller and the retry sleeps makes the three linkage tests (mid-fetch, backoff, `Retry-After`) time out, and neutering the abort checkpoints makes the four checkpoint tests (both pre-aborted cases, custom-`fetchImpl`, body-read) go red. The README JWKS section gains a caller-cancellation paragraph and the observability paragraph gains the abort-counting sentence, and test counts move 3079 → 3091.

- Single-label failed verifications never consume the nonce (backlog #1444): five new tests in `test/nonceNotConsumedOnFailure.test.ts` pin the crypto-first, nonce-second order for the plain `verifyRequest` + `ReplayCache` path — a tampered ed25519 signature fails with `SIGNATURE_MISMATCH` and leaves the cache empty (`has` under the wire keyid scope false, `size` 0, `exportSnapshot()` empty), the genuine request carrying the same nonce then verifies first time and only its second presentation fails with `NONCE_REPLAY`, repeated forgeries never turn into a replay, the same holds through `verifyRequestOrThrow` (the thrown failure records nothing), and a forged nonce string on a failed attempt is not recorded either (a genuine request carrying that nonce string still verifies). No source change: the `cache.check` call already runs only after every check passes. A mutation check in an isolated scratch copy confirms all five tests go red when the nonce is recorded before crypto verification. The README nonce section gains the failed-attempt sentence, and test counts move 3074 → 3079.

- Clock-rewind replay protection is now pinned by tests (backlog #1443): six new tests in `test/replayClockRewind.test.ts` prove a backwards clock jump (NTP correction, VM restore) never reopens the replay window — a nonce seen at `T0` still replays when the clock is rewound to `T0-100` (`check` and `has` agree, `size` stays 1), `exportSnapshot()` at the rewound time still contains the entry with its original `seenAt`, `prune()` at capacity evicts only the LRU entry and never drops a future-dated entry as expired, scoped entries replay independently under rewind, and `release()` still forgets exactly the rewound entry; advancing the clock to exactly `T0+ttlSec` expires the entry and one second later it re-records with a fresh timestamp, so the expiry semantics are unchanged. No source change: the `now - seenAt < ttlSec` comparison already had the property, it just had no test. A mutation check confirms the three `check`-path tests go red when the replay test is weakened to require `now >= seenAt`. The README ReplayCache section gains the rewind sentence, and test counts move 3068 → 3074.

- Async key resolution for verification (backlog #1439): new `verifyRequestAsync(request, opts)` and `verifyAllLabelsAsync(request, opts)` entry points (plus `VerifyOptionsAsync` / `VerifyAllOptionsAsync` / `AsyncKeyResolver` types, all exported from `src/index.ts`) let callers hand an asynchronous `keyid`→key lookup — a JWKS endpoint fetched on demand, a Vault, a KMS — directly to verification instead of pre-fetching the key. The async resolver accepts `(keyId) => KeyObject | undefined | Promise<KeyObject | undefined>`, so a synchronous resolver keeps working through the async entry points unchanged. The async path is a step-for-step mirror of the sync one (the sync functions are untouched — verified by diff: the only sync-code change is the additive extension of the caller-name unions in four shared validators, and the parity tests pin identical verdicts): the same option keys (no new option is introduced, so the unknown-option check runs against the same `VERIFY_OPTION_KEYS` / `VERIFY_ALL_OPTION_KEYS` tables — no key-table sync was needed), the same verdict codes in the same check order (a request failing an earlier gate never invokes the resolver), the same `candidateKeys` rotation walk, and the same sync `replayCache` / `NonceStore` (checked only after the cryptographic check passes, so a failed verification never records a nonce, per backlog #1444). An unknown `keyid` still fails with `KEY_RESOLUTION_FAILED`; a resolver that throws, or that resolves to a value that is not a `KeyObject`, is contained to `VERIFICATION_ERROR` without copying the resolver's own error (or the offending value) into the result. The library sets no timeout on the resolver — the README Async verification section and SECURITY.md say so honestly (bound the latency in the resolver's own layer; no unbounded network fetch inside verification). Twenty-eight new tests in `test/verifyRequestAsync.test.ts` (17) and `test/verifyAllLabelsAsync.test.ts` (11) cover the async round-trip (with a real await in the path), sync-resolver compatibility, unknown keyid, throw and non-KeyObject containment (asserting the reason carries neither the thrown secret nor the offending value), resolver-not-called for an earlier gate failure, tampered-signature nonce non-consumption, replay rejection, the `candidateKeys` walk, static-key use, unknown-option and missing/mutually-exclusive key-source configuration errors, `expectedKeyId` pinning after async resolution, HMAC async resolution, dual-label round-trip via a global async resolver and via per-label `keyResolvers`, per-label throw/unknown-keyid isolation, one tampered label, `requiredLabels` synthetic failures (including the unsigned-request case), per-label vs shared replay-store partitioning under the keyid-scoped nonce contract, and sync/async parity (deep-equal results on good, tampered, and expired requests, single- and multi-label). A mutation check confirms the throw-containment test goes red when the resolver's error message is copied into the reason (16/17 pass). Test counts move 3040 → 3068.

- The CLI demo now shows a caller-supplied `NonceStore` end to end (backlog #1437): a new segment, placed right after the per-label replay-cache segment, drives a plain `Map`-backed store keyed by (`keyid`, nonce) — the scope contract of backlog #1412 — over three fresh ed25519 key pairs sharing one nonce string: the first presentations under keyids A and B both verify with one entry per scope (store size 2), the same keyid's second presentation fails with `NONCE_REPLAY` (store stays at 2), and a forged keyid C signature (last signature byte flipped) fails with `SIGNATURE_MISMATCH` without recording anything, so the genuine keyid C signature still verifies first time (store ends at 3). Two new demo tests pin the segment's `DemoResult` fields and its printed lines and confirm the lines are byte-identical between runs; the neighboring per-label replay-cache lines test now expects the custom-store segment next. A mutation check confirms the new test goes red when the scope is dropped from the store key (the second keyid's first presentation is rejected as a replay). The README nonce section gains a demo pointer, and test counts move 3038 → 3040.

- Benchmark now covers the `verifyRequest` custom-`NonceStore` path (backlog #1436): a new `verifyRequest custom NonceStore (2 keyids)` row measures the scoped accepting steady state a multi-tenant gateway pays when it brings its own nonce store — one measured op verifies two pinned ed25519 fixtures sharing the nonce `"bench-custom-nonce-1"` but signed under different keyids against a fresh caller-supplied `Map`-backed `NonceStore`, self-checking on every pass that both results are ok and the store holds exactly one entry per keyid scope. Outside timing the bench pins the same-keyid second presentation's `NONCE_REPLAY` code and reason, the keyid-less signature's `""`-scope isolation, and a forged signature's non-polluting `SIGNATURE_MISMATCH` result. Measured 2026-11-28 it came in at 2,733 ops/sec (365.85 µs/op), against 2,940 ops/sec (340.13 µs/op) for the same run's `verifyRequest replayCache` row — the expected shape, since one measured op performs two full verifications against a fresh store. The README Benchmarks table and per-row paragraph gain the new row; the other rows keep their 2026-11-23 values.

- Benchmark now covers the `verifiedFetch` redirect-policy paths (backlog #1435): a new `verifiedFetch redirect (default error, loopback 302)` row measures the rejection steady state a settlement caller pays when the gateway answers with a redirect — one measured op signs the same settlement-instruction POST as the single-label row and fetches the loopback 302 under the default `redirect: "error"` policy, re-pinning on every pass that the fetch rejects with the `fetch failed` TypeError before the signed request reaches the target, with the target-hit count snapshotted before timing and asserted unchanged after. Outside timing the bench pins the same-origin `"follow"` (verified, `finalUrl` naming the settlement endpoint), the cross-origin `"follow"` refused before any verification runs (the fetch did follow, so the second server was hit once — the documented honest limit, pinned in the count), the same call with `allowCrossOriginRedirect: true` verifying and reporting the cross-origin `finalUrl`, and `"manual"` returning the unsigned 302, which fails verification with `MISSING_SIGNATURE_INPUT` while the target stays unfetched. Measured 2026-11-27 it came in at 1,592 ops/sec (628.16 µs/op), against 755.7 ops/sec (1323.27 µs/op) for the same run's single-label round trip — about 2.1× the throughput, the expected shape, since the rejection pays the request signing and one loopback fetch of the 302 but never the response signing or verification. A mutation check re-run during verification confirms the bench self-check fails (exit 1, `followed redirect finalUrl gave http://127.0.0.1:36155/target (expected http://127.0.0.1:36155/target)`) when the pinned same-origin `finalUrl` expectation is changed. The README Benchmarks table gains the new row (151 rows); the other rows keep their 2026-11-23 values.

- Benchmark now covers the `JwksKeyStore.resolve` `maxStaleSec` cutoff path (backlog #1433): a new `JwksKeyStore.resolve (maxStaleSec cutoff)` row measures the refusal steady state a gateway pays when its JWKS refresh has stopped happening — one measured op is one `resolve()` of a known kid against a three-shape snapshot (ed25519 / P-256 / RSA) restored offline with `maxStaleSec: 300` and an injected clock one second past the bound, re-pinning on every pass that it returns `undefined` and the `staleResolutions` counter steps by exactly warmup + timed iterations (asserted once after timing, so no `stats()` read pollutes the measured path). Outside timing the bench pins the in-window resolution (60s in), the exact-boundary resolution (exactly 300s still resolves), the past-cutoff refusal counting exactly one `staleResolutions` per call, the refresh recovery (a `refresh()` past the cutoff re-fetches from the stub and resolution recovers), and the restored-old-snapshot refusal (a snapshot exported before that refresh, restored into a fresh store, is refused once the clock is past the bound, while a restore at the fetch instant resolves). Measured five times during verification on 2026-11-27 it came in at 4,948,707 ops/sec (0.20 µs/op), 5,192,764 ops/sec (0.19 µs/op), 3,862,828 ops/sec (0.26 µs/op), 5,580,814 ops/sec (0.18 µs/op) and 7,360,861 ops/sec (0.14 µs/op); the plain hit row in the same runs measured 8,118,333, 5,151,072, 8,185,785, 1,567,441 and 4,983,952 ops/sec — the refusal stays sub-microsecond in every run and the spread tracks the hit row's own run-to-run spread. An earlier 2026-11-27 measurement of 901,070 ops/sec under heavy host load did not reproduce and is superseded by these five runs; the README row carries the latest (fifth) measurement. A mutation check re-run during verification confirms the bench self-check fails (exit 1, `boundary resolve missed the ed25519 kid`) when the boundary probe is moved one second past the cutoff. The same change repairs the bench's replay-cache self-checks, which had gone stale after the #1411 lifetime-consistency check and the #1412 keyid-scoped nonce change: `npm run bench` on the previous HEAD exited 1 before the first measured row (`verifyRequest: replayCache is configured but the signature lifetime is unbounded...`); the replay-cache verify calls now pass `maxSignatureAgeSec: 3600`, the shared-store multi-label contrast follows the keyid-scoped contract, and the snapshot-restore fixtures use the keyid-scoped entry triples with the unsupported-version probe moved from v2 to v3. The README Benchmarks table gains the new row (150 rows); the other rows keep their 2026-11-23 values, since the 2026-11-27 run happened under heavy host load and its crypto-heavy rows are not republished.

- The CLI demo now shows the `JwksKeyStore` `maxStaleSec` cutoff end to end (backlog #1431): a new segment, placed right after the JWKS refresh segment, drives a store with `maxStaleSec: 300` over a real loopback JWKS endpoint and an injected clock — the key resolves and the request verifies inside the window and exactly at the 300-second bound, one second past it `resolve()` returns `undefined` and verification fails closed with `KEY_RESOLUTION_FAILED` while `stats().staleResolutions` steps to 1, a `refresh()` re-fetches and the same request verifies again, and a snapshot exported before that refresh and restored into a fresh store is refused the same way once the clock is past the bound. One new demo test pins the segment's `DemoResult` fields and its printed lines and confirms the lines are byte-identical between runs; the neighboring JWKS refresh lines test now expects the maxStaleSec segment next. A mutation check confirms the new test goes red when the cutoff comparison is changed from `>` to `>=` (the boundary verification is refused and `staleResolutions` steps to 2). The README JWKS cutoff section gains a demo pointer, and test counts move 3037 → 3038.

- The CLI demo now shows the `verifiedFetch` redirect policy end to end (backlog #1429): a new segment, placed right after the multi-label verified-fetch segment, runs four `verifiedFetch` calls against two loopback servers (a different port is a different origin) — the default policy (`redirect` unset) refuses a 302 before the signed request reaches the target (the fetch itself rejects with `fetch failed`, target hit 0 times, so there is no `finalUrl` to report — one correction to the backlog sketch, which asked for a `finalUrl` assertion on the throwing call); `"follow"` follows a same-origin 302 and verifies the landing response with `finalUrl` naming the settlement endpoint; `"follow"` to a cross-origin 302 is refused before verification (the fetch did follow, so the second server was hit once — the documented honest limit, pinned in the fixture); and `"manual"` returns the unsigned 302 itself, which fails verification with `MISSING_SIGNATURE_INPUT` while the target stays unfetched. Three new demo tests pin the segment's `DemoResult` fields and its printed lines and confirm the lines are byte-identical between runs; the neighboring multi-label lines test now expects the redirect segment next. A mutation check confirms the new tests go red when the default policy is changed to `"follow"` (the default call follows instead of refusing). The README demo section and verifiedFetch section gain demo pointers, and test counts move 3034 → 3037.

- Benchmark now covers the response-side replay-defense paths (backlog #1338): two new rows — `verifyResponse replayCache` measures the single-label response replay check over the same ed25519-signed settlement response as the `verifyResponse` row (same keys, same pinned `created`, same `@status` + content-digest coverage) with a pinned nonce: one measured op verifies the fixture twice against a fresh `ReplayCache` (first presentation ok with the nonce echoed, second rejected with exactly `NONCE_REPLAY` and the pinned reason), with the no-cache default, the nonce-less bypass (cache stays empty), the `requireNonce` + cache `MISSING_NONCE` rejection, and the tampered-status non-pollution pinned outside timing; `verifyAllResponseLabels replayCacheByLabel (2 labels)` measures the per-label form over the same dual-signed fixture as the `verifyAllResponseLabels` row (merchant ed25519 + gateway hmac-sha256, same bare nonce in both labels): one measured op verifies the dual twice against fresh per-label caches (first presentation ok in each store, second `NONCE_REPLAY` in both), with the shared-store contrast (one global cache passes the merchant and replay-rejects the gateway on first presentation), the unmapped-label global fallback, and the no-cache default pinned outside timing. In this run the new rows measured 2,553 ops/sec (391.68 µs/op) against 4,104 ops/sec for the same run's plain `verifyResponse` row, and 1,651 ops/sec (605.79 µs/op) against 3,910 ops/sec for the same run's plain `verifyAllResponseLabels` row — both slower as expected, since each measured op verifies twice (first presentation plus the replay rejection, the second call still paying full verification before the cache lookup). A mutation check confirms the bench self-check fails (exit 1) when the pinned `NONCE_REPLAY` reason is changed. The README Benchmarks table is refreshed from the same run (149 rows, 2026-11-23, Node v24.22.1, AMD EPYC 9D25).

- `JwksKeyStore.stats()` now reports repeated `kid`s (backlog #1335): a new `duplicateKids` counter counts how many times a `kid` repeats inside one fetched JWKS document or one restored snapshot — the same `kid` listed twice counts 1, three times counts 2 — while the later entry still wins and is the key served. The count is committed only when the document or snapshot is successfully installed (a failed refresh or restore leaves it untouched, like the other counters) and `clear()` resets it with the rest. Eleven new tests in `test/jwksDuplicateKidStats.test.ts` pin the behavior: a duplicate-kid refresh serves the later key (a signature under the new key verifies, one under the retired first key fails `SIGNATURE_MISMATCH`) and counts 1, triple repeats count 2, distinct kids count 0, counts accumulate across refreshes, unsigned and signed snapshot restores count the same way, an exported old snapshot still restores and verifies after a duplicate refresh, `clear()` zeroes the counter, and a refresh that fails on a later entry does not count the repeat it already saw. Test counts move 2540 → 2551.

- Response-side required-freshness tests (backlog #1331): twelve new tests in `test/responseRequireFreshness.test.ts` pin what the request side already covered in `test/requireFreshness.test.ts` and `test/requireCreatedExpiresByLabel.test.ts` but the response side only trusted to forwarding — `verifyResponse` under `requireCreated` / `requireExpires` rejects a hand-built dateless response signature with `MISSING_CREATED` / `MISSING_EXPIRES` (both missing reports `MISSING_CREATED` first), a fully-dated response passes both requirements, the gates stay off by default, a forged undated response still reports `SIGNATURE_MISMATCH` before any presence check, and `verifyResponseOrThrow` throws a `VerifyError` with the stable code; the per-label section drives `verifyAllResponseLabels` with `requireCreatedByLabel` / `requireExpiresByLabel` — a merchant gated on `created` (or `expires`) fails while an ungated gateway with the same missing field passes, a global `requireCreated: true` plus `requireCreatedByLabel: { merchant: false }` exempts only the mapped label while the unmapped gateway still falls back to the global, and both maps on the merchant fail it on `created` first while the gateway passes. The dateless response signatures are hand-built with the public `buildSignatureBase` + raw ed25519 primitives over the exact `RequestLike` shape `verifyResponse` synthesizes (empty method, the reserved `.invalid` URL, `@status` bound), since `signResponse` always emits `created`. A mutation check confirms the four per-label tests go red when the map pass-through is stripped from `verifyAllResponseLabels` (8 of 12 pass) while the single-label tests stay green. Test counts move 2528 → 2540.

- Benchmark now covers the private-JWK import/export and key self-description paths (backlog #1322): five new rows — `importPrivateKeyJwk (ed25519 + P-256)` imports two fixed private JWKs per call (ed25519 via `exportPrivateKeyJwk`, P-256 via `exportPrivateKeyJwkP256`, each through the JSON wire form), re-pinning the imported type and curve on every pass, with the full PKCS#8 DER round-trip equality and the wrong-curve export/import rejections asserted outside timing; `exportPrivateKeyJwkP256 (P-256)` exports one fixed P-256 private key per call against the pinned deterministic JWK, with the wrong-curve export rejections outside timing; and `describeKey`, `inferAlgFromKeyShape` and `algMatchesKeyShape` over one fixed key of each of the six supported shapes (ed25519, P-256, P-384, P-521, RSA-2048, a 32-byte HMAC secret), re-pinning hand-written descriptions, algorithms and a true/false match matrix on every pass, with the unmappable-shape inference rejection and the unknown-algorithm non-match outside timing. The Benchmarks table is refreshed from the same run (147 rows) and the run date moves to 2026-11-22. A mutation check confirms the bench goes red when a pinned expectation is broken (the P-256 `describeKey` description changed → bench exits 1 with the pinned mismatch). In this run the new rows measured ~8,929 ops/sec (import), ~79,044 ops/sec (export), and ~191,331 / ~211,697 / ~125,806 ops/sec (describe / infer / match).

- Direct unit tests for the exported input-guard helpers (backlog #1321): sixteen new tests in `test/inputGuardHelpers.test.ts` pin what was previously only covered indirectly through the `signRequest` / `verifyRequest` entry points — `assertCoveredComponentsShape` rejects a non-array list, non-string or empty entries (naming the index and the received type), and accepts a valid or empty list; `assertLabelShape` accepts RFC 9421 token labels and rejects commas, spaces, colons, slashes, non-letter starts, and a leading `*`, naming the caller (`signRequest` by default, `addSignature` / `addResponseSignature` when given); `assertNoDuplicateCoveredComponents` rejects exact, case, and quoting repeats (naming the repeated entry and the caller) while accepting `;req` as distinct from the bare component, different parameter values, and different parameter orders; `assertNoUnknownOptions` rejects a misspelled freshness key by name, counts an `undefined`-valued key as present, and ignores inherited keys; and `coveredComponentKey` folds base and parameter-name case, strips quotes, trims whitespace, keeps parameter values verbatim, and compares parameters in listed order. A mutation check confirms the tests go red when the base case-folding is dropped from `coveredComponentKey` (3 of 16 fail) and when the label token regex is widened to allow commas (1 of 16 fails). Test counts move 2486 → 2502.

- Behavior-level unit tests for the per-label `signature`-value length limit (backlog #1312): nine new tests in `test/maxSignatureLengthByLabel.test.ts` pin what was previously only configuration-validated — a tight per-label limit (`{ sig1: 50 }`) rejects only that label with `SIGNATURE_TOO_LARGE` (reason naming the mapped limit and the shared header's byte count) while the other label still verifies; a limit exactly equal to the shared `signature` header length lets both labels verify; an unmapped label falls back to the global `maxSignatureLength` (pinned at the boundary value); a global limit below the shared header length fires the pre-parse gate as a single synthetic result; two mapped labels are checked independently; a map entry for a label absent from the wire is inert; invalid limits (0, negative, non-integer, non-number) and a non-object map throw configuration errors; the single-label `verifyRequest` path with `maxSignatureLength` is pinned as equivalent to the per-label delegation; and `verifyAllLabelsOrThrow` throws the first failing label's `VerifyError` with the full per-label array attached as a detached `verifyResults`. One correction to the backlog sketch: the limit is measured against the whole shared `signature` header, not one label's base64 value — the per-label value arrives in `verifyRequest` as that label's `maxSignatureLength`, and the shared-header reading is already pinned by the #1309 demo and #1311 bench. A mutation check confirms the tests go red when the length comparison is changed from `>` to `>=` (4 of 9 fail) and when the per-label map lookup is dropped in favor of the global limit alone (4 of 9 fail). Test counts move 2477 → 2486.

- Benchmark now covers the per-label `signature`-value length limit (backlog #1311): a new `verifyAllLabels maxSignatureLengthByLabel (2 labels)` row promotes the per-label half that was only an outside-timing self-check inside the oversized signature-input row to its own measured path — the `maxSignatureInputLengthByLabel` twin had a measured row only for the input header. One measured op verifies the same dual-signed fixture (merchant ed25519 + gateway hmac, `created` pinned, verifier `now` injected) under `verifyAllLabels` with `maxSignatureLengthByLabel: { gateway: 100 }`, re-pinning on every pass that the merchant label still verifies while the gateway label is rejected with exactly `SIGNATURE_TOO_LARGE` and the pinned reason carrying the shared 155-byte `Signature` header's byte count; the boundary (a limit exactly equal to the shared header length lets both labels verify) is pinned outside timing. In this run it measured 5,991 ops/sec (166.93 µs/op) against 4,013 ops/sec for the same run's plain dual-label row — about 1.5x faster, the expected shape, since the rejected gateway label never pays its HMAC verification — and against 49,544 ops/sec for the same run's pre-parse oversized gate, which rejects before any parsing runs while this gate runs after parsing. A mutation check confirms the bench self-check fails (exit 1) when the pinned failure code is changed. The README Benchmarks table is refreshed from the same run (2026-11-21, Node v24.22.1, AMD EPYC 9D25) with a prose paragraph for the new row.

- Benchmark now covers the throwing response-verification entry points (backlog #1310): two new rows — `verifyResponseOrThrow (signed response, @status)` measures the throwing single-label path over the same ed25519-signed settlement response as the `verifyResponse` row (same keys, same pinned `created`, same `@status` + content-digest coverage), self-checking the returned identity (label, keyid, alg, `created`, covered components) on every measured pass, with the 200 -> 500 status tamper pinned outside timing to throw the pinned `SIGNATURE_MISMATCH` VerifyError; `verifyAllResponseLabelsOrThrow (tampered response, @status)` measures the throwing multi-label failure path over the same dual-signed fixture (merchant ed25519 + gateway hmac) with `@status` flipped 200 -> 500, so every call throws a `VerifyError` carrying the first failing label's `SIGNATURE_MISMATCH` code with the full per-label array attached as `verifyResults` (both labels fail, because both cover `@status`), re-pinned on every measured call with the throw count pinned to warmup + timed iterations. In this run the success row measured 5,573 ops/sec (179.43 µs/op) against 4,868 ops/sec for the same run's non-throwing `verifyResponse` row, and the tampered row measured 4,794 ops/sec (208.59 µs/op) against 4,522 ops/sec for the same run's non-throwing `verifyAllResponseLabels` row — both throwing rows land in the same band as their non-throwing twins. A mutation check confirms the bench self-check fails (exit 1) when the pinned first-failing label is changed. The README Benchmarks table is refreshed from the same run (2026-11-21, Node v24.22.1, AMD EPYC 9D25) with a prose paragraph for the new rows.

- The CLI demo now shows per-label header length limits end to end (backlog #1309): a new segment, placed right after the throwing multi-label verification segment, verifies the same dual-signed request three times with per-label limits — `maxSignatureInputLengthByLabel: { sig1: 50 }` rejects only `sig1` with `SIGNATURE_INPUT_TOO_LARGE` (the shared 245-byte `Signature-Input` header is over its own 50-byte limit) while the gateway label falls back to the 64 KiB default and still verifies, `maxSignatureLengthByLabel: { gateway: 100 }` rejects only the gateway label with `SIGNATURE_TOO_LARGE` (the shared 151-byte `Signature` header is over its own 100-byte limit) while the merchant `sig1` label still verifies, and limits exactly equal to the shared header lengths (245 and 151) let both labels verify, because a limit rejects only a strictly-over header. The shared header lengths are hand-pinned `DEMO_DUAL_SIGNATURE_INPUT_LENGTH` / `DEMO_DUAL_SIGNATURE_LENGTH` expectations (probed live before the segment was written, asserted before use), and the segment asserts every label and code against hand-pinned `DEMO_PER_LABEL_*` expectations. Two new demo tests pin the segment's `DemoResult` fields and its printed lines, re-derive all three outcomes independently with a fresh dual-signed fixture outside the demo, and confirm the lines are byte-identical between runs; the neighboring throwing multi-label lines test still expects the replay segment next. A mutation check confirms the demo test goes red when a pinned failure code is changed. The README demo section gains the demo pointer, and test counts move 2475 → 2477 (the two README test-count mentions were stale at 2473 and are corrected to 2477 in the same change).

- The CLI demo now shows explicit-type Structured Field canonicalization end to end (backlog #1308): a new segment, placed right after the trial-order canonicalization segment, runs the same two fixed values through `canonicalizeStructuredFieldValueAs` once per pinned type — `"a=1, b=2"` is a Dictionary (`a=1, b=2`) but fails closed as a List (`expected "," between list members (at offset 1)`) and as an Item (`trailing characters after item`), while `"007"` is not a Dictionary but canonicalizes to `7` as a List and as an Item — and cross-checks each against the trial-order `canonicalizeStructuredFieldValue` result, with an empty value shown refused for every pinned type (`empty value is not a valid Structured Field`). The segment asserts every outcome against hand-pinned `DEMO_SF_EXPLICIT_TYPE` / `DEMO_SF_EXPLICIT_TYPE_EMPTY_ERROR` expectations. Two new demo tests pin the segment's `DemoResult` fields and its printed lines, re-derive every outcome independently outside the demo, and confirm the lines are byte-identical between runs; the neighboring canonicalization lines test now expects the explicit-type segment next. A mutation check confirms the demo test goes red when a pinned `auto` expectation is changed. The README demo section gains the demo pointer, and test counts move 2473 → 2475.

- The CLI demo now shows key introspection end to end (backlog #1303): a new segment, placed right after the HMAC secret generation segment, runs `describeKey` over the demo's three signing keys — the main ed25519 private key, the P-256 private key and the freshly generated HMAC secret — and prints each shape verbatim (`an asymmetric ed25519 key`, `an asymmetric ec key (prime256v1)`, `a secret (symmetric) key`) next to the `inferAlgFromKeyShape` result for that shape (`ed25519`, `ecdsa-p256-sha256`, `hmac-sha256`), then shows a mismatched pairing refused: `algMatchesKeyShape("ed25519", HMAC secret)` is `false`, so a caller checks the pairing before signing instead of learning it from the sign-side fail-fast. Only shapes and algorithms are printed, never key bytes, so the segment is byte-identical between runs. The segment asserts every description, inferred alg and the mismatch verdict against hand-pinned `DEMO_KEY_INTROSPECTION_*` expectations. One new demo test pins the segment's `DemoResult` fields and its printed lines, re-derives all three shapes independently with fresh keys outside the demo (including the true-pairing controls), and confirms the lines are byte-identical between runs; the neighboring HMAC secret generation lines test now expects the key-introspection segment next. A mutation check confirms the demo test goes red when a pinned inferred alg is changed. The README demo section gains the demo pointer, and test counts move 2472 → 2473.

- The CLI demo now shows the fetch-request adapter's scheme guard end to end (backlog #1302): a new segment hands `fromFetchRequest` an `ftp://` absolute URL — the same `ftp://api.example.com:8443/v1/charge` that `test/adapterScheme.test.ts` pins — and it is refused with the pinned configuration error (`fromFetchRequest: req.url scheme must be "http" or "https", got "ftp"`) before any signature is built, while the same path over `https://` adapts, signs with a fresh ed25519 key and verifies under the pinned keyid and nonce. No network is involved: both `Request` objects are constructed locally and never fetched. One new demo test pins the segment's `DemoResult` fields and its printed lines, re-derives both halves independently outside the demo (a direct `fromFetchRequest` call throws the pinned message; the `https://` twin re-signed with a fresh key verifies), and confirms the lines are byte-identical between runs; the neighboring fetch-request lines test now expects the scheme-guard segment next. A mutation check confirms the demo test goes red when the pinned rejection is changed. The README demo section gains the demo pointer, and test counts move 2471 → 2472.

- Benchmark now covers the `fromFetchResponse` response-adapter path (backlog #1301): a new `fromFetchResponse (@status, loopback)` row measures the fetch-API twin of the `fromNodeResponse` row — the response-side normalization and verification a `fetch()` client runs on every gateway-signed settlement callback. A real loopback server signs one 200 response covering `@status` only with ed25519 (`created` pinned, verified at a fixed `now`); the bench fetches it once with the global `fetch`, reads the body with `arrayBuffer` outside timing, and re-measures only the client-side work (`fromFetchResponse` + `verifyRequest` requiring `@status`) over the captured live `Response` — re-measuring the network per iteration would time TCP loopback, not the adapter. No trailers are involved (a fetch `Response` carries none). Self-checks on every measured pass pin the adapted `@status` (200) and a successful verification, and outside timing the row pins the missing-status fail-fast and the 500-status replay as `SIGNATURE_MISMATCH`; a mutation check confirms the bench self-check fails when the verification expectation is inverted. In this run it measured 2,493 ops/sec (401.14 µs/op), against 2,722 ops/sec (367.37 µs/op) for the same run's `fromNodeResponse` row — about 9% slower per op even though the node row additionally binds the settlement trailer, the expected shape, since both rows pay one ed25519 verification and the gap is the fetch adapter's `Headers` normalization and status validation. The README Benchmarks table is refreshed from the same run (2026-11-21, Node v24.22.1, AMD EPYC 9D25) with a prose paragraph for the new row. One prerequisite fix rides in the same change: the loopback response rows used to sign their responses with `signRequest`, which backlog #1283 now refuses for `@status` coverage, so they now sign with `signResponse` (and append the second label with `addResponseSignature`) — without this the bench itself fails at the first loopback row.

- The CLI demo now shows the per-curve private-key JWK exporters end to end (backlog #1300): a new segment exports one fresh key pair per curve — P-256, P-384, P-521 and RSA — with `exportPrivateKeyJwkP256` / `exportPrivateKeyJwkP384` / `exportPrivateKeyJwkP521` / `exportPrivateKeyJwkRsa`, carries each through a JSON wire round-trip, reads it back with the shared `importPrivateKeyJwk`, and asserts the re-export byte-identical member for member (`x`/`y`/`d` for the EC curves, the full CRT set `n`/`e`/`d`/`p`/`q`/`dp`/`dq`/`qi` for RSA) — the same generate -> export -> wire -> import loop as the ed25519 segment, per curve. One correction to the backlog's sketch: there are no per-curve `importPrivateKeyJwk*` functions — the single `importPrivateKeyJwk` dispatches on `kty`/`crv`, as the exporters' docstrings state — so the segment re-imports through it. Only each JWK's shape is printed (`kty`/`crv` for the EC curves, `kty` plus the 342-character `n` length for the 2048-bit RSA modulus), never any key material, and one new demo test pins the segment's `DemoResult` fields and its printed lines and confirms the lines are byte-identical between runs; a mutation check confirms the demo test goes red when a pinned curve is changed. The README demo section gains the demo pointer, and test counts move 2470 → 2471.

- Direct unit tests for `serializeSignatureParams`, the last assembly step of the signature-input string (backlog #1299): twelve new tests in `test/serializeSignatureParams.test.ts` pin the empty list (`()`), the empty list with params, a lone `@method`, the `;bs` position on `@query`, the `;sf` position on a header field and the `;name` position on `@query-param`, quote/backslash escaping in parameter values (including the demo corpus's escaped-nonce case), caller-order preservation across two components, canonical per-component parameter order regardless of input order (`;req` before `;tr`, `;req` before `;name`), the fixed six-parameter order (created, expires, keyid, alg, nonce, tag) under scrambled object keys, `;bs` vs `;sf` serializing distinctly, and a cross-check that the `@signature-params` line `buildSignatureBase` emits equals the serializer's output. One correction to the backlog's sketch: `@query-param;name="a";sf` is not a valid component id — `;name` and `;sf` are incompatible by design (`;name` selects a query parameter, `;sf` transforms a field value) — so that combination is pinned as a fail-closed throw instead of a serialization, and the `;sf` position is pinned on a header field. A mutation check confirms the tests go red when `;bs` is mis-serialized as `;sf`. Test counts move 2458 → 2470.

- The CLI demo now shows the throwing response-verification entry points end to end (backlog #1298): a new segment reuses the addResponseSignature segment's dual-signed loopback settlement response (merchant ed25519 via `signResponse`, gateway hmac-sha256 appended with `addResponseSignature`) and verifies the merchant label with `verifyResponseOrThrow` — the throwing twin of `verifyResponse`, returning the verified identity (label, keyid, alg, nonce, created, covered components) instead of a result object — then flips `@status` (`200` -> `500`) and calls `verifyAllResponseLabelsOrThrow`, which throws the first failing label's `VerifyError` (`merchant`, `SIGNATURE_MISMATCH`) with the full per-label array attached as `verifyResults`: both labels fail, because both signatures cover `@status`, so a bad gateway signature never hides the merchant verdict — and a `verifyAllResponseLabels` contrast pass on the same tampered response confirms the attachment equals the non-throwing outcome label for label. The throw shape was confirmed by a live probe before the segment was written. The segment asserts every outcome against hand-pinned `DEMO_ADD_RESPONSE_SIG_*` / `DEMO_GATEWAY_RESPONSE_TAMPER_CODE` expectations, and one new demo test pins the segment's `DemoResult` fields and its printed lines and confirms the lines are byte-identical between runs; a mutation check confirms the demo test goes red when the pinned failure code is changed. The README demo section gains the demo pointer, and test counts move 2457 → 2458.

- Fail-closed unknown-option checks on every sign / verify entry point (backlog #1251): a shared `assertNoUnknownOptions(opts, allowed, caller)` in `src/sign.ts` runs first in `signRequest`, `verifyRequest`, `verifyAllLabels`, `signResponse`, `verifyResponse`, and `verifyAllResponseLabels`, each with its own allowlist (`SIGN_OPTION_KEYS` / `VERIFY_OPTION_KEYS` / `VERIFY_ALL_OPTION_KEYS`, exported from `src/index.ts`; the response-side lists are those plus `"request"`), throwing `invalid <caller> options: unknown option "<key>"` for any key the entry point never reads — a misspelled freshness key (`maxSignatureAge` for `maxSignatureAgeSec`, `requireNonces` for `requireNonce`) is rejected instead of silently disabling the safety check it names, and a key set to `undefined` still counts as present. `addSignature` / `addResponseSignature` inherit the check through delegation. The passthrough helpers scan at their own boundary too: `verifiedFetch` rejects an unknown top-level key before any network (its nested `sign` / `verify` objects are scanned by the entry points in the pre-flight dry runs), and `createVerifiedHandler` / `createVerifiedFetchHandler` reject an unknown top-level key at handler creation (nested options are scanned inside the creation-time dry runs). One internal delegation had to change: `verifyAllLabels` used to spread the whole `VerifyAllOptions` into the per-label `verifyRequest` call, which now rejects the per-label map keys — it picks only the `VerifyOptions` keys for the delegation base, with per-label overrides applied after. Fifteen new tests in `test/signVerifyUnknownOptions.test.ts` cover all six entry points (including the `VerifyAllOptions`-own unknown keys and the `undefined`-counts case), the full-known-keys sign/verify and dual-label round trips, the `OrThrow` / `addSignature` inheritance, and both helpers' top-level and nested rejections with zero fetch calls; a mutation check confirms the tests go red when the misspelled key is wrongly allowed. The README Error codes section documents the new plain-`Error` channel. Test counts move 2308 → 2323.

- Throwing response-verification twins (backlog #1250): `verifyResponseOrThrow(res, opts)` and `verifyAllResponseLabelsOrThrow(res, opts)` in `src/response.ts`, mirroring the request-side `verifyRequestOrThrow` / `verifyAllLabelsOrThrow` — the single-label one returns the verified identity (`label`, `keyid`, `alg`, `nonce`, `tag`, `created`, `expires`, `coveredComponents`) on success and throws a `VerifyError` carrying the stable `.code` on failure; the multi-label one returns the per-label `VerifyResult[]` in wire order when every label verifies and otherwise throws the first failing label's `VerifyError` with the full per-label array attached as `.verifyResults` (a detached copy, so a bad gateway co-signature never hides the merchant label that verified). An unsigned response returns `[]` without throwing, exactly as `verifyAllResponseLabels` does, and caller configuration errors (a bad `status`, a request-derived covered component) still throw a plain `Error`. Both are exported from `src/index.ts`; the README response-signing examples, feature list, and Error codes section document them. Ten new tests in `test/verifyResponseOrThrow.test.ts` cover the success identity with `tag`/`nonce` echo, `SIGNATURE_MISMATCH` / `BODY_DIGEST_MISMATCH` / `MISSING_SIGNATURE_INPUT` throws, the plain-`Error` status guard, both-labels-ok wire order, the one-bad-label throw with the full `verifyResults` attached and detached, the `MISSING_REQUIRED_LABEL` throw, and the unsigned `[]` case; a mutation check confirms the tests go red when the attached `verifyResults` is emptied. Test counts move 2298 → 2308.

- The CLI demo now shows the response-side required co-signatures check end to end (backlog #1249): a new segment reuses the addResponseSignature segment's dual-signed loopback settlement response (merchant ed25519 via `signResponse`, gateway hmac-sha256 appended with `addResponseSignature`) and verifies it with `verifyAllResponseLabels` under `requiredLabels: ["merchant", "gateway"]` — both labels ok — then strips the gateway label's member from both the `signature-input` and the `signature` headers (a new `stripResponseSignatureLabel` helper, the response-side twin of the request-side `stripSignatureLabel`) and re-verifies with the same `requiredLabels`: the merchant label still verifies while the gateway label comes back as a synthetic `MISSING_REQUIRED_LABEL` failure appended after the wire-order results, so a downgrade that drops a co-signature is a fail-closed policy failure instead of a silent absence (without `requiredLabels` the same stripped response would verify with only the merchant result). The synthetic-failure shape was confirmed by a live probe before the segment was written. The segment asserts every outcome against hand-pinned `DEMO_VERIFY_ALL_RESPONSE_LABELS_REQUIRED_*` expectations, and one new demo test pins the segment's `DemoResult` fields and its printed lines and confirms the lines are byte-identical between runs; a mutation check confirms the demo test goes red when the pinned failure code is changed. The README demo section gains the demo pointer, and test counts move 2297 → 2298.

- The CLI demo now shows the `JwksKeyStore` `fetchTimeoutMs` pull timeout end to end (backlog #1246): a new segment drives a store with `fetchTimeoutMs: 500` against a real loopback `http` server that answers the first fetch with the one-key document and then hangs on every later request — the second `refresh()` fails with the pinned `JwksKeyStore: JWKS fetch timed out after 500ms` message while the seeded snapshot size, `lastRefreshedAt` and a verification through the kept snapshot are unchanged, with `stats()` counting one refresh, one refresh failure and one hit from the verification — and a second store with `fetchTimeoutMs: 5000` refreshes against the same server's always-answering path as the control, showing a fetch that finishes inside the deadline is unaffected. The segment asserts every count, size, timestamp and error message against hand-pinned `DEMO_JWKS_FETCH_TIMEOUT_*` expectations, and one new demo test pins the segment's `DemoResult` fields and its printed lines, re-derives both paths independently with stubbed default fetches (a never-resolving fetch aborted at the deadline, a fast fetch refreshing normally), and confirms the lines are byte-identical between runs; a mutation check confirms the demo test goes red when the pinned timeout error is changed. The README demo section gains the demo pointer, and test counts move 2296 → 2297.

- The CLI demo now shows the private-key JWK export round-trip end to end (backlog #1245): the missing half of the private-key JWK import segment — a fresh `generateEd25519KeyPair()` is exported with `exportPrivateKeyJwk`, carried through a JSON wire round-trip and read back with `importPrivateKeyJwk`, and the re-imported key completes an ed25519 sign -> verify round-trip against the generated public half, closing the generate -> export -> wire -> import -> sign loop a KMS backup/restore closes without a PEM detour. The exported `x`/`d` are asserted byte-identical against a re-export of the re-imported key outside the print path, and a public key passed to the private exporter is shown rejected with the pinned caller-configuration error (the same refusal a symmetric secret or another algorithm hits). The segment asserts every outcome against hand-pinned `DEMO_PRIVATE_JWK_EXPORT_*` expectations, and one new demo test pins the segment's `DemoResult` fields and its printed lines, re-derives the whole loop independently with a fresh key pair, and confirms the lines are byte-identical between runs (only the JWK shape is printed, never the `d` or `x` bytes); a mutation check confirms the demo test goes red when the `d` byte-identity assertion is inverted. The README demo section gains the demo pointer, and test counts move 2295 → 2296.

- The CLI demo now shows HMAC secret generation and rotation end to end (backlog #1244): a new segment mints a fresh hmac-sha256 secret with `generateHmacSecret()` (32 bytes) and a fresh hmac-sha512 secret with `generateHmacSecret("hmac-sha512")` (64 bytes), wraps each with `secretKey`, and carries both through a sign -> verify round-trip — the key-management closed loop the demo's fixed gateway secret skips: mint, sign, verify, then rotate. Rotation mints a second hmac-sha256 secret that signs the same request and verifies under it, while the superseded secret fails the same signature with `SIGNATURE_MISMATCH`, so the old key stops verifying the moment the new key takes over; an explicit 16-byte generation is shown rejected with the same `assertHmacSecretLength` wording the sign/verify side uses for a weak key, cross-checked against the floor the oct-JWK segment pins (31 bytes there, 16 here). The segment asserts every length, outcome, label, code and nonce against hand-pinned `DEMO_HMAC_SECRET_GEN_*` expectations, and one new demo test pins the segment's `DemoResult` fields and its printed lines, re-derives the whole loop independently with freshly minted secrets, and confirms the lines are byte-identical between runs (only lengths and algorithms are printed, never the secret bytes); a mutation check confirms the demo test goes red when the pinned 32-byte expectation is changed. The README demo section gains the demo pointer, and test counts move 2294 → 2295.

- Benchmark now covers the `generate*KeyPair` key-generation path (backlog #1241): a new `generateKeyPairs (ed25519 + P-256)` row measures the key-pair provisioning a signer pays when it mints a fresh signing key for issuance or rotation — one `generateEd25519KeyPair()` call and one `generateP256KeyPair()` call per measured op, self-checking the public-key JWK `kty` / `crv` verbatim (`OKP` / `Ed25519`, `EC` / `P-256`) on every pass and freshness against the previous generation of the same tier (public coordinates differ). Outside timing the bench pins the P-384 / P-521 half (two consecutive generations of each differ in public coordinates with `kty` / `crv` pinned), and the two RSA generators are deliberately excluded from timing (a single RSA-2048 generation costs on the order of a few hundred milliseconds, so 3000 timed iterations would take on the order of ten minutes per generator). A mutation check confirms the row goes red when the pinned `OKP` expectation is changed. In this run it measured 8,862 ops/sec (112.84 µs/op), about 16x the same run's `JWK round-trip ed25519` row (144,699 ops/sec) — the expected shape, since the generation row mints fresh key material while the round-trip row only re-exports keys that already exist. The README Benchmarks table is refreshed from the same run (2026-11-18, Node v24.22.1, AMD EPYC 9D25) with a prose paragraph for the new row.

- The CLI demo now shows the `JwksKeyStore.refresh()` single-flight merge end to end (backlog #1240): a new closing segment drives eight concurrent `refresh()` calls through a counting fake fetch (zero network) and an injected clock pinned at the demo's fixed instant — the batch makes exactly one fetch, `stats().refreshes` steps to 1, `lastRefreshedAt` reads the pinned instant, and the scripted key resolves, so all eight waiters shared the one snapshot — and a serial `refresh()` afterwards fetches again (fetch count 2, refreshes 2), because only overlapping calls merge and a settled refresh is never cached. The segment asserts every count, timestamp and counter against hand-pinned `DEMO_JWKS_SINGLE_FLIGHT_*` expectations, and one new demo test pins the segment's `DemoResult` fields and its printed lines, re-derives the merge independently with a fresh key pair and a counting fake fetch, and confirms the lines are byte-identical between runs; a mutation check confirms the demo test goes red when the pinned fetch count is changed. The README demo section gains the demo pointer, and test counts move 2293 → 2294.

- The CLI demo now shows multi-label response verification in one response entry-point call (backlog #1235): a new segment reuses the addResponseSignature segment's dual-signed loopback settlement response (merchant ed25519 via `signResponse`, gateway hmac-sha256 appended with `addResponseSignature`) and verifies both labels at once with `verifyAllResponseLabels`, the response-side twin of `verifyAllLabels`, with no request-shape adaptation first — then shows that tampering one body byte (the settlement amount `10000` -> `10001`) fails both labels with `BODY_DIGEST_MISMATCH`, because the digest check runs for every label whenever a `content-digest` header is present, so a body tamper has no per-label isolation (unlike the signature-byte tamper in the addResponseSignature segment, which fails only the gateway label). The both-fail shape was confirmed by a live probe before the segment was written. The segment asserts every outcome against hand-pinned `DEMO_VERIFY_ALL_RESPONSE_LABELS_*` expectations, and two new demo tests pin the segment's `DemoResult` fields and its printed lines and confirm the lines are byte-identical between runs; a mutation check confirms the demo fails closed when the tampered body is swapped back to the correct value. The README demo section gains the demo pointer, and test counts move 2291 → 2293.

- Benchmark now covers the `generateHmacSecret` key-generation path (backlog #1232): a new `generateHmacSecret (32 + 64 bytes)` row measures the fresh-secret provisioning a webhook issuer pays when it mints or rotates an HMAC signing secret — one `generateHmacSecret()` call (`hmac-sha256`, 32-byte default) and one `generateHmacSecret("hmac-sha512")` call (64-byte default) per measured op, self-checking each draw is a Buffer of exactly the pinned length on every pass. Outside timing the bench pins the explicit-length half (a 64-byte `hmac-sha256` secret keeps exactly 64 bytes), the freshness half (two consecutive draws differ in bytes for each algorithm), and the below-floor half (an explicit 16-byte length throws with the exact `assertHmacSecretLength` wording the sign/verify side uses for a weak key); a mutation check confirms the row goes red when the pinned 32-byte expectation is changed. In this run it measured 116,505 ops/sec (8.58 µs/op), about 2.1x the same run's `generateNonce` row (54,640 ops/sec) — the expected shape, since the secret row pays two CSPRNG draws and a floor check but no base64url encoding. The README Benchmarks table is refreshed from the same run (2026-11-18, Node v24.22.1, AMD EPYC 9D25) with a prose paragraph for the new row.

### Changed

- `tsconfig.json` now enables `noUncheckedIndexedAccess` (backlog #1526): the last unopened member of the `strict` family — `strict` and `exactOptionalPropertyTypes` were already on — so every indexed access (`headers[name]`, regex-match groups, array subscripts in `src/`, tests and bench fixtures) now types as `T | undefined` and the compiler forces each site to say what happens when the element is absent. The fallout is fixed at each site with the narrowest honest guard: regex-match groups that provably exist keep a non-null assertion (`m[1]!`, `pm[1]!`, `strMatch[1]!`, `dm[1]!`), in-bounds indexes behind a length check keep one (`requiredLabels[0]!`, `kept[a]![1]`, `headers["signature-input"]!`), string scans that already guard the index use `?? ""` (`inner[i] ?? ""`, `segment[i] ?? ""`, `this.input[this.pos] ?? ""` — the `?? ""` arm is unreachable while the loop guard holds, so the regex still sees the same character), the two `signOptsList[0]` sites bind the element and throw an explicit `unreachable` error when it is absent, and `resolveQueryParamValue` binds `matches[0]` behind the same explicit guard; self-checks in tests, bench and demo use optional chaining (`results[0]?.label`) where the length is asserted immediately before, so a missing element still fails the check, just with the check's own error instead of a `TypeError`. No runtime behavior changes: this is a pure type tightening, the test count is unchanged, and `npx tsc --noEmit` is clean. A mutation check in an isolated scratch copy confirms the flag still bites: removing the `!` from `m[1]!` in `parseSignatureField` makes `tsc --noEmit` fail with TS2769 (`string | undefined` not assignable), and the scratch copy was deleted afterwards.

### Fixed

- A `keyResolver` returning a non-`KeyObject` value is now contained as a verdict on both resolution paths (backlog #1811): the synchronous resolver branch checked only `undefined`, so a plainly wrong return (a string, a number, `null`, a plain object) was assigned as the key and threw a bare `Error` out of the cryptographic layer instead of returning a verification verdict; the asynchronous branch did contain non-key values, but its test was a duck-typed `type` shape check, so a lookalike such as `{ type: "public" }` passed containment on both paths and threw `algMatchesKeyShape: expected a KeyObject, got object`. `isKeyObject` is now an `instanceof KeyObject` test against the `node:crypto` class, the sync branch applies the same containment as the async branch (`VERIFICATION_ERROR` with reason `key resolver returned a non-KeyObject value for keyid "<keyid>"`, the offending value never copied into the result), and `assertCandidateKeys` applies the same test to rotation entries, so a lookalike candidate now takes the named configuration error (``verifyRequest: `candidateKeys[<i>]` must be a KeyObject``) instead of bypassing validation and throwing later. The division of labour is unchanged elsewhere: a real `KeyObject` of the wrong kind still returns `ALG_NOT_ALLOWED`, `undefined` still fails with `KEY_RESOLUTION_FAILED`, a throwing resolver still yields `key resolver threw an error`, and configuration-grade key refusals (a sub-floor HMAC secret, a `null` static `key`) still throw. Twenty-four new tests in `test/keyResolverNonKeyObject.test.ts` pin the containment for seven bad shapes on both paths (including a leak-marker assertion that the offending value appears nowhere in the verdict), the wrong-kind and wrong-key verdicts, the `candidateKeys` configuration errors, and per-label isolation under `verifyAllLabels`; a mutation check (predicate reverted to the duck test in a scratch build) turns exactly the seven lookalike tests red. The README gains a "Fail-closed key resolution" section tabulating the sync/async containment and its boundary against caller configuration errors, and the "Async key resolver types" section's former duck-test boundary note is corrected. Test count 3688 → 3712; `tsc --noEmit` clean.

- `VerifyError` now carries the `signatureAgent` its options were given, and stores `verifyResults` as the detached copy its documentation promises (backlog #1763): the `VerifyErrorOptions` interface declared `signatureAgent` — documented as echoed even on failure, carrying the rejected member string on an `INVALID_SIGNATURE_AGENT` failure — and every throwing call site (`verifyRequestOrThrow`, the multi-label twins, the response twins, `verifiedFetch`) passed it from its `VerifyResult`, but the `VerifyError` class never declared or assigned the field, so a caught error silently read `signatureAgent: undefined` and the audit value was lost in exactly the rejection case that needs it. The class now declares `readonly signatureAgent` between `tag` and `created` (mirroring the options order) and copies it in the constructor. The same constructor also assigned `verifyResults` by reference, so mutating the caller's array after construction would have rewritten a caught error's per-label array despite the documented "always a detached copy"; it now stores `[...opts.verifyResults]` (elements shared, `undefined` stays `undefined`). No other behavior changes: codes, reasons, and every other field are untouched, and the new `test/verifyErrorOptions.test.ts` pins (see Added) lock both fixes end to end.

- `importPublicKeyJwkRsa` now rejects a degenerate RSA public exponent that decodes to zero bytes or to all-zero bytes (backlog #1570): node:crypto's JWK import accepts an exponent of `"A"` (zero bytes) or `"AA"` (one zero byte), but its JWK export then emits `"e": ""` for that key — and this importer rejects an empty `"e"`. A `refresh()` that installed such a key therefore produced a snapshot its own `exportSnapshot()` / `restoreSnapshot()` round-trip refuses: the installed snapshot carried an RSA entry with no usable exponent, and restoring it threw `invalid snapshot: keys[N] … missing or empty "e"`. The fuzz corpus caught it (a truncated `"AQAB"` → `"A"` mutation accepted at refresh, then failed the snapshot-restore oracle). The importer now rejects an exponent whose base64url decoding is empty or all-zero with `"e" must decode to a non-zero public exponent`, fail-closed, before the key is created. Only the round-trip-breaking forms are refused: `"AQ"` (exponent 1) re-exports as `"AQ"` and still imports, so it stays accepted — the library polices the snapshot invariant, not key strength beyond the existing 2048-bit modulus floor. Pinned by a deterministic test in `test/jwksRefreshFuzz.test.ts` (`"A"` / `"AA"` / `"AAA"` / `"AAAA"` all rejected with the previous snapshot untouched, `"AQ"` accepted and restored).

- `rsa-pss-sha512` now enforces the 2048-bit RSA modulus floor on both the sign and verify sides (backlog #1415): the floor (`MIN_RSA_MODULUS_BITS`, `assertRsaModulusLength`) was only wired into the `rsa-v1_5-sha256` branches, so a `KeyObject` passed directly — bypassing the JWK/JWKS import guards — could mint and verify sub-floor PSS signatures. A live probe showed a 1024-bit key failing signing only with a raw OpenSSL "data too large for key size" (SHA-512 + 64-byte salt does not fit a 128-byte modulus) while a 1536-bit key signed and verified cleanly, treated as exactly as trustworthy as a 2048-bit key. `signRequest` now calls `assertRsaModulusLength` at the top of the PSS branch, and `verifyWithKey` calls it for `rsa-pss-sha512` after the wire-alg/key-shape verdict — that placement is deliberate: a non-RSA key paired with a declared PSS `alg` still reports `ALG_NOT_ALLOWED` (backlog #1410), so a foreign signer cannot force an exception and `verifyAllLabels` keeps its per-label isolation, while only a sub-floor RSA modulus throws, symmetric with `rsa-v1_5-sha256` and with the sign side. In the `candidateKeys` walk the throw escapes the walk like the other misconfigured-candidate cases. Nine new tests in `test/rsaPssModulusFloor.test.ts` pin the 1024- and 1536-bit sign rejections with the named error, the 1024- and 1536-bit verify throws (not `SIGNATURE_MISMATCH`), the 2048-bit round-trip, the preserved `ALG_NOT_ALLOWED` verdict and sign-side shape error for non-RSA keys, the candidate-walk throw (with the good-first ordering still verifying), and the unchanged `rsa-v1_5-sha256` behavior; the JWKS 1024-bit-entry refresh rejection stays covered by the existing `test/jwks.test.ts` case. A mutation check confirms 2 of 9 go red when the sign-side guard is disabled and 3 of 9 go red when the verify-side guard is disabled. Test counts move 3025 → 3034.

- `verifiedFetch` no longer silently follows redirects, and a caller-supplied `init.redirect` is no longer silently dropped (backlog #1413): before this change the default `fetchImpl` only passed `method` / `headers` / `body` / `signal` to the global `fetch` — never `redirect` — so the global fetch's default `follow` applied, carrying the signed request headers to whatever origin a 3xx pointed at while the response was still verified against the original request, and an `init.redirect` a caller passed (the fetch-init spelling) was never read at all. `opts.redirect` is now the policy (`"follow"` / `"error"` / `"manual"`, default `"error"` — fail-closed, so a 3xx makes the fetch reject with a fetch-layer error passed through untouched instead of following), forwarded to the default fetch and to any injected `fetchImpl` through its init, and an `init.redirect` is a configuration error thrown before any network happens, pointing at `opts.redirect` — the same "managed by this helper" treatment `verify.request` already gets. A followed redirect that lands on a different origin is refused before any verification runs unless the caller explicitly opts in with `allowCrossOriginRedirect: true` (default `false`); the origin comparison is `URL.origin`, so a different port or scheme counts as cross-origin, and an unparseable final URL fails closed. The result exposes the final URL as `finalUrl` (the native `Response.url` when the implementation reports one, else the requested URL), and `fromFetchResponse` gains an optional `finalUrl` override so the adapted message records where the response came from — covered `;req` components still resolve against `opts.request`, the request that was actually sent. Honest scope note: with `redirect: "follow"` the signed request headers have already been sent to the redirect target by the underlying fetch, so the cross-origin refusal protects which response is trusted, not which hosts see the signature headers — the default `"error"` never sends them anywhere but the requested URL; and a response signer that covered `;req` components over the redirected request fails verification when the redirect changed what was requested, loudly, never as a silent pass. Sixteen new tests in `test/verifiedFetchRedirect.test.ts` pin the default `"error"` reaching the fetch implementation, the loopback 302 never followed by default (the redirect target is never hit) versus followed same-origin with `finalUrl` exposed, the `"manual"` 302 surfacing as `MISSING_SIGNATURE_INPUT`, the cross-origin refusal running before verification (a tampered body under a valid signature still reports the refusal, not `SIGNATURE_MISMATCH`), the explicit opt-in accepting the same response, a different port counting as a different origin, a same-origin path change passing, the no-redirect `finalUrl` echo, the `init.redirect` / illegal `opts.redirect` / non-boolean `allowCrossOriginRedirect` configuration errors all throwing before any network, and the `fromFetchResponse` `finalUrl` override (landing URL recorded, `;req` still bound to the sent request, non-string and empty values failing fast). A mutation check confirms 2 of 16 go red when the default is flipped to `"follow"` and 2 of 16 go red when the origin comparison is disabled (the rest are the mutation-independent controls). Test counts move 2998 → 3014.

- Replay entries are now scoped by the signature's wire `keyid` (backlog #1412): before this change `ReplayCache` keyed every nonce by the bare nonce string, so two tenants sharing one cache collided on the same nonce — a tenant's legitimate signature was misjudged `NONCE_REPLAY` after another tenant's signature with the same nonce, and an attacker could plant a victim's future nonce with their own (legitimate) signature and block the victim's request. `NonceStore.check(nonce, now, scope)` takes an optional third argument (the scope; `""` when the signature carries no `keyid`, which keeps keyid-less signatures on the old single-namespace behavior among themselves), and `verifyRequest` passes the wire `keyid` as that scope after the cryptographic check, so the same nonce under the same `keyid` still replays while a different `keyid` (or a keyid-less signature) records an independent entry. `has()`/`release()` take the same scope, the composite key is JSON-encoded so no separator game can collide two different (scope, nonce) pairs, and a non-string scope throws a configuration error instead of being coerced. Snapshots move to `v: 2` with `[keyId, nonce, seenAt]` triples; `restore()` still accepts `v: 1` snapshots and migrates their entries to the empty scope, so old snapshots block only keyid-less replays, never a keyed signer's same nonce. `verifyResponse` inherits the scoping by delegating to `verifyRequest`, and `verifyAllLabels` keeps its per-label stores — two labels sharing one nonce now collide only when they also share a `keyid`. Honest scope note: a custom `NonceStore` that ignores the scope argument silently keeps the old bare-nonce behavior, so the interface documents the requirement; the one-nonce-per-(`keyid`, label) contract for a shared store is unchanged. Nine new tests in `test/replayKeyIdScope.test.ts` pin the independent entries per scope (including the separator-collision pair), the scoped `has()`/`release()` behavior, the `v: 1` migration and the `v: 2` round-trip, and the two end-to-end cases (a keyed signer's nonce no longer blocks a keyid-less signer and vice versa; an attacker's planted nonce no longer blocks the victim's, while a genuine replay of the victim's request is still caught). The demo, bench and the existing replay/snapshot suites are updated to the `v: 2` shape. A mutation check confirms 2 of 9 go red when `verifyRequest` stops passing the `keyid` (the seven passing are the store-level controls). Test counts move 2988 → 2998.

- Replay TTL and signature-lifetime consistency is now enforced when a replay cache is configured (backlog #1411): before this change a signature with `created=now, expires=now+1 year` (or no `expires` and no `maxSignatureAgeSec` at all) stayed verifiable for a year while its nonce was only remembered for the cache TTL (default 3600s), so replaying the original message after the nonce was forgotten passed the crypto, freshness, and nonce checks. `verifyRequest` now throws a caller configuration `Error` for a nonce-carrying signature verified with a `replayCache` when the lifetime is unbounded (no `expires` and `maxSignatureAgeSec` unset), longer than the cache TTL (the tighter of `expires - created` and `maxSignatureAgeSec` governs), or unanchorable (no `created`). The throw runs after the cryptographic and freshness checks — a forgery still reports `SIGNATURE_MISMATCH` and an already-dead signature keeps its `SIGNATURE_TOO_OLD`/`EXPIRED` verdict — and before the nonce is recorded, so a rejected verification never pollutes the cache. `ReplayCache` exposes its window as a read-only `ttlSec` accessor for the comparison; a custom `NonceStore` that exposes no numeric `ttlSec` is only checked for the unbounded cases, since its window is unknown. `verifyAllLabels` delegates per label, so each label is checked against its own store and its own `maxSignatureAgeSec` (a throwing label propagates out of the call as a configuration error), and `verifyResponse` inherits the check by delegating to `verifyRequest`. Without a cache configured nothing changes — an unbounded signature still verifies, as before — and a nonce-less signature never consults the cache, so the check does not apply to it. Honest scope note: this closes the configuration hole, it does not add replay protection by itself; a deployment with no cache still has none, and a multi-process deployment still needs a shared store. Existing tests that verified nonce-carrying signatures with a cache now bound the lifetime within the TTL (`maxSignatureAgeSec` set to the cache TTL, or the store checked directly where the test pins store-level forgetting), and two tests whose assertions depended on TTL expiry re-accepting the same signature now assert `SIGNATURE_TOO_OLD` instead — the cache still forgets the nonce at the store level, but the same signature can no longer be re-presented fresh after its lifetime cap. Sixteen new tests in `test/replayLifetimeConsistency.test.ts` pin the unbounded and year-long-`expires` throws (with the cache untouched), the over-long lifetime throw even when a too-long `maxAge` is set, the bounded and boundary-equal cases verifying (including `NONCE_REPLAY` on the second presentation inside the TTL and `SIGNATURE_TOO_OLD` after it), the tighter-of-`expires`/`maxAge` rule in both directions, the no-`created` throw (and `MISSING_CREATED` winning when `requireCreated` is set), the nonce-less and no-cache pass-throughs, the forgery still reporting `SIGNATURE_MISMATCH`, the custom-store unbounded throw with a bounded-but-long verify, the per-label throw and fix, and the read-only `ttlSec` accessor with TTL preserved across snapshot restore. A mutation check confirms 7 of 16 go red when the consistency call is disabled (the nine passing are the mutation-independent controls). Test counts move 2972 → 2988.

- The verify side now rejects a wire `alg` that does not match the configured key's shape on the default path with `ALG_NOT_ALLOWED`, before any crypto work (backlog #1410): the sign side has enforced the pairing since #936, but the verify side only enforced it under the `algFallback: "infer"` opt-in, so a foreign ECDSA signature whose declared curve did not match the configured key reached the crypto dispatch, which only separates the curves by signature length. Honest scope note: genuine cross-curve signatures were already rejected before this change — the per-branch length guards (64/96/132 bytes) reject a signature of another curve's width, and the crypto layer rejects the rest — so the fix moves the rejection before crypto and gives it a precise code and reason (`wire alg "ecdsa-p256-sha256" is incompatible with the configured key (an asymmetric ec key (secp384r1)) — pass a key of the matching type for the algorithm`), rather than closing a live bypass. Decision (execution round, documented in the code): the default-path rejection is a verdict, not the `assertAlgMatchesKeyShape` throw the backlog sketch names for the single-key path — the sketch itself recommends a verdict for the `candidateKeys` walk, and one mechanism must serve both; a verdict keeps `verifyAllLabels` per-label isolation (one label's mismatched key fails only that label) and keeps a foreign signer from forcing an exception by declaring a mismatched `alg`, matching how `NONCE_TOO_LONG` (#1399) and `EMPTY_COVERED_COMPONENTS` (#1409) report wire-driven rejections. The `infer` opt-in still throws exactly as before, and `hmac-*` / `rsa-v1_5-sha256` keep their dedicated pre-crypto configuration throws (secret-length / modulus checks), so only the five algorithms without a dedicated check take the verdict path; an unknown wire `alg` still reports `UNSUPPORTED_ALG`, an alg-less signature keeps the legacy `"ed25519"` default with no shape verdict, and a disallowed wire `alg` still reports the whitelist reason because the verdict runs after the `allowedAlgs` gate. In the `candidateKeys` walk the verdict returns at once (only `SIGNATURE_MISMATCH` advances), so a misconfigured candidate is never silently rotated past. `verifyResponse` inherits the verdict by delegating to `verifyRequest`. Fifteen new tests in `test/verifyAlgKeyShape.test.ts` pin the three cross-curve rejections with the exact code and reason, the three correct ECDSA pairings still verifying, the ed25519/secret verdict, the preserved HMAC secret-length throw, the unknown-alg `UNSUPPORTED_ALG`, the unchanged alg-less + `infer` round-trip and the unchanged alg-less default (no shape verdict), the walk returning at once instead of rotating to the matching second candidate, same-shape rotation still working, the response-side and per-label verdicts (with the other label still verifying), the throwing entry point's `VerifyError` code, and the whitelist reason winning over the shape verdict. Six existing tests move from `VERIFICATION_ERROR` to `ALG_NOT_ALLOWED` with a #1410 note (`test/ecdsaP256.test.ts`, `test/ecdsaP384.test.ts`, `test/ecdsaP521.test.ts`, `test/rsaPss.test.ts` — the "rejected, not confused" cases); the `ok: false`-only cross-curve tests, the RSA-specific throw, the HMAC floor throw for a non-`KeyObject` key, and the per-label candidate-list isolation test pass unchanged. A mutation check confirms 8 of 15 go red when the verdict check is disabled (the seven passing are the mutation-independent controls). Test counts move 2957 → 2972.

- The verify side now rejects a signature covering no components at all with `EMPTY_COVERED_COMPONENTS` (backlog #1409): a live probe showed a hand-minted cryptographically valid `sig1=();…` signature verifying as `ok: true` — the base is just the `"@signature-params"` line, so it binds nothing, no method, no path, no body — while the sign side already refuses to mint one. `verifyRequest` now rejects an empty covered-component list after the header parses and before the `requiredComponents` policy check (an empty list reports this more specific code), before any key resolution or crypto work, and before the replay cache is consulted, so a rejected empty signature never records its nonce and a second presentation reports `EMPTY_COVERED_COMPONENTS` again rather than `NONCE_REPLAY`; the exact reason is `signature covers no components: an empty covered-component list binds nothing`. `verifyAllLabels` fails only the empty label and `verifyResponse` inherits the rejection by delegating to `verifyRequest`. An opt-in escape hatch, `VerifyOptions.allowEmptyCoveredComponents`, re-allows empty coverage per call for interop with a signer that legitimately signs nothing; a non-boolean value is a caller configuration error (throw), so a truthy non-boolean can never silently open the hatch. The canonical case for the opt-in is RFC 9421 Appendix B.2.1, the RFC's own empty-coverage example, whose end-to-end tests now pass the opt-in explicitly, and the parser layer is unchanged — `parseSignatureInput("sig1=();…")` still returns `[]`, with the parser/verify split pinned by a renamed test. Ten new tests in `test/emptyCoveredComponents.test.ts` pin the single-label, per-label, and response-side rejections with the exact code and reason, the `@method`-only control still verifying, the parser still returning `[]`, the replay cache staying unpolluted (the same nonce still verifies in a legal signature afterwards and replays after that), the opt-in flowing into `verifyAllLabels`, the non-boolean configuration throw, the throwing entry point's `VerifyError` code, and the empty code winning over a `requiredComponents` mismatch. A mutation check confirms 6 of 10 go red when the length check is disabled (the four passing are the mutation-independent controls). Test counts move 2947 → 2957.

- The verify side now rejects an over-long `nonce` with `NONCE_TOO_LONG` (backlog #1399): a live probe showed a hand-minted 257-character nonce verifying cleanly — the signer already capped `nonce` at `MAX_NONCE_LENGTH` (256 characters), but the verifier applied no such cap, so a nonce longer than the signer would ever emit could enter the verify path and be recorded verbatim by the replay cache / nonce store, an unbounded memory-amplification vector the 64 KiB `signature-input` cap alone does not bound. `verifyRequest` now rejects a wire nonce longer than 256 characters after the header parses and before any key resolution or crypto work, with the exact reason `nonce is too long: at most 256 characters, got N`; a nonce at exactly 256 characters still verifies on both sides. The rejection precedes the replay cache, so an over-long nonce is never recorded and a second presentation reports `NONCE_TOO_LONG` again rather than `NONCE_REPLAY`; `verifyResponse` inherits the cap by delegating to `verifyRequest`, and `verifyAllLabels` fails only the over-long label. `tag` and `keyid` stay uncapped on the verify side — they are never stored, so a validly signed longer value from another implementation still verifies — and the sign-side and error-code documentation now say so plainly. Nine new tests in `test/nonceTooLong.test.ts` pin the 257- and 300-character rejections with the exact reason, the 256-character boundary verifying, a legal short nonce round-trip, the cache staying empty after a rejection and still working for a legal nonce afterwards, the double-presentation `NONCE_TOO_LONG`-not-`NONCE_REPLAY` wording, the throwing entry point's `VerifyError` code, the per-label isolation in `verifyAllLabels`, and the response-side rejection; the `signParamLimits` test that used to pin "verify accepts a 300-character nonce" now pins the rejection. A mutation check confirms 8 of 10 go red when the length comparison is raised to 999999 (the two passing are the 256-character boundary and legal-nonce controls). Test counts move 2938 → 2947.

- `buildJwksDocument` now writes the JWA `alg` on every published JWK (backlog #1398): a live probe showed all five published shapes carrying no `alg` at all, so a verifier that required the field — or a reader auditing the published document by eye — had no algorithm signal to check, even though `JwksKeyStore.refresh()` already enforces a declared `alg` against the key family. Each entry now carries the value the verify side accepts for its family — ed25519 → `EdDSA`, P-256 → `ES256`, P-384 → `ES384`, P-521 → `ES512`, RSA → `PS512` — and the `JwksDocumentKey` type pins each value as a literal, so a wrong label is a compile error as well as a refresh failure. RSA is the one family with two library algorithms, so the document labels the key `PS512` because `rsa-pss-sha512` is the library's RSA default (see `inferAlgFromKeyShape`); the label does not fence the key to PSS, since the verify side keys off the signature-input `alg` and accepts `RS256` too. The bare `exportPublicKeyJwk*` helpers still emit no `alg` (they are also the snapshot-export shape, which stays `alg`-free); only the published document gains it, and the README's RSA and JWKS sections say so plainly. Seven new tests in `test/buildJwksDocumentAlg.test.ts` pin the exact `alg` per shape, the end-to-end verification of the labelled document through `JwksKeyStore`, an `rsa-v1_5-sha256` signature still verifying under the `PS512`-labelled RSA key, the `alg` surviving a JSON round-trip, a tampered label (`ES256` on an ed25519 key) failing the store refresh with the family-mismatch wording and an empty store, the unchanged named error for an unsupported key shape, and the bare exporters staying `alg`-free. A mutation check confirms 4 of 7 go red when the P-256 label is changed to `ES384` (the three passing are the mutation-independent controls), and the literal type rejects the mutation at compile time too. Test counts move 2931 → 2938.

- Sign/verify now accept a `Uint8Array` body (backlog #1397): a live probe showed `contentDigest(new TextEncoder().encode('{"amount":100}'))` and `signRequest` with a `Uint8Array` body both throwing `contentDigest: "body" must be a string or a Buffer, got object` — the shape a caller has when the body was read with `arrayBuffer()` or is binary (a protobuf settlement receipt, a PDF statement), a form a UTF-8 string cannot express at all. A new exported `bodyToBuffer(body: BodyInput)` normalizes string (UTF-8), `Buffer` (passthrough), and `Uint8Array` to bytes — `Buffer.from(view)` honors `byteOffset`/`byteLength`, so a subarray over a larger backing store hashes only its slice — and `contentDigest` / `digest` accept the new `BodyInput = string | Buffer | Uint8Array` with the same named configuration errors for illegal types (message wording now names all three accepted forms). `RequestLike`, `SignedHttpRequest`, `HttpResponseLike`, `SignedHttpResponse`, the `verifiedFetch` init, and the node/fetch adapters accept `Uint8Array` bodies too, so the whole sign/verify surface is consistent; `verifyRequest` reports an illegal body as `VERIFICATION_ERROR` (never a throw), as before. Thirteen new tests in `test/uint8ArrayBody.test.ts` pin the normalization (including the byteOffset view hashing only its slice), the `contentDigest`/`digest` equality across the three forms, sign/verify round-trips and cross-form agreement (sign with one form, verify with another), non-UTF8 bytes, the empty `Uint8Array`, a one-byte tamper failing `BODY_DIGEST_MISMATCH`, the sign-side named errors and verify-side `VERIFICATION_ERROR` for illegal types, the legacy `Digest` binding, and the response-side round-trip. A mutation check confirms 2 of 13 go red when the view is hashed as its whole backing store (the two offset-sensitive tests) and 9 of 13 go red when the sign-side guard drops `Uint8Array` acceptance. Test counts move 2918 → 2931.

- `JwksKeyStore` now enforces a JWKS entry's `exp` / `nbf` lifetime at refresh time (backlog #1396): a live probe showed an ed25519 key with `exp` an hour in the past, and one with `nbf` an hour ahead, both being imported and served by `resolve()` — an expired or not-yet-valid key could enter the verify path. `refresh()` now checks each kid-carrying entry against the store's clock (one `readClock()` reading per refresh, shared by the lifetime checks and the freshness timestamp) and throws a named error, leaving the previous snapshot untouched, when a key is expired (`now` at or past `exp`, exclusive boundary) or not yet valid (`now` before `nbf`, inclusive boundary), or when either value is not a finite number. The check runs alongside the existing `alg` check, before import, so one bad entry fails the whole refresh fail-closed (a valid sibling is not installed either), and it applies to all six key families including `oct`. Snapshot restore deliberately does not re-check: the snapshot format carries no `exp` / `nbf` (exporters re-export from the imported `KeyObject`), so a restored key's lifetime was enforced at fetch time and is re-enforced by the next successful refresh; the README and the `JwksKeyStore` class documentation say so plainly. Eleven new tests in `test/jwksKeyLifetime.test.ts` pin the exact wording for expired / not-yet-valid / malformed `exp` / `nbf`, both boundaries (exp exactly now rejected, nbf exactly now accepted with a verifying round-trip), a valid-window round-trip, the whole-refresh failure when an expired key sits among valid siblings, the same rejection for an `oct` key, the unaffected no-lifetime positive control (ed25519 + HMAC round-trips), and lifetime judged against the injected store clock rather than the wall clock. A mutation check confirms 7 of 11 go red when the lifetime check is removed (the four passing are the check-independent positive controls) and only the exp-boundary test goes red when `>=` is flipped to `>`. Test counts move 2907 → 2918.

- `checkSignatureHeaderLengths` rejects a `null` / non-object / array `opts` with a named `Error` instead of a bare `TypeError` (backlog #1394): a live probe showed `checkSignatureHeaderLengths(null, null, null, "sig1")` escaping as `TypeError: Cannot read properties of null (reading 'maxSignatureInputLength')`, while the package entry points (`verifyRequest`, `verifyAllLabels`, the response side) already refuse a `null` `opts` through their own guards — so only a caller that imports this module-level helper directly could reach the bare `TypeError`. The shared `assertObjectParam` guard now runs first in the helper, throwing `checkSignatureHeaderLengths: opts must be an object`; the `sigInput` / `sigField` `undefined` tolerance (a missing header is skipped here) and the illegal-limit configuration errors are unchanged. Nine new tests in `test/verifyHeaderLengthsShape.test.ts` pin the exact wording and the plain-`Error` shape for `null` / `undefined` / array / string / number / boolean `opts`, the `undefined`-headers passthrough, the unchanged `SIGNATURE_INPUT_TOO_LARGE` / `SIGNATURE_TOO_LARGE` results, the custom-limit behavior, the unchanged illegal-limit errors, and the guard running before the limit checks. A mutation check confirms 4 of 9 go red when the guard is disabled (the five passing are the guard-independent passthrough / limit / config controls). Test counts move 2898 → 2907.

- The Structured Field registry lookup rejects a `null` / non-object registry or a non-string field name with a named `Error` instead of a bare `TypeError` — or, for a non-object registry, instead of silently treating it as "no registry" (backlog #1391): a live probe showed `lookupStructuredFieldType(null, "x")` escaping as `TypeError: Cannot convert undefined or null to object`, `lookupStructuredFieldType({}, null)` as `reading 'toLowerCase'`, and `lookupStructuredFieldType(42, "x")` silently returning `undefined` (the trial-order fallback), while the sign/verify entry points already refuse a `null` registry through `assertStructuredFieldTypes`. Guards now run first in `lookupStructuredFieldType` — a non-`undefined`, non-object registry (including `null` and arrays) throws e.g. ``lookupStructuredFieldType: `structuredFieldTypes` must be a field-name → type object, got null`` (following the `assertStructuredFieldTypes` wording, prefixed with the function name) and a non-string field throws e.g. `lookupStructuredFieldType: "field" must be a string, got null` (following the shared `assertStringParam` wording, which this module cannot import because components.ts imports it); `undefined` still means "no registry" and the case-insensitive lookup, unregistered-`undefined`, and invalid-registered-type errors are unchanged. A direct `buildSignatureBase` caller with a `null` registry now gets the named error (wrapped in the `;sf` / `;key` serialization message) instead of the bare `TypeError`. The helper JSDoc records the guards and the ordering (sign/verify entry points still report their own options assert first). Ten new tests in `test/structuredFieldLookupShape.test.ts` pin the exact wording and the plain-`Error` shape for `null` / array / number / string registries and `null` / number / `undefined` field names, the unchanged legal lookups, the unchanged invalid-registered-type error, the `;sf` and `;key` `buildSignatureBase` paths, the entry-point ordering, and a legal registered-dictionary sign→verify round-trip. A mutation check confirms 7 of 10 go red when the two guards are disabled (the three passing are the guard-independent `undefined`-registry, ordering, and legal round-trip controls). Test counts move 2888 → 2898.

- The PEM importers reject a `null` / non-`string` / non-`Buffer` input with a named `Error` instead of a bare `TypeError` from `node:crypto` (backlog #1388): a live probe showed `importPrivateKey(null)` escaping as `TypeError: Cannot destructure property 'key' of 'key' as it is null.`, `importPrivateKey(42)` / `importPublicKey(42)` as the `node:crypto` `TypeError` about the `"key"` argument, and `importPublicKey({})` as the `"key.key"` property `TypeError` — none of them naming the importer, while the JWK importers and `secretKey` already throw named errors for the same shapes. A `string` / `Buffer` guard now runs first in both `importPrivateKey` and `importPublicKey`, throwing e.g. `importPrivateKey: pem must be a string or a Buffer, got null` (a plain `Error`, never a `TypeError`, with `null` named explicitly, following the `secretKey` wording); an empty or malformed PEM still fails in `node:crypto` / OpenSSL with its own error, unchanged. Both JSDocs record the guard. Nine new tests in `test/importPemShape.test.ts` pin the exact wording and the plain-`Error` shape for `null` / `42` / `{}` on both functions, the byte-identical ed25519 and P-256 PEM round-trips (string and `Buffer` inputs), and the unchanged OpenSSL rejection of an empty PEM. A mutation check confirms 6 of 9 go red when the two guards are stripped (the three passing are the guard-independent round-trip / malformed-PEM controls). Test counts move 2879 → 2888.

- The signature-base / header helpers reject a `null` / non-string argument with a named `Error` instead of a bare `TypeError` — or, for a `null` label, instead of silently casting it into the field value (backlog #1385): a live probe showed `joinHeaderValues(null)` / `serializeSignatureParams(null, {})` / `buildSignatureBase(null, req, {})` escaping as `TypeError: Cannot read properties of null (reading 'map')`, `serializeSignatureParams(["@method"], null)` / `buildSignatureBase(["@method"], req, null)` as `reading 'created'`, `resolveComponent(null, req, {})` as `reading 'trim'` (from `parseComponentId`), `resolveComponent("@method", null, {})` / `buildSignatureBase(["@method"], null, {})` as `reading 'headers'`, `getHeader({a:"b"}, null)` / `getHeaderRaw({a:"b"}, null)` as `reading 'toLowerCase'`, `parseSignatureField("sig1=:abc:", null)` as `reading 'replace'`, and `parseSignatureField(null, "sig1")` misreporting as `signature "sig1" not present in Signature field` (the `RegExp.exec` coercion to `"null"`), while the worst case — `signatureInputValue(null, [], {})` — silently returned `"null=()"`, the same silent-accept shape backlog #1380 removed from the sign-option `label`. Guards now run first in `src/components.ts`, reusing the existing shared wording: a new `assertStringArrayParam` (exported from the package entry like its `assertStringParam` / `assertObjectParam` siblings) checks list arguments and names offending elements by index, `assertObjectParam` checks `params` / `req`, and `assertStringParam` checks `label` / `id` / `name` / `fieldValue`. One deliberate tolerance is preserved and pinned: `resolveComponent` does NOT guard `params`, because only `@created` / `@expires` read it, so a `null` `params` is still tolerated for components that do not read it (`resolveComponent("@method", req, null)` still returns `"GET"`). Each helper JSDoc records its guard and, for `resolveComponent`, the `params` tolerance. Twenty-one new tests in `test/componentBaseShape.test.ts` pin the exact wording and the plain-`Error` shape for every guard, the byte-exact legal serialization and base (`"@method": GET` plus the `@signature-params` line), the unchanged legal header lookups, the truly-missing-label `"not present"` error, and the `null`-`params` tolerance. A mutation check confirms 10 of 21 go red when the eight guards are disabled (the eleven passing are the guard-independent legal/tolerance controls). Test counts move 2858 → 2879.

- The six sign/verify entry points reject a `null` `key` with a named `Error` instead of a bare `TypeError` (backlog #1382): a live probe showed `signRequest(req, { key: null, alg })` / `signResponse(res, { key: null, alg, request })` escaping as the helper's `algMatchesKeyShape: expected a KeyObject, got null`, and `verifyRequest` / `verifyAllLabels` / `verifyResponse` / `verifyAllResponseLabels` with `{ key: null }` escaping as `TypeError: Cannot read properties of null (reading 'symmetricKeySize')` from `assertHmacSecretLength`, while a missing key already had its named `one of \`key\`, \`keyResolver\`, or \`candidateKeys\` must be provided` error and `candidateKeys: [null]` / `keyResolver: null` already failed closed. A null guard now runs first at the two shared choke points — `signRequestCore` (inherited by `signResponse`) throws e.g. `signRequest: \`key\` must be a KeyObject, got null`, and `assertKeyConfig` (inherited by the four verify entries through `verifyRequest` delegation) throws e.g. `verifyRequest: \`key\` must be a KeyObject, got null` (a plain `Error`, never a `TypeError`, with `null` named explicitly) — before the mutual-exclusion count, so a `null` key is named as `key` even alongside a resolver; `keyResolver` / `candidateKeys` semantics are unchanged. Both option JSDocs record the guard. Ten new tests in `test/entryKeyShape.test.ts` pin the exact wording and the plain-`Error` shape for `key: null` on all six entries, the unchanged `key: 42` errors on both sides, the unchanged legal HMAC request/response round-trips, and the unchanged wire contract (a tampered signature still returns `{ ok: false, code: "SIGNATURE_MISMATCH" }`, never a throw). A mutation check confirms 6 of 10 go red when the two guards are disabled (the four passing are the guard-independent controls). Test counts move 2848 → 2858.

- `coveredComponentKey` rejects a non-string `entry` with a named `Error` instead of a bare `TypeError` (backlog #1381): the helper dereferenced its argument on the first line (`entry.trim()`), so a live probe showed `coveredComponentKey(null)` escaping as `TypeError: Cannot read properties of null (reading 'trim')` (and `coveredComponentKey(42)` as `TypeError: entry.trim is not a function`). The guard now runs first and throws e.g. `coveredComponentKey: "entry" must be a string, got null` (a plain `Error`, never a `TypeError`, with `null` named explicitly, following the `digest.ts` wording). The sign entry points were already safe — `assertCoveredComponentsShape` refuses a non-string list entry before the duplicate check runs — so this guard only fires for a caller that imports the helper directly (or for `assertNoDuplicateCoveredComponents`, which assumes the list shape was checked first); the parameter type widens from `string` to `unknown` to match. The helper JSDoc records the guard and the ordering. Six new tests in `test/coveredComponentKeyShape.test.ts` pin the exact wording for `null` / number / plain-object / array / `undefined` / boolean inputs, the unchanged legal normalization (case folding, quote stripping, whitespace trimming, parameter-name folding with values kept verbatim), the helper's named error surfacing through a direct `assertNoDuplicateCoveredComponents` call, the entry-point ordering (`signRequest` with a `null` covered entry still reports the list-shape error), and unchanged legal signing. A mutation check confirms 3 of 6 go red when the guard is disabled (the three passing are the guard-independent normalization/ordering/legal controls). Test counts move 2842 → 2848.

- `assertLabelShape` / `assertSignParamLength` reject a `null` sign-option string with a named `Error` instead of silently signing under the wrong label or throwing a bare `TypeError` (backlog #1380): the two failures were asymmetric — a live probe showed `signRequest(req, { key, alg: "hmac-sha256", label: null })` returning a request signed under `sig1` (the `?? "sig1"` fallback swallowed the `null`, and `LABEL_TOKEN_RE.test(null)` would have passed anyway because `null` coerces to the token-shaped string `"null"`), while `tag: null` / `nonce: null` / `keyId: null` each escaped as `TypeError: Cannot read properties of null (reading 'length')` from `assertSignParamLength`. `assertLabelShape` now checks `typeof label === "string"` first and throws the existing token-shape error (e.g. `signRequest: "label" must be an RFC 9421 token …, got "null"`), and `assertSignParamLength` checks `typeof value === "string"` first and throws e.g. `signRequest: "tag" must be a string, got null` (a plain `Error`, never a `TypeError`, with `null` named explicitly, following the `structuredFields.ts` / `components.ts` wording). The three label-resolution sites (`signRequestCore`, `addSignature`, `addResponseSignature`) now default to `"sig1"` only on `undefined`, so a `null` label reaches the guard instead of being swallowed; the append entry points keep their empty-string errors (the empty check only runs on strings, so a non-string label never throws a bare `TypeError` reading `.length`), and `label: 42` keeps its existing token error. `signResponse` inherits the fix through `signRequestCore` delegation. Each guard JSDoc records the rule. Fifteen new tests in `test/signOptionStringShape.test.ts` pin the exact wording for `null` / non-string `label` / `tag` / `nonce` / `keyId` on all four entry points, the unchanged `label: 42` and empty-label errors, and the unchanged legal signing (custom label/tag/nonce/keyId round-trip with the values echoed, omitted label still defaulting to `sig1`). A mutation check confirms 5 of 15 go red when the `assertSignParamLength` type check is removed and 4 of 15 go red when the `assertLabelShape` type check is removed (the remaining passing are the guard-independent rejection/legal controls). Test counts move 2827 → 2842.

- `serializeDictionaryMemberValue` / `canonicalizeStructuredFieldValue` / `canonicalizeStructuredFieldValueAs` reject a non-string `value` with a named `Error` instead of a bare `TypeError` (backlog #1379): the three Structured Field string helpers dereferenced `value` on their first line with no shape guard — a live probe showed all three escaping as `TypeError: Cannot read properties of null (reading 'replace')` for a `null` input, while the `digest` / `contentDigest` entry points already refused a non-string body with a named `"body" must be a string or a Buffer, got …` error. A local `assertStructuredFieldValueString` guard now runs first in each helper (it lives in `structuredFields.ts` because that module cannot import the shared `assertStringParam` from components.ts — components.ts imports this module), throwing e.g. `canonicalizeStructuredFieldValue: "value" must be a string, got null` (a plain `Error`, never a `TypeError`, with `null` named explicitly), so a number, plain object or array gets the same named rejection as `null`; the empty-value and invalid-field descriptive errors are unchanged, and the `;sf` / `;key` callers in components.ts pass already-normalized strings, so sign/verify behavior is unaffected. Each helper JSDoc records the guard. Twenty new tests in `test/structuredFieldShape.test.ts` pin the exact wording and the plain-`Error` shape for `null` / `undefined` / number / plain-object / array inputs of all three helpers, the unchanged canonicalization outputs (dictionary member selection, trial-order and pinned-type paths), and the unchanged empty-value and invalid-value errors. A mutation check confirms 15 of 20 go red when the guard is disabled (the five passing are the guard-independent legal/error controls). Test counts move 2807 → 2827.

- `describeKey` / `algMatchesKeyShape` / `inferAlgFromKeyShape` / `assertRsaModulusLength` reject a `null` / non-`KeyObject` key with a named `Error` instead of a bare `TypeError` (backlog #1378): the four key-shape introspection helpers read a `KeyObject` field on their first line with no null guard — a live probe showed `describeKey(null)` / `inferAlgFromKeyShape(null)` escaping as `TypeError: Cannot read properties of null (reading 'type')` and `algMatchesKeyShape("ed25519", null)` / `assertRsaModulusLength(null, "probe")` as `TypeError: Cannot read properties of null (reading 'asymmetricKeyType')`, while the key exporters already refused a `null` key with a named `expected a … KeyObject, got null` error (backlog #1377) and the HMAC entry point `secretKey` did the same (backlog #1372). `algMatchesKeyShape`, `inferAlgFromKeyShape` and `assertRsaModulusLength` now guard with an `instanceof KeyObject` check (the exporter shape), throwing e.g. `inferAlgFromKeyShape: expected a KeyObject, got null` (a plain `Error`, never a `TypeError`, with `null` named explicitly; `assertRsaModulusLength` prefixes the message with its caller-supplied context instead of its own name), so a number, string or plain object gets the same named rejection as `null`. `describeKey` is the one deliberate exception: it formats the error message *about* a bad key, so it rejects only `null` / `undefined` (the inputs that cannot be read at all) and stays descriptive over anything else — a full `instanceof` guard there would have broken the existing pinned stub case in `test/algKeyShape.test.ts` (`{ type: "public" }` describing as `an asymmetric unknown key`), which exercises the `?? "unknown"` fallback; the existing shape semantics are otherwise unchanged (a wrong-shape real key still fails with the same `expected an RSA key` / modulus-floor wording, and the `describeKey` / inference wording for legal keys is byte-identical). Each entry JSDoc records the guard. Twelve new tests in `test/keyShapeHelpers.test.ts` pin the exact wording and the plain-`Error` shape for `null` / `undefined` / number / plain-object inputs of all four helpers, the unchanged legal descriptions, pairings, inferences and RSA floor rejections. A mutation check confirms the `describeKey` null test goes red when that guard is removed (the eleven passing are the guard-independent controls). Test counts move 2795 → 2807.

- `exportPrivateKeyJwk` / `exportPublicKeyPem` / `exportPrivateKeyPem` / `exportSymmetricKeyJwk` reject a `null` / non-`KeyObject` key with a named `Error` instead of a bare `TypeError` (backlog #1377): the four remaining key exporters read a key field before any null check — a live probe showed `exportPrivateKeyJwk(null)` / `(undefined)` and `exportSymmetricKeyJwk(null)` / `(undefined)` escaping as `TypeError: Cannot read properties of null (reading 'type')`, and `exportPublicKeyPem(null)` / `(undefined)` and `exportPrivateKeyPem(null)` / `(undefined)` as `TypeError: Cannot read properties of null (reading 'export')`, with `exportPublicKeyPem(42)` / `exportPrivateKeyPem(42)` as `TypeError: key.export is not a function`, while the import side already refused a `null` JWK with a named error (`importPrivateKeyJwk: invalid JWK: expected a JWK object, got null`) and the two JWK exporters called with `42` already failed with their named `expected a … KeyObject` shape errors. A null guard now runs first in each JWK exporter, before the shape check, throwing e.g. `exportPrivateKeyJwk: expected an ed25519 private KeyObject, got null` (a plain `Error`, never a `TypeError`, with `null` named explicitly), and the PEM exporters guard with an `instanceof KeyObject` check (the `createVerifiedHandler` shape), throwing e.g. `exportPrivateKeyPem: expected a private KeyObject, got null`, so a number, string or plain object gets the same named rejection as `null`; a real `KeyObject` of the wrong kind still fails in node:crypto with its own error, unchanged. Each entry JSDoc records the guard and the export/import symmetry (the symmetric guard runs before the `alg` / `kid` checks). Twenty-four new tests in `test/exportKeyShape.test.ts` pin the exact wording and the plain-`Error` shape for `null` / `undefined` inputs of all four exporters, the unchanged shape errors for a number input, the unchanged cross-type and node:crypto rejections, the guard-before-`alg` ordering, and the unchanged legal exports (deterministic re-export and PEM/JWK wire round-trips). A mutation check confirms 13 of 24 go red when the four guards are disabled (the eleven passing are the guard-independent rejection/legal controls). Test counts move 2771 → 2795.

- `fromNodeResponse` / `fromFetchResponse` reject a non-string `opts.method` / `opts.url` with a named `Error` instead of silently accepting it into the adapted `RequestLike` (backlog #1376): the two response adapters only checked the explicit pair for presence — a live probe showed `fromNodeResponse({ statusCode: 200, headers: {} }, undefined, { method: 42, url: "https://api.example.com/v1" })` returning `{ method: 42, ... }`, so the sign/verify side would only fail later with an unrelated message, while `status` / `statusCode` already had their integer-range named errors (#1352). A shared `assertMethodOrUrlString` guard now runs in the explicit-pair branch (before the "cannot determine the request" check), throwing e.g. `fromNodeResponse: opts.method must be a non-empty string, got 42` (a plain `Error`, never a `TypeError`); an empty string keeps its existing "cannot determine the request" error, and a bound `opts.request` is deliberately not re-checked (its method/url walk the `RequestLike` contract, and the explicit pair is ignored when a request is bound). Each adapter JSDoc and the two options interfaces record the rule and the ordering. Twenty-six new tests in `test/nodeHttpMethodShape.test.ts` pin the exact wording and the plain-`Error` shape for `42` / `{}` / `null` / `true` values of both fields on both adapters, the unchanged empty-string errors, the unchanged legal adaptation, the bound-request precedence over a bad explicit pair, and the sign → adapt with an explicit pair → verify round-trips. A mutation check confirms 16 of 26 go red when the guard is disabled (the ten passing are the guard-independent rejection/legal controls). Test counts move 2745 → 2771.

- `fromFetchResponse` / `fromFetchRequest` reject a `null` / non-object message, a non-iterable headers value, and (response side) a `null` / non-object `opts.request` with a named `Error` instead of a bare `TypeError` (backlog #1375): the two fetch adapters dereferenced their message before any shape check — a live probe showed `fromFetchResponse(null)` / `(undefined)` escaping as `TypeError: Cannot read properties of null (reading 'status')`, `fromFetchRequest(null)` / `(undefined)` as `TypeError: Cannot read properties of null (reading 'method')`, and `fromFetchResponse(okRes, undefined, { request: null })` as `TypeError: Cannot read properties of null (reading 'method')`, while `fromFetchResponse("x")` / `fromFetchRequest("x")` already failed with their named missing-status / missing-method errors and the Node adapters had the same gap closed in #1352. The shared `assertObjectParam` guard now runs first in both adapters (before the `method` / `status` fail-fast checks), with an `opts.request` guard on the response side, and a new fetch-flavoured headers guard: fetch headers are an iterable of `[name, value]` pairs (a real `Headers`, an array of pairs, any iterable), so the Node side's `assertObjectParam` does not fit — it rejects arrays, which are valid fetch headers — and a `null` / missing / record headers value now throws e.g. `fromFetchResponse: headers must be an iterable of [name, value] pairs` instead of the bare `TypeError: headers is not iterable` the `for...of` in `normalizeFetchHeaders` used to throw (a string headers value is rejected too: it is iterable, but its entries are characters, not pairs). Each entry JSDoc records the guard ordering and that `opts` itself stays deliberately unguarded (every `opts` read is optional-chained, so `null` opts behaves exactly like omitted opts). Thirty-one new tests in `test/nodeHttpFetchShape.test.ts` pin the exact wording and the plain-`Error` shape for `null` / `undefined` / string / number / array inputs of both adapters, the headers guard for `null` / missing / record / string values, the `opts.request` guard, the unchanged missing-method / missing-status / non-integer-status errors, the unchanged legal adaptation (including literal pairs-array headers), and the sign → real fetch `Response` / `Request` → adapt → verify round-trips. A mutation check confirms 20 of 31 go red when the five guards are disabled (the eleven passing are the guard-independent rejection/legal controls). Test counts move 2714 → 2745.

- `exportPublicKeyJwkP256` / `exportPublicKeyJwkP384` / `exportPublicKeyJwkP521` / `exportPublicKeyJwkRsa` reject a `null` / `undefined` key with a named `Error` instead of a bare `TypeError` (backlog #1374): the four curve/RSA public-JWK exporters read a key field before any null check — a live probe showed `exportPublicKeyJwkP256(null)` / `(undefined)`, `exportPublicKeyJwkP384(null)` / `(undefined)` and `exportPublicKeyJwkP521(null)` / `(undefined)` escaping as `TypeError: Cannot read properties of null (reading 'asymmetricKeyDetails')`, and `exportPublicKeyJwkRsa(null)` / `(undefined)` as `TypeError: Cannot read properties of null (reading 'type')`, while the import side (`importPublicKeyJwkP256` and friends) already refused a `null` JWK with a named error (`importPublicKeyJwkP256: invalid JWK: expected a JWK object, got null`) and each exporter called with `42` already failed with its named `expected a … public KeyObject` shape error. A null guard now runs first in each exporter, before the shape check, throwing e.g. `exportPublicKeyJwkP256: expected a P-256 public KeyObject, got null` (a plain `Error`, never a `TypeError`, with `null` named explicitly), and each entry JSDoc records the guard and the export/import symmetry. Twenty new tests in `test/exportJwkCurvesShape.test.ts` pin the exact wording and the plain-`Error` shape for `null` / `undefined` inputs of all four exporters, the unchanged shape errors for a number input, the unchanged cross-curve and private-key rejections, and the unchanged legal exports (deterministic re-export) and the P-256 export → JSON wire → import round-trip. A mutation check confirms 4 of 20 go red when the P-256 and RSA guards are disabled (the sixteen passing are the guard-independent rejection/legal controls). Test counts move 2694 → 2714.

- `exportPublicKeyJwk` rejects a `null` / `undefined` key with a named `Error` instead of a bare `TypeError` (backlog #1373): the ed25519 public-JWK exporter read `key.type` before any null check — a live probe showed `exportPublicKeyJwk(null)` / `(undefined)` escaping as `TypeError: Cannot read properties of null (reading 'type')`, while the import side (`importPublicKeyJwk`) already refused a `null` JWK with a named error (`importPublicKeyJwk: invalid JWK: expected a JWK object, got null`) and `exportPublicKeyJwk(42)` already failed with the named `expected an ed25519 public KeyObject` shape error. A null guard now runs first, before the shape check, throwing `exportPublicKeyJwk: expected an ed25519 public KeyObject, got null` (a plain `Error`, never a `TypeError`, with `null` named explicitly), and the entry JSDoc records the guard and the export/import symmetry. Eight new tests in `test/exportJwkShape.test.ts` pin the exact wording and the plain-`Error` shape for `null` / `undefined` inputs, the unchanged shape errors for a number input, a private key, a P-256 public key and an HMAC secret, and the unchanged legal ed25519 export (exact JWK shape, deterministic re-export) and export → JSON wire → import → verify round-trip. A mutation check confirms 2 of 8 go red when the guard is disabled (the six passing are the guard-independent rejection/legal controls). Test counts move 2686 → 2694.

- `secretKey` rejects a `null` or non-string/non-`Buffer` secret with a named `Error` instead of a bare `TypeError` (backlog #1372): the HMAC key constructor took its bytes before any type check — a live probe showed `secretKey(null)` escaping as `TypeError: Cannot read properties of null (reading 'length')` and `secretKey(42)` / `secretKey({})` as node:crypto `TypeError`s from `createSecretKey`, while `secretKey(Buffer.alloc(0))` already failed with the named 32-byte floor error. A type guard now runs first, before the floor check, throwing `secretKey: hmac secret must be a string or a Buffer, got null` (a plain `Error`, never a `TypeError`, with `null` named explicitly per the `assertStringParam` convention), and the entry JSDoc records the guard. Twelve new tests in `test/secretKeyShape.test.ts` pin the exact wording and the plain-`Error` shape for `null` / `undefined` / number / object / boolean / 32-element-array inputs (the array case proves the guard fires before the floor check, which the array would otherwise pass on `.length`), the unchanged 32-byte floor errors for short strings, empty Buffers and 31-byte strings, the unchanged legal 32/64-byte string and Buffer paths (including the multibyte byte-count rule), and the unchanged hmac-sha256 sign → verify round-trip. A mutation check confirms 6 of 12 go red when the guard is disabled (the six passing are the guard-independent floor/legal controls). Test counts move 2674 → 2686.

- `verifiedFetch` rejects a `null` or non-string/non-`URL` input with a named `Error` instead of a bare `TypeError` (backlog #1355): the sign-and-verify fetch entry point guarded `opts` / `opts.sign` / `opts.verify` but not its first argument — a live probe showed `verifiedFetch(null, undefined, opts)` escaping as `TypeError: Cannot read properties of null (reading 'toString')` from the request build. An input guard now runs first, before the `opts` guards, throwing `verifiedFetch: input must be a string or URL, got null` (a plain `Error`, never a `TypeError`), with the entry JSDoc recording the ordering. Six new tests in `test/verifiedFetchShape.test.ts` pin the exact wording and the plain-`Error` shape for `null` / number / object / `undefined` / boolean / symbol inputs, the guard-before-`opts` ordering (a `null` input with `null` opts reports the input error, and the fetch is never called), the unchanged `opts` / `sign` / `verify` named errors, and the unchanged legal round-trips for both a string input and a `URL` input over an injected fetchImpl (zero network). A mutation check confirms the new tests go red when the guard is removed. Test counts move 2668 → 2674.

- `listSignatureLabels` / `parseSignatureInput` reject a `null` or non-string field value or label with a named `Error` instead of a bare `TypeError` (backlog #1354): the two exported structured-field parse helpers were the pair the #1344/#1352 guard rounds left unguarded — a live probe showed `listSignatureLabels(null)` escaping as `TypeError: Cannot read properties of null (reading 'length')`, `listSignatureLabels(42)` as `fieldValue.slice is not a function`, and `parseSignatureInput(validInput, null)` as `Cannot read properties of null (reading 'replace')` from `escapeRegExp`, while `parseSignatureInput(null, "sig1")` was even misreported as `signature "sig1" not present in Signature-Input` because `RegExp.exec` coerces `null` to the string `"null"`. A new shared `assertStringParam(caller, param, value)` guard (same family as `assertObjectParam`, exported from the package index) now runs first in both functions, throwing `"<fn>: "<param>" must be a string, got null"` — the `contentDigest` / `digest` `"must be a string, got …"` wording, with `null` named explicitly instead of reporting `typeof null` (`"object"`); the entry JSDoc records the ordering and the old misleading `"not present"` path. Twenty-two new tests in `test/structuredFieldParseShape.test.ts` pin the exact wording and the plain-`Error` (never `TypeError`) shape for `null` / `undefined` / number / object / array field values and labels on both functions (plus a boxed-`String` object), the guard replacing the old misleading `"not present"` for a `null` field value, the unchanged legal dual-label parse (wire order, first-occurrence dedupe, components and params), the still-`"not present"` error for a genuinely absent label, the unchanged malformed-member error, and the shared helper pinned directly. A mutation check confirms 17 of 22 go red when the guards are disabled (the five passing are the guard-independent legal-behavior controls). Test counts move 2646 → 2668. Residual gap, same family, left for a follow-up item: `parseSignatureField` still dereferences a `null` label through the same `escapeRegExp` (a `null` field value there is already a named `"not present"` via `RegExp.exec`).

- `addSignature` / `addResponseSignature` reject a `null` or non-object signed message or options object with a named `Error` instead of a bare `TypeError` (backlog #1353): the two multi-party append entry points were the pair #1344 left unguarded — a live probe showed `addSignature(null, opts)` escaping as `TypeError: Cannot read properties of null (reading 'headers')` from the header scan and `addSignature(signed, null)` as `Cannot convert undefined or null to object` from `Object.keys(opts)` inside `assertNoUnknownOptions`, with the response side identical; a string `opts` was even misreported as an unknown option (`unknown option "0"`). The shared `assertObjectParam` guard now runs first in both functions (`"<fn>: signedReq/signedRes/opts must be an object"`), before `assertNoUnknownOptions` and the header scan, with an entry-named `headers` guard alongside (a `null` headers map escaped the same way from `Object.entries`); the entry JSDoc records the ordering. Twenty-one new tests in `test/addSignatureShape.test.ts` pin the exact wording and the plain-`Error` (never `TypeError`) shape for `null` / `undefined` / string / number / array messages and `null` / string / number `opts` on both sides, the `null`-headers named error, the unchanged unsigned-message errors, and the unchanged legal append (merchant ed25519 + gateway hmac dual-sign still verifies both labels through `verifyAllLabels` / `verifyAllResponseLabels`, inputs unmutated). A mutation check confirms 17 of 21 go red when the guards are disabled (the four passing are the guard-independent legal-behavior controls). Test counts move 2625 → 2646.

- `fromNodeRequest` / `fromNodeResponse` reject a `null` or non-object request, response, or headers map with a named `Error` instead of a bare `TypeError` (backlog #1352): the two Node HTTP adapters were the one entry-point pair #1344 left unguarded — a live probe showed `fromNodeRequest(null)` escaping as `TypeError: Cannot read properties of null (reading 'method')` and `fromNodeResponse(null)` as `reading 'statusCode'`, and a `null` headers map on either side as `Cannot convert undefined or null to object` from `Object.entries` inside `normalizeHeaders`. The shared `assertObjectParam` guard now runs first in both adapters (`"<fn>: req/res must be an object"`), with entry-named `headers` guards before the `method` / `statusCode` fail-fast checks, a `trailers` guard inside `normalizeTrailers` (a `null` trailers map escaped the same way), and an `opts.request` guard on the response side (a `null` bound request used to throw `reading 'method'` when its fields were read); the entry JSDoc records the ordering. One deliberate non-change, checked by probe and pinned by test: `opts` itself stays unguarded — every `opts` read is optional-chained, so `null` opts behaves exactly like omitted opts, and there is no dereference gap to close there. Twenty-three new tests in `test/nodeHttpShape.test.ts` pin the exact wording and the plain-`Error` (never `TypeError`) shape for `null` / string / number / array / `undefined` `req` and `res`, the `null` headers and trailers maps on both sides, the `null` / non-object `opts.request`, the unchanged missing-`method` / missing-`statusCode` errors, the `null`-opts-equals-omitted contract, and the unchanged legal adaptation and sign → adapt → verify round-trip. A mutation check confirms 16 of 23 go red when the guards are disabled (the seven passing are the guard-independent legal-behavior controls). Test counts move 2602 → 2625. Residual gaps, same family, left for follow-up items: `fromFetchResponse` / `fromFetchRequest` still dereference a `null` message with a bare `TypeError`, and `fromNodeResponse` silently accepts a non-string `opts.method` (e.g. `42`) into the adapted `RequestLike`.

- `verifyAllResponseLabels` rejects a `null` or non-object response or options object with a named `Error` instead of a bare `TypeError` (backlog #1351): the response-side multi-label entry point was the one #1344 deliberately left out of scope — it dereferenced `res.status` and `Object.keys(opts)` with no guard, so `verifyAllResponseLabels(null, {key})` escaped as `TypeError: Cannot read properties of null (reading 'status')` and a `null` `opts` as `Object.keys` on `null` inside `assertNoUnknownOptions`. The shared `assertObjectParam("verifyAllResponseLabels", "res" | "opts", …)` guard now runs first in `verifyAllResponseLabels`, before `assertNoUnknownOptions` and every other check, throwing `verifyAllResponseLabels: res/opts must be an object`; `verifyAllResponseLabelsOrThrow` inherits it through delegation, and the entry JSDoc records the ordering alongside the two existing configuration-error classes. A response with a `null` headers map already failed as the named `getHeader: headers must be an object` via #1344 and is unchanged. Twelve new tests in `test/verifyAllResponseLabelsShape.test.ts` pin the exact wording and the plain-`Error` (never `TypeError`) shape for `null` / string / number / array / `undefined` `res` and `opts`, the guard-before-unknown-options ordering, the `null`-headers named error, the `OrThrow` inheritance, and the unchanged wire contract (dual-label round-trip verifies both labels through both variants, a malformed signature still returns `{ ok: false, code: "MALFORMED_SIGNATURE_INPUT" }`, a status tamper still fails both labels with `SIGNATURE_MISMATCH`). A mutation check confirms 7 of 12 go red when the guards are disabled (the five passing are the guard-independent legal-behavior controls). The README entry-point paragraph now counts six guarded sign/verify entry points. Test counts move 2590 → 2602.

- `ReplayCache` rejects a `null` or non-object options object with a named `Error` instead of a bare `TypeError` (backlog #1349): the constructor read `opts.maxEntries` with no guard on `opts` itself — the `= {}` default only covers `undefined` — so `new ReplayCache(null)` escaped as `TypeError: Cannot read properties of null (reading 'maxEntries')`, and a string or number `opts` was silently accepted with every field defaulted. The same shape of gap lived in the signed-restore entry points, which read `opts` before reaching the constructor: `restoreSignedSnapshot` dereferenced `opts.now` for the expiry check, and `restoreSignedSnapshotsByLabel` dereferenced `opts.expectedLabels`. A shared `assertObjectParam("ReplayCache", "opts", opts)` guard (the same helper backlog #1344 introduced for the sign/verify entry points) now runs first in the constructor, in `restoreSignedSnapshot`, and in `restoreSignedSnapshotsByLabel`, throwing `ReplayCache: opts must be an object`; `restore` / `fromSnapshot` inherit the guard through the constructor, and the `fromSignedSnapshot` / `fromSignedSnapshotsByLabel` aliases inherit it through the guarded statics. The guard sits before the secret validation in the signed paths, so a non-object `opts` wins over a bad secret. The `ReplayCacheOptions` JSDoc and the README replay-cache section document the rule. Fifteen new tests in `test/replayCacheOptsShape.test.ts` pin the exact wording and the plain-`Error` (never `TypeError`) shape for `null` / string / number / array `opts` at all three guarded entry points, the `fromSnapshot` inheritance, the guard-before-secret ordering, and the unchanged legal construction and restores (defaults, custom `maxEntries` / `ttlSec` / injected clock, unsigned and signed snapshots, per-label maps). A mutation check confirms 10 of 15 go red when the guards are disabled (the five passing are the guard-independent legal-behavior controls). Test counts move 2575 → 2590.

- Sign/verify entry points reject a `null` or non-object request, response, or options object with a named `Error` instead of a bare `TypeError` (backlog #1344): a live probe showed all five entries escaping as `TypeError` — `verifyRequest(null, {key})` → `reading 'headers'`, `signRequest(null, {key})` → `reading 'body'`, `signResponse(null, {key})` → `reading 'status'`, and any entry with `null` options → `Object.keys` on `null` inside `assertNoUnknownOptions`. A shared `assertObjectParam(caller, param, value)` guard (new in `src/components.ts`, exported from the package index) now runs first in `signRequest`, `verifyRequest`, `verifyAllLabels`, `signResponse`, and `verifyResponse`, throwing `"<fn>: req/res/opts must be an object"`; the same guard sits in `getHeader` / `getHeaderRaw`, so a `null` headers map fails as `getHeader: headers must be an object` instead of `Cannot convert undefined or null to object`. The guard runs before `assertNoUnknownOptions` because the option checks dereference `opts` themselves, and the entry JSDoc records that ordering. One correction to the backlog sketch, found by a failing test: the sign side copies the headers map with `Object.entries` before any component resolution touches `getHeader`, so `signRequest` / `signResponse` carry an additional entry-named headers guard (`signRequest: headers must be an object`) — without it a `null` headers map still escaped as a bare `TypeError`. The throwing (`OrThrow`) variants inherit the guard through delegation, and a malformed wire signature is still a `{ ok: false, code }` result, never a throw (backlog #31). Twenty-four new tests in `test/entryShape.test.ts` pin the exact wording and the plain-`Error` (never `TypeError`) shape for all five entries × `null` req/res and `null` opts, the string/number/array variants, the `null` headers map on both sides, the `OrThrow` inheritance, the unchanged legal request/response round-trips, and the malformed-input contract. A mutation check confirms the tests go red when the guard is disabled (20 of 24 fail; the four passing are the guard-independent controls) and when only the `signRequest` headers guard is removed (exactly that one test fails). The README sign-side input-guards bullet documents the rule. Test counts move 2551 → 2575. Residual gap, same family, left for a follow-up item: `verifyAllResponseLabels` still dereferences a `null` response/options object with a bare `TypeError` (it was outside this item's five-entry scope).

- `memoizeKeyResolver` rejects a non-finite injected clock reading instead of silently degrading to a pass-through (backlog #1328): the factory only checked that `now` is a function and never validated what it returned, so a clock returning `NaN` made every `t < hit.expiresAt` comparison false — every lookup looked expired, the underlying resolver was called on every verify (a live probe showed two calls and `{ size: 1, hits: 0, misses: 2, evictions: 1 }` for two lookups of the same `keyid`, against one call and `{ size: 1, hits: 1, misses: 1, evictions: 0 }` under a good clock), and each lookup stored a `NaN`-timestamped entry. The impact was availability and observability, not signature acceptance: the memoizer silently stopped caching and hammered the keystore while inflating `evictions`. All clock reads now go through one `readClock()` closure — the lookup, `stats()`, and `clear()` — a non-finite value throws a configuration `Error` (`memoizeKeyResolver: clock must return a finite number of seconds since the epoch, got …`) before any cache state is read or changed, so a failed lookup leaves the cached entries and the counters exactly as they were, and `stats()` / `clear()` throw under a bad clock instead of reporting zero — the same shape as `ReplayCache`'s `resolveNow` (backlog #1288) and `JwksKeyStore`'s `readClock` (backlog #1291). The `MemoizeKeyResolverOptions.now` JSDoc and the `MemoizedKeyResolver` / `memoizeKeyResolver` docs record the finite-number contract, and the README memoizer section documents it. Ten new tests in `test/memoizeKeyResolverClock.test.ts` cover the `NaN` / `Infinity` / `-Infinity` / non-number readings with the exact error wording, the no-residue property (a failed lookup never calls the resolver and leaves no entry or counters), a cached entry surviving a bad-clock episode with counters unchanged, `stats()` / `clear()` throwing rather than reporting zero under a bad clock (and the entry surviving the failed clear), the unchanged TTL-boundary hit/miss counts under a good clock, and `verifyRequest` converging a bad clock to `VERIFICATION_ERROR` with zero keystore calls; a mutation check confirms the new tests go red when the guard is removed. Test counts move 2518 → 2528.

- `parseParamList` rejects malformed known signature-parameter values instead of silently normalizing them (backlog #1325): the old global-regex loop only recognized well-formed values and skipped the rest, so `created=1700000000.5` was truncated to `created: 1700000000`, `created=abc` / `created="1700000000"` / `keyid=123` / `alg=123` / `nonce=123` / `tag=123` vanished from the parsed parameters, and trailing garbage after the last parameter was ignored — a tampered `created` still verified `ok: true` in a live probe. The parser is now an anchored scan: every character of the parameter segment must be accounted for by a `;name=value` pair (or surrounding whitespace); `created`/`expires` must be bare `-?\d+` integers terminated by whitespace, `;`, `,` or end, `keyid`/`alg`/`nonce`/`tag` must be quoted strings, a missing value or a bare parameter without `=` is rejected, and unknown parameters are still ignored per RFC 9421 §2.4 but only as well-formed pairs. Malformed input throws `Error("malformed signature-input parameter ...")`, which `verifyRequest` / `verifyAllLabels` converge to `MALFORMED_SIGNATURE_INPUT` before any crypto runs (no new error code, following the #119 duplicate-parameter precedent); a bad label fails only that label. The `sign.ts` comment that described the verifier as silently truncating timestamps is rewritten to the new fail-closed behavior. Sixteen new tests in `test/parseParamMalformed.test.ts` cover the decimal `created`/`expires` rejections (asserting `MALFORMED_SIGNATURE_INPUT`, not `SIGNATURE_MISMATCH`, to prove pre-crypto rejection), the non-numeric / quoted-integer / unquoted-string rejections, trailing garbage, a missing value, a bare unknown parameter, the multi-label isolation, the still-ignored well-formed unknown parameters, the direct `parseSignatureInput` throw, and the whitespace / case-insensitive-name shapes that still parse; a mutation check confirms 3 of the 16 go red when the integer truncation guard is removed. The README fail-closed paragraph documents the rule. Test counts move 2502 → 2518.

- `JwksKeyStore` injected clock readings must be finite numbers (backlog #1291): the constructor only checked that `now` is a function and never validated what it returned, so a clock returning `NaN` made `isStale()`'s `clock() - lastRefreshAtSec >= ttlSec` comparison false forever — `refreshIfStale()` never re-fetched, `startAutoRefresh()` ticks never triggered a re-pull, and a rotated or revoked kid was trusted indefinitely; a `NaN` stored as `lastRefreshAtSec` did the same, and a `NaN` retry delay collapsed the `Retry-After` backoff to an immediate retry. All clock reads now go through one private `readClock()` helper — `isStale()`, both `lastRefreshAtSec` assignments in `fetchAndSwap()` (the 200 swap point and the 304 branch), the `Retry-After` HTTP-date branch, and the signed-snapshot restore fallback (whose explicit `now` override was already validated by `signedSnapshotRestoreNowSec`): a non-finite value throws a configuration `Error` (`JwksKeyStore: clock must return a finite number of seconds since the epoch, got …`) before any store state is read or changed, so a failed refresh leaves the old snapshot, the freshness timestamp, and the counters exactly as they were — no `NaN` timestamp is ever stored. The clock is read before the 304 counters move, so a failed 304 refresh is not counted as a 304 success. The `JwksKeyStoreOptions.now` JSDoc and the `isStale()` / `refresh()` / `retryAfterDelayMs()` docs record the finite-number contract. Eleven new tests in `test/jwksClockValidation.test.ts` cover `isStale()` / `refreshIfStale()` / `refresh()` / the 304 path / the `Retry-After` date path / `restoreSignedSnapshot` under a `NaN` clock, the `Infinity` and non-number readings, the no-fetch and no-residue properties (a failed refresh keeps the old snapshot verifying and the counters honest), the good-clock retry and TTL-boundary controls, and construction still succeeding with a bad clock while `isStale()` before the first refresh never reads it; a mutation check confirms 8 of the 11 go red when the guard is removed (the three passing are the controls). Test counts move 2446 → 2457.

- `ReplayCache` clock readings must be finite numbers (backlog #1288): `check()` / `has()` / `release()` read the explicit `now` argument (or the injected clock) without any finite-number check, and `size` / `exportSnapshot()` / `prune()` read the clock the same way — while the signed-snapshot path already rejected a non-finite `now`. A `NaN` reading made every `t - prev < ttlSec` comparison false, so a nonce already seen looked expired and was recorded again: the replay check silently stopped working, `prune(NaN)` never reclaimed expired entries, and a `NaN`-timestamped record left the replay window open until the next real-clock call. All clock reads now go through one private `resolveNow()` helper (explicit `now` wins, otherwise the injected clock): a non-finite value throws a configuration `Error` (`ReplayCache: now must be a finite number of seconds since the epoch, got …` for an explicit argument, `ReplayCache: clock must return a finite number …` for an injected clock) before any cache state is read or changed, so a failed call leaves no residue — no `NaN`-timestamped entry is ever recorded and the counters are untouched. `restore()` reads the new cache's clock through the same helper. The `ReplayCacheOptions.now` JSDoc and the `check()` / `has()` / `release()` / `size` / `exportSnapshot()` docs record the finite-number contract. Twelve new tests in `test/replayClockValidation.test.ts` cover `NaN` / `Infinity` / non-number explicit `now` on all three entry points, an injected clock returning `NaN` (construction still succeeds, the first call throws) or a non-number, the no-residue property (failed calls leave content and counters unchanged and a later good-clock `check` still reports the replay), `size` / `exportSnapshot` throwing instead of reporting 0 / an empty snapshot under a bad clock, and the unchanged legal-clock behavior; a mutation check confirms 11 of the 12 go red when the guard is removed (the twelfth is the legal-clock control). Test counts move 2434 → 2446.

- `ReplayCache.check` rejects non-string nonces (backlog #1286): `check()` only guarded the empty string while `has()` / `release()` already rejected any non-string nonce, so a JS caller passing `check(123)` silently recorded a numeric key and a later `check("123")` missed the replay — the cache and the caller disagreed about whether the nonce had been seen, and the replay check was bypassed for that nonce. `check()` now throws the same configuration `Error` (`ReplayCache: nonce must be a non-empty string`) as `has()` / `release()` for a non-string nonce; the empty-string error is unchanged, and a rejected nonce leaves no residue in the cache. The `check()` JSDoc and the `NonceStore` interface doc are synced. Eight new tests in `test/replayCheckNonceType.test.ts` cover the number / object / null / undefined rejections, the unchanged empty-string error, the no-residue property, the unchanged string hit/miss behavior, and the wording match with `has()` / `release()`; a mutation check confirms 6 of the 8 go red when the guard is removed. Test counts move 2426 → 2434.

- `signRequest` refuses to cover `@status` (backlog #1283): RFC 9421 §2.2.9 states `"@status"` MUST NOT be used in a request message, but the signer minted exactly that shape whenever a caller covered it on a request-shaped object — the `@status` resolver only checks that `target.status` is present, so `test/statusComponent.test.ts` even signed responses through `signRequest`. `signRequest` now fails fast with a plain configuration error (`signRequest: "@status" must not be covered in a request signature (RFC 9421 §2.2.9: ...); sign the response with signResponse instead`) before any base is built or crypto runs; the check matches by base name, so `"@STATUS"` and `"@status";req` are refused the same way. The signing core is now a shared `signRequestCore(req, opts, allowStatus)` — the request entry point passes `false`, `signResponse` passes `true` (the one place an `@status` signature may be minted), and `addSignature` / `addResponseSignature` inherit the split through their respective delegations. The verify side is unchanged: `verifyRequest` also carries response verification, so it still accepts a `@status` signature. Existing tests that signed response-shaped messages through `signRequest` are migrated to the response entry points (`statusComponent`, `bsComponent`, `signedCoveredComponents`, `setCookieComponent`, `reqComponent`, the `nodeHttpResponse*` family, and the demo's gateway fixtures, which now use `signResponse` / `addResponseSignature`); one stale regex in `reqComponent.test.ts` quoted the component as `"@method";req` while the error renders `"@method;req"` and is corrected. Eleven new tests in `test/signStatusRejected.test.ts` cover the bare / `;req` / case-variant rejections, `@status` among other components, `signResponse` still signing and verifying, `addSignature` inheriting the refusal, `addResponseSignature` still appending both labels, `verifyRequest` on a response-side `@status` signature unaffected, the unchanged no-`@status` request paths, and the error naming `signResponse`; a mutation check confirms 6 of the 11 go red when the guard is removed. The README sign-side input-guards bullet documents the refusal. Test counts move 2415 → 2426.

- A non-string/non-Buffer request body is now fail-closed on both sides of the digest binding (backlog #1280): `contentDigest()` previously passed its body straight to `Buffer.from`, so a JS caller signing with `body: 123` got a bare `TypeError` instead of the library's configuration-error wording — and `digest()` already rejected the same input, so the two digest helpers disagreed. Worse, `verifyRequest` never throws by contract, but its two body-binding checks (`content-digest` and legacy `Digest`) fed the body straight into `createHash().update()`, so the same malformed body escaped as a bare `TypeError` from the verifier. `contentDigest()` and `contentDigestAlgOf()` now reject a non-string/non-Buffer body (and a non-string value) with a plain configuration error in `digest()`'s wording, inherited by `signRequest` / `addSignature` through the auto-compute path; the verifier instead returns a `VERIFICATION_ERROR` failure (`body must be a string or a Buffer, got <typeof>`) from both digest checks, and `errors.ts` documents that code as covering this case. Twelve new tests in `test/nonStringBody.test.ts` cover the number/boolean/object/array bodies on the signing side (plain `Error`, never `TypeError`, message names the type), both digest checks on the verifying side (failure result, never a throw; `verifyRequestOrThrow` throws `VerifyError` with code `VERIFICATION_ERROR`), `contentDigestAlgOf(123)`, and the unchanged string / Buffer / undefined-body paths; a mutation check confirms the new tests go red when either guard is removed. Test counts move 2403 → 2415.

- `@query` binds `"?"` when the request has no query string (backlog #1277, breaking change): `resolveComponent` returned `url.search` verbatim, so a query-less request bound the empty string while RFC 9421 §2.2.7 directs the value to be the leading `?` character alone — a signature covering `@query` on such a request failed against any compliant implementation, and the empty-string value was pinned as correct by the golden base test. The `@query` branch now returns `"?"` when `url.search` is empty (a bare trailing `?` binds `?` the same way, since WHATWG URL reports it identically), while `@request-target` keeps its own rule of no trailing `?` when there is no query. Signatures minted under the old empty-string value no longer verify and must be re-signed. Three new tests in `test/queryComponent.test.ts` cover the bare-`?` golden base, the bare trailing `?` round trip, the unchanged `@request-target`, and the old-value signature now failing with `SIGNATURE_MISMATCH`; a mutation check confirms 3 of the 12 query tests go red when the branch is reverted to the empty string. Test counts move 2400 → 2403.

- `verifyAllLabelsOrThrow` attaches the full per-label array as `.verifyResults` on the thrown error (backlog #1274): the request-side throwing twin threw a `VerifyError` carrying only the first failing label's `code` / `label` / wire fields, while the response-side twin `verifyAllResponseLabelsOrThrow` (backlog #1250) already attached the whole array — so a gateway verifying a dual-signed request (one signature bad, one good) could not see which label had passed without re-running `verifyAllLabels`, and a webhook rejection log lost the passing co-signature. The throw now attaches `verifyResults: [...results]`, a detached copy in wire order, exactly as the response side does; `verifyRequestOrThrow` is unchanged (a single label has no array to attach). The `VerifyErrorOptions.verifyResults` doc now names the throwing twins instead of the non-throwing verifiers, and the README multi-label throwing section and Error codes section state the request/response parity. Eight new tests in `test/verifyAllLabelsOrThrowVerifyResults.test.ts` cover the two-label bad/good attachment with wire order and error-field agreement, both directions of the detached-copy check, the unchanged success return, the `MISSING_REQUIRED_LABEL` synthetic failure inside the attached array, the unsigned `[]` no-throw, the single-label failure, and the first-failing-label-wins order with both failures present; a mutation check confirms 5 of the 8 go red when the attachment is emptied. Test counts move 2392 → 2400.

- `signRequest` auto-computes the `content-digest` header for parameterized coverage too (backlog #1271): the digest auto-compute trigger compared the covered component id as a whole lowercased string, so `content-digest;bs`, `;sf`, and `;key="sha-512"` — all legal value-parameter forms that still bind this message's header — threw `covered header field "content-digest" is missing from the request` instead of signing, breaking the byte-level body binding a gateway asks for. The trigger now matches by component base name (the part before the first `;`, case-insensitively — a new `coversOwnContentDigest` helper in `src/sign.ts`, the same base-name idiom as the `requiredComponents` coverage check, backlog #1267), so the value parameters (`;bs`, `;sf`, `;key="…"`) trigger the computation exactly like the bare form; `;req` and `;tr` are excluded because they redirect the binding to the associated request and to the trailers, so a missing target keeps its existing fail-fast error — and an unsupported parameter still reports as unsupported — instead of silently minting a header the base ignores. `signResponse` / `addSignature` / `addResponseSignature` inherit the fix through delegation. Thirteen new tests in `test/contentDigestParamAutoDigest.test.ts` cover the `;bs` / `;sf` / `;key="sha-512"` round trips with the header pinned to the independently computed digest, the `;tr` / `;req` fail-fast boundaries, the `;req` attached-request round trip, the bodyless no-body error, the mixed-case `Content-Digest;BS` trigger, the body tamper failing with `BODY_DIGEST_MISMATCH`, the unchanged bare form, the response-side round trip, and the `sha-256` digest-alg option, and the unknown-parameter error surviving unmasked; a mutation check confirms 8 of the 13 go red when the trigger is reverted to the exact match. The README Body binding bullet documents the rule. Test counts move 2379 → 2392.

- Node / fetch request adapters reject a non-`http(s)` scheme (backlog #1270): `fromNodeRequest` took the effective scheme from `opts.scheme`, the `:scheme` pseudo-header, or the socket inference with no validation, so `opts.scheme: ""` built a `://host/path` URL (failing later inside `resolveComponent`'s `new URL()` with the wrong error) and `opts.scheme: "ftp"` or a `:scheme: ftp` pseudo-header built an `ftp://…` URL that `new URL` accepted and verified normally — the signing library would build and verify a signature base over a non-HTTP scheme. `fromFetchRequest` passed any absolute URL through verbatim after only a host check, so `ftp://host/path` flowed in the same way. A shared `assertHttpScheme(scheme, caller)` in `src/nodeHttp.ts` now runs before any URL is assembled in both adapters: the effective scheme must be `http` or `https` (case-insensitive), otherwise a plain configuration `Error` (`fromNodeRequest: scheme must be "http" or "https", got "<value>"` / `fromFetchRequest: req.url scheme must be "http" or "https", got "<value>"`) — an empty string, `ftp`, `javascript:`, and a non-string value from a JS caller are all rejected; an uppercase `HTTPS` option or URL is accepted and normalizes to `https`, and an explicit `{ scheme }` still wins over a bogus `:scheme` pseudo-header. `createVerifiedHandler` / `createVerifiedFetchHandler` inherit the check through the adapters (a bad scheme still surfaces as the handler's 400). Twelve new tests in `test/adapterScheme.test.ts` cover the empty / `ftp` / `javascript:` / pseudo-header / non-string rejections, both `ftp://` and `javascript:` fetch URLs, the uppercase `HTTPS://` acceptance with `@scheme` resolving to `https`, the uppercase option rebuild, the option-beats-pseudo-header precedence, and the unchanged `http` / `https` round trips; a mutation check confirms 10 of the 12 go red when the guard is bypassed. The README adapter sections document the scheme rule. Test counts move 2367 → 2379.

- `requiredComponents` now matches by component base name, with `;req` exact (backlog #1267): the coverage check compared the wire component id as a whole lowercased string, so it was wrong in both directions at once — a signature covering `"content-digest";bs` (a strictly stronger, byte-level body binding) was rejected against a `content-digest` requirement, while a signature covering only `"content-digest";req` passed it even though `;req` redirects the binding to the associated request and leaves this message's body unbound (reachable on the response path, where `verifyResponse` / `verifyAllResponseLabels` delegate to `verifyRequest` / `verifyAllLabels` with the triggering request attached). The comparison now splits each id into its base name and its `;req` flag (new `splitComponentIdForCoverage` helper in `src/verify.ts`, next to `coversWholeDigestField`): value parameters (`;bs`, `;sf`, `;key="…"`, `;tr`) no longer affect the decision, but a `;req` coverage only satisfies a `;req` requirement and a plain coverage only satisfies a plain requirement. `VerifyOptions.requiredComponents` and `VerifyAllOptions.requiredComponentsByLabel` JSDoc document the rule and the exception; `verifyAllLabels` inherits it through the shared `verifyRequest` path. Eleven new tests in `test/requiredComponentsParams.test.ts` cover the `;bs` / `;sf` / `;key="sha-512"` / `;tr` satisfactions, the `;req` misdirection and its reverse, the combined `;req;bs` form, the mixed-case variant, per-label isolation in `verifyAllLabels`, and the unchanged bare-entry behavior with the original reason wording; a mutation check confirms 4 of the 11 go red when the `;req` exactness is removed. The README Required components bullet documents the rule. Test counts move 2356 → 2367.

- `signRequest` rejects a malformed `coveredComponents` list (backlog #1264): the signer only checked that the list was non-empty, short, and duplicate-free, so a JS caller passing `"content-digest"` (not an array), `[123]`, `[null]`, or `[""]` crashed `covered.map((c) => c.toLowerCase())` — or the duplicate guard's `entry.trim()` — with a bare `TypeError` instead of a configuration error in the entry point's own words. A shared `assertCoveredComponentsShape(caller, covered)` (exported from `src/index.ts`) now runs before the empty-list, length, and duplicate checks in `signRequest`, throwing `signRequest: "coveredComponents" must be an array of component identifiers` for a non-array and `signRequest: coveredComponents[<i>] must be a non-empty string, got <typeof>` for a bad entry; `signResponse` runs the same guard with its own caller name before its duplicate check (its delegation to `signRequest` would otherwise arrive too late), and `addSignature` / `addResponseSignature` inherit it through delegation. An explicit `null` is rejected the same way — the default list is now resolved only when the option is `undefined`, instead of being swallowed by `??`. Sixteen new tests in `test/signCoveredComponentsShape.test.ts` cover the non-array string / object / null cases, the number / null / undefined / object / empty-string entries with their indices, the plain-`Error` (not `TypeError`) shape, the throw happening before any base is built or crypto runs (input request untouched), duplicates still reporting the original duplicate error, the `;bs` and `;req` parameterized round trips, and the response-side guard in its own words. The README sign-side input-guards bullet documents the rejection. Test counts move 2340 → 2356.

- `signRequest` rejects an empty-string `keyId` (backlog #1261): the signer checked `keyId` only against the 256-character length cap, so `keyId: ""` was written into `signature-input` as `keyid=""` — while the verifier treats an empty `keyid` exactly like a missing one and fails key resolution (`KEY_RESOLUTION_FAILED`), and the `expectedKeyId` binding can never match it, so the signer minted signatures its own verifier always refuses. The empty check now runs before the length check (`signRequest: "keyId" must not be an empty string; an empty keyid cannot be resolved`), the same fail-fast position and style as the `nonce` / `tag` empty-string checks; a whitespace-only `keyId` is non-empty and still signs, and `addSignature` inherits the rejection through delegation. Seven new tests in `test/signEmptyKeyId.test.ts` cover the empty-string rejection with the field named in the message, the whitespace-only sign, the exactly-256-characters sign, the 257-character length error surviving unmasked, the normal `keyId` round-trip with `VerifyResult.keyId` echoing it, the omitted-`keyId` path, and the `addSignature` inheritance. The README Optional `keyid` bullet documents the rejection. Test counts move 2333 → 2340.

- `signRequest` rejects negative `created` / `expires` timestamps (backlog #1258): `assertTimestamp` in `src/sign.ts` only checked `Number.isInteger`, so `signRequest({ created: -100 })` minted a signature with `created=-100` on the wire — and with no `expires`, the verifier's freshness checks never fire on it (the age check only runs when `maxSignatureAgeSec` is set), so it verified as a signature that never expires; `created: -5, expires: -5` slipped past the `expires < created` guard as equal. The shared assertion now also requires non-negative values (`signRequest: "<name>" must be a non-negative integer number of Unix seconds, got <value>`), covering both absolute timestamps and the `expiresInSec`-derived `expires` (resolved through the same assertion), while `created: 0` (the Unix epoch) stays legal. `signResponse`, `addSignature`, and `addResponseSignature` inherit the check through delegation. Ten new tests in `test/signNegativeTimestamps.test.ts` cover the negative `created` / `expires` / equal-pair / `expiresInSec` rejections, the exact error wording with field name and value, the plain-`Error` (not `TypeError`) shape, the `created: 0` sign-and-verify boundary, and the unaffected old paths (normal round-trip, `expires < created` still reports its original error). The README sign-side input-guards bullet documents the rejection. Test counts move 2323 → 2333.

### Fixed

- A throwing business handler in `createVerifiedHandlerAsync` no longer escapes the request (backlog #1510): the async Node dispatch called the business handler with no `try`/`catch`, so a throw propagated out of the `end` listener as an uncaught exception — under `node --test` the client never receives a response and the test run hangs on the unsettled promise, and outside the runner the process crashes. The dispatch now catches the throw and answers 500 `{ error: "internal error", code: "INTERNAL_ERROR" }` with no signature on the wire, the same fail-closed shape the fetch handler already has; the 500 goes out through the pre-wrap `writeHead` / `end` (captured before the signing wrapper replaces them), so the error body can never come back signed, and when the handler already flushed a response (`headersSent`) there is nothing left to answer. The sync `createVerifiedHandler` had the same unguarded dispatch; it is fixed by backlog #1523, below. Covered by the new test in `test/nodeHttpVerifiedHandlerAsyncSignResponse.test.ts` (a throwing handler is answered 500 with no `signature-input` / `signature` / `content-digest` headers); the fix is documented in the `createVerifiedHandlerAsync` JSDoc.

- A throwing business handler in the sync `createVerifiedHandler` no longer escapes the request (backlog #1523): the sync twin of the #1510 async gap — the sync Node dispatch called the business handler with no `try`/`catch`, so a throw propagated out of the `end` listener as an uncaught exception (under `node --test` the client never receives a response and the test run hangs on the unsettled promise, and outside the runner the process crashes). The dispatch now catches the throw and answers 500 `{ error: "internal error", code: "INTERNAL_ERROR" }` with no signature on the wire, the same fail-closed shape the async factory and the fetch handler already have; the 500 goes out through the pre-wrap `writeHead` / `end` (captured before the signing wrapper replaces them), so the error body can never come back signed, and when the handler already flushed a response (`headersSent`) there is nothing left to answer. Two new tests in `test/nodeHttpVerifiedHandlerSignResponse.test.ts` pin the fix (a throwing handler is answered 500 with no `signature-input` / `signature` / `content-digest` headers, and a handler that flushes its signed 200 and then throws keeps that response with no second `writeHead`); the fix is documented in the `createVerifiedHandler` JSDoc. A mutation check in an isolated scratch copy confirms the pins hold: removing the `try`/`catch` makes the flush test fail with the uncaught `business boom after flush` error escaping `onEnd`, and the throw test never settles (the runner reports the pending promise after the event loop drains, killed by timeout) — scratch removed afterwards. Test counts move 3293 → 3295.

## [0.2.0] - 2026-11-18

### Added

- Benchmark now covers the `memoizeKeyResolver(...).stats()` observability path (backlog #1225): a new `memoizeKeyResolver stats (3 keys)` row measures the detached four-counter snapshot a verifier's monitoring polls on every tick — one `stats()` call per measured op over a fixed-clock resolver primed outside timing (a pinned four-key store under a three-entry capacity, injected `now` frozen at the stats instant: three keys cached, three hits, two lookups of an unknown keyid that is never cached, and a fourth key whose insertion LRU-evicts the oldest entry), self-checking all four counters against the hand-pinned `{ size: 3, hits: 3, misses: 6, evictions: 1 }` on every pass, plus the underlying resolver call count against the miss count. Outside timing the bench pins the detached-copy half (a returned snapshot overwritten with 999s leaves a re-read unchanged), the empty-resolver half (all-zero stats), and the cleared-resolver half (clear() resets all four counters, size 0); a mutation check confirms the row goes red when the pinned hit count is changed. In this run it measured 4,375,232 ops/sec (0.23 µs/op), about the same as the same run's `JwksKeyStore.stats` row (4,327,693 ops/sec) and `ReplayCache.stats` row (4,231,765 ops/sec) — the expected shape, since all three readings are pure detached copies of a few counters. The README Benchmarks table is refreshed from the same run (2026-11-18, Node v24.22.1, AMD EPYC 9D25) with a prose paragraph for the new row.
- Benchmark now covers the `JwksKeyStore.stats()` observability path (backlog #1224): a new `JwksKeyStore.stats (3 keys)` row measures the detached six-counter snapshot a gateway's monitoring polls on every tick — one `stats()` call per measured op over a fixed store primed outside timing by a counting fake fetch (two 200s under remembered ETags, one failed 500 refresh and one 304, three pinned kids resolving and two unknown kids missing), self-checking all six counters against the hand-pinned `{ refreshes: 3, refreshFailures: 1, hits: 3, misses: 2, conditionalRefreshes: 2, notModified: 1 }` on every pass. Outside timing the bench pins the detached-copy half (a returned snapshot overwritten with 999s leaves a re-read unchanged) the empty-store half (all-zero stats), and the cleared-store half (clear() resets all six counters, size 0, lastRefreshedAt null); a mutation check confirms the row goes red when the pinned hit count is changed, and a second mutation check confirms the cleared-store probe goes red when its refreshes expectation is changed. In this run it measured 5,470,938 ops/sec (0.18 µs/op), about 4.1x the same run's `ReplayCache.stats` row — the expected shape, since a JWKS stats reading only copies six counters while a replay stats reading scans its map for live entries first. The README Benchmarks table is refreshed from the same run (2026-11-18, Node v24.22.1, AMD EPYC 9D25) with a prose paragraph for the new row.
- Benchmark now covers the oversized `signature-input` rejection path (backlog #1218): a new `verifyRequest oversized signature-input (rejected)` row measures the pre-parse length gate — one `verifyRequest` call per measured op over the shared fixture signed with a pinned ed25519 key and `created`, its `signature-input` header bloated past the default 65,536-byte limit by repeating the `"@path"` covered component inside the component list, self-checking the exact fail-closed result (`SIGNATURE_INPUT_TOO_LARGE` with the pinned reason carrying the oversized byte count) on every pass — plus a side-by-side `verifyRequest signature-input within limit` control row that verifies the same request whole at legal length. Outside timing the bench pins the per-label half: a dual-signed request under `verifyAllLabels` with `maxSignatureInputLengthByLabel: { sig1: 50 }` rejects only the over-limit label while the other still verifies; a mutation check confirms the rejection probe goes red when the oversized header is swapped back to legal length. In this run the rejection row measured 24,474 ops/sec (40.86 µs/op) against 2,495 ops/sec (400.76 µs/op) for the control row — about 9.8x faster, the expected short-circuit shape. The README Benchmarks table gains the rows from the same run (2026-11-17, Node v24.22.1, AMD EPYC 9D25) with prose paragraphs for the new rows.
- Benchmark now covers the throwing multi-label verification path (backlog #1217): a new `verifyAllLabelsOrThrow (2 labels)` row measures the throwing twin of the plain `verifyAllLabels` row — one `verifyAllLabelsOrThrow` call per measured op over the same dual-signed request (merchant `sig1` ed25519 with a pinned nonce, gateway hmac-sha256, `created` pinned), self-checking the returned `VerifyResult[]` on every pass (both labels ok, in wire order, each with its pinned label / keyid / alg and the merchant nonce). Outside timing the bench pins the tampered-body half: the same request with one body byte changed (amount 100 -> 101) throws the first failing label's `VerifyError` (`BODY_DIGEST_MISMATCH` for `sig1`, the first label in wire order, passing the `isVerifyError` guard), and the non-throwing `verifyAllLabels` contrast on the same tampered request reports both labels failing with that code, because the body-digest check runs for every label whenever a `content-digest` header is present, covered or not — the throwing call hides the second failure by surfacing only the first. In this run it measured 4,774 ops/sec (209.47 µs/op), slightly slower than the non-throwing row in the same run (5,144 ops/sec), which is the expected shape: the wrapper runs the same two verifications and only adds the per-result loop. The README Benchmarks table is refreshed from the same run (2026-11-17, Node v24.22.1, AMD EPYC 9D25) with a prose paragraph for the new row.
- The CLI demo now shows the JWKS auto-refresh loop end to end (backlog #1212): a new closing segment drives `JwksKeyStore.startAutoRefresh(60_000)` on a recording fake interval implementation — no real system timer is ever created and no tick is ever waited on — while the store fetches from a real loopback endpoint serving a one-key JWKS document: the timer is created at 60_000 ms and `unref()`d once, a second start while it runs is rejected with the pinned error, one manual tick refreshes the stale snapshot (`stats().refreshes` steps to 1, the scripted key resolves, `lastRefreshedAt` reads the pinned instant), a tick after `stop()` fetches nothing even once the injected clock has advanced 301s past the 300s TTL, and a restart followed by `clear()` stops the second timer, resets the stats counters, and leaves the restart's `stop()` a safe no-op. The segment asserts every count, size, timestamp and error message against hand-pinned `DEMO_JWKS_AUTO_REFRESH_*` expectations, and one new demo test pins the segment's `DemoResult` fields and its printed lines, re-derives the whole lifecycle independently with a fresh key pair and loopback endpoint, and confirms the lines are byte-identical between runs; a mutation check confirms the demo test goes red when the fake tick never fires its callback. The README JWKS auto-refresh and demo sections gain the demo pointer, and test counts move 2289 → 2290.
- The CLI demo now shows the per-label structured-field types split (backlog #1209): a new closing segment judges the same `x-quota` field under `verifyAllLabels`' `structuredFieldTypesByLabel` map — a lone token `a` verifies under both labels when the merchant (`sig1`) registry reads it as a Dictionary and the gateway registry reads it as an Item, while a Dictionary-shaped `a=1` signed with no registry verifies under the same split map for the merchant label only and fails the gateway label closed with `SIGNATURE_BASE_BUILD_FAILED` (hand-pinned code and reason) — showing that a field's type is a per-label agreement and a mis-registered label is rejected alone. The segment asserts every outcome against hand-pinned `DEMO_SF_TYPES_BY_LABEL_*` expectations, and one new demo test pins the segment's `DemoResult` fields and its printed lines, re-derives both passes independently with fresh key pairs (including a reversed map that reverses which label fails), and confirms the lines are byte-identical between runs; a mutation check confirms the demo test goes red when the mismatch expectation is changed. The README demo section and test counts move 2288 → 2289.
- Benchmark now covers the `JwksKeyStore.refresh` maxBodyBytes rejection path (backlog #1201): a new `JwksKeyStore.refresh (maxBodyBytes 128, loopback reject)` row measures the rejection a gateway pays when its JWKS endpoint serves an over-limit body — a store capped at `maxBodyBytes: 128` against a real loopback `http` server that serves the small pinned one-key document on the first request only (the priming refresh) and the oversized three-shape document on every later request, both with an honest Content-Length, so every measured refresh trips the Content-Length precheck and never reads the body (a recording stub sleep is injected and must stay at zero waits — the rejection is terminal for retries). Every measured pass self-checks the same pins: the refresh throws the exact Content-Length rejection carrying the endpoint URL, makes exactly one fetch, counts exactly one more `stats().refreshFailures` and no more `stats().refreshes`, leaves `lastRefreshedAt` unchanged, and the primed kid still resolves; outside timing the bench pins the lying-Content-Length half (an advertised 10-byte length over an over-cap body is still intercepted by the post-read byte check, with the same old-snapshot-kept pins). In this run it measured 6,544 ops/sec (152.82 µs/op). The README Benchmarks table is refreshed from the same run (2026-11-17, Node v24.22.1, AMD EPYC 9D25) with a prose paragraph for the new row.
- Structured Fields parsing/serialization now has fuzz coverage (backlog #1199): a new `test/structuredFieldsFuzz.test.ts` puts `canonicalizeStructuredFieldValue` (Dictionary → List → Item trial order), `canonicalizeStructuredFieldValueAs` (pinned type), and `serializeDictionaryMemberValue` through a deterministic 1,547-case corpus (fixed seed + mulberry32) of hand-built valid values across every SF type, truncations and byte-level mutations of those values, grammar-generated Dictionaries/Lists/Items/Inner Lists, hand-built malformed shapes, byte soup, and pathological sizes. Every case asserts the either/or contract: an accepted value is a sanitized fixed point (re-canonicalization is byte-identical, a Dictionary member re-derives identically from the canonicalized value or from a fresh `key=<member>` Dictionary), and a rejected value throws a plain `Error` with a clear prefix, never a TypeError/ReferenceError. A separate list of known-illegal values (uppercase percent-escapes, a Decimal Date, control characters and illegal escapes in Strings, over-long numbers, bad base64, nested Inner Lists) is asserted rejected by all five entry points, and a determinism test rebuilds the corpus from the same seed and compares outcome fingerprints. The timing guard follows the backlog #242 median pattern (50 ms budget, 20x catastrophic bound); this run measured a 0.016 ms median and a 60.3 ms worst single call per call, the latter well under the 1,000 ms catastrophic bound. Five new tests; the README test counts move 2283 → 2288.
- The CLI demo now shows the `;key` structured-field registry agreement (backlog #1194): a new registry segment judges the same Dictionary field three ways against the caller-supplied `structuredFieldTypes` registry — unregistered the `;key="b"` component round-trips, registered as a List the sign side throws the pinned refusal and the verify side converges on `SIGNATURE_BASE_BUILD_FAILED`, and registered as a Dictionary it behaves exactly as before — showing that `;sf` and `;key` agree on a field's type instead of silently parsing a List-registered field as a Dictionary. The segment asserts every outcome against hand-pinned `DEMO_KEY_REGISTRY_*` expectations, and one new demo test pins the segment's `DemoResult` fields and its printed lines, re-derives all three outcomes independently with a fresh key pair, and confirms the lines are byte-identical between runs; a mutation check confirms the demo test goes red when the List-registry expectation is changed.
- Benchmark now covers the `JwksKeyStore.refresh` Cache-Control max-age path (backlog #1197): a new `JwksKeyStore.refresh (Cache-Control max-age=60)` row measures the refresh a gateway pays when its JWKS publisher declares a short `max-age` — the store's default fetch against a real loopback `http` server stamping its 200 with `Cache-Control: max-age=60`, against a store configured with `ttlSec: 300` and an injected clock, so the effective TTL is `min(300, 60) = 60`. Every measured pass builds a fresh store, refreshes once, and re-proves the shortened TTL (fresh at the refresh instant, still fresh at +59s, stale at +61s) and that the pinned kid resolves; outside timing the bench pins the never-lengthens half (`max-age=3600` leaves the effective TTL at the configured 300). In this run it measured 4,983 ops/sec (200.70 µs/op). The README Benchmarks table gains the row from the same run (2026-11-16, Node v24.22.1, AMD EPYC 9D25) with a prose paragraph for the new row.
- Benchmark now covers the `JwksKeyStore.refresh` Retry-After path (backlog #1188): a new `JwksKeyStore.refresh (Retry-After 2s, 429/200)` row measures the rate-limited refresh a gateway pays when its JWKS endpoint answers 429 with `Retry-After: 2`, over a real loopback `http` server that rate-limits the first fetch of every refresh cycle and serves the pinned JWKS document on the retry (a stub sleep records the honoured 2000 ms wait without waiting, so no wall-clock wait is measured). Every measured pass self-checks that the refresh made exactly two fetches, recorded exactly one sleep of 2000 ms, counted exactly one `stats().refreshes`, and resolves the pinned kid; outside timing the bench pins the cap half of the contract (`Retry-After: 3600` waits exactly the default `fetchMaxRetryDelayMs` of 60,000 ms, never the hour the endpoint asked for). In this run it measured 1,956 ops/sec (511.37 µs/op). The README Benchmarks table is refreshed from the same run (2026-11-16, Node v24.22.1, AMD EPYC 9D25) with a prose paragraph for the new row.
- The CLI demo now shows the JWKS conditional refresh path end to end (backlog #1184): a new JWKS conditional refresh segment runs after the observability segment — a real loopback endpoint stamps its first 200 with a pinned ETag, the store's second refresh sends it back as `If-None-Match` and is answered 304 Not Modified with the same ETag, the snapshot's kid set is unchanged, `lastRefreshedAt` stays at the pinned instant, and a request signed under the kept key still verifies, with `stats()` counting the conditional path once on each side (`conditionalRefreshes` 1, `notModified` 1). The segment asserts every value against hand-pinned `DEMO_JWKS_CONDITIONAL_REFRESH_*` expectations, and the printed lines are byte-identical between runs (only the loopback port and the key pair are fresh per run). Two new demo tests pin the segment's `DemoResult` fields and its printed lines; a mutation check confirms the demo fails closed when the endpoint answers 200 both times (`notModified` 0 against the pinned 1).
- Benchmark now covers `buildJwksDocument` (backlog #1181): a new `buildJwksDocument (3 keys)` row measures the JWKS document build a signer runs on every key rotation, over a fixed three-shape entry list (ed25519, P-256, RSA under pinned kids, generated once outside timing). Every measured pass re-pins the whole built document (kid order, per-shape `kty`, EC `crv` P-256, no private `"d"` member); outside timing the assembled document is restored offline into a `JwksKeyStore` and all three kids resolve, and a duplicate-kid entry list is refused with the pinned message. In this run it measured 13,651 ops/sec (73.25 µs/op). The README Benchmarks table is refreshed from the same run (2026-11-16, Node v24.22.1, AMD EPYC 9D25) with a prose paragraph for the new row.
- `signRequest` now accepts opt-in `autoNonce: true` (backlog #1173): when set and no explicit `nonce` is passed, the signer generates a fresh UUID v4 (`crypto.randomUUID()`) for the signature and writes it into `signature-input` exactly as an explicit nonce would be — covered by the signature, echoed on `VerifyResult.nonce`, and recorded by the verifier's replay cache, so a second verification of the same request fails with `NONCE_REPLAY`. Passing both `autoNonce: true` and an explicit `nonce` is a configuration error (the two would name the same wire parameter). `autoNonce: false` (the default) leaves the wire exactly as before. `signResponse`, `addSignature`, and `addResponseSignature` inherit it through delegation, so each appended label gets its own fresh nonce. Twelve new tests in `test/signAutoNonce.test.ts`, including two signatures carrying different UUID v4 nonces, the mutual-exclusion error, the `ReplayCache` round-trip, tampering with the generated nonce failing with `SIGNATURE_MISMATCH`, and the `signResponse` / `addSignature` inheritance paths. The README Nonce section and SECURITY.md document the option and the fixed-nonce footgun it removes.
- `signRequest` and `signResponse` now accept `alg: "infer"` (backlog #1172): the signing algorithm is derived from the key's shape at signing time — secret → `hmac-sha256`, ed25519 → `ed25519`, P-256/P-384/P-521 → the matching `ecdsa-p*-*` algorithm, RSA → `rsa-pss-sha512` — through the new shared `inferAlgFromKeyShape` helper in `src/keys.ts`, the same mapping the verify side already applied under `algFallback: "infer"` (the verify side now delegates to it, with its pinned error message unchanged). The inferred value is written into `signature-input` exactly as an explicit alg would be, so the wire shape and `VerifyResult.alg` are identical to naming the algorithm outright; a secret key never infers `hmac-sha512`, and an unmappable key shape (e.g. secp256k1) is a configuration error thrown before the signature base is built. `addSignature` and `addResponseSignature` inherit it through delegation. Thirteen new tests in `test/signAlgInfer.test.ts`, including all six key shapes, byte-identical headers for explicit-vs-inferred hmac-sha256, the secp256k1 refusal, the `signResponse` path, verification under `algFallback: "infer"`, and a two-label `addSignature` round-trip. The README signing section documents the option.
- Response-side RFC 3230 `Digest` body binding is now covered by
  tests (backlog #1171): `verifyResponse` and
  `verifyAllResponseLabels` enforce the same Digest rules as the
  request side — a covered `digest` whose value does not match the
  body, is missing, is md5-only, or names an unknown algorithm fails
  with `BODY_DIGEST_MISMATCH`, while an uncovered Digest header is
  not checked. The binding itself already held through the shared
  verify path (a live probe confirmed it before these tests were
  written, so this entry adds regression coverage, not a new code
  path): twelve new tests in `test/responseDigest.test.ts`,
  including sha-256/sha-512 round-trips, dual `Digest` +
  `Content-Digest` coverage, the `digest;bs` form, and per-label
  isolation in `verifyAllResponseLabels`. The README response
  signing section documents the legacy-gateway usage.
- `JwksKeyStore.refresh()` now honours `Retry-After` on rate-limited
  JWKS endpoints (backlog #1170): HTTP 429 (Too Many Requests) is
  retryable — the one 4xx that says "try again later" rather than
  "the request is wrong" — and a 429 or 503 response carrying a
  `Retry-After` header is waited out for the header's delay, in
  either of its RFC 9110 §13.1.2 forms (delay-seconds, or an
  HTTP-date measured against the store's injected `now` clock),
  capped at the new `fetchMaxRetryDelayMs` option (default 60,000
  ms, one minute; a finite number >= 0, rejected at construction
  otherwise). A missing, unparseable, or negative `Retry-After`
  falls back to the fixed `fetchBackoffMs` instead of throwing, so
  a broken header never turns a recoverable retry into a hard
  failure. Every other 4xx stays terminal on the first attempt, the
  wait still goes through the injectable `sleepImpl`, `fetchRetries`
  is still the total-attempt cap, and `resolve()` keeps serving the
  old snapshot while a retry is waiting. Eleven new tests in
  `test/jwksRetryAfter.test.ts`, including the 2000 ms sleep on
  `Retry-After: 2`, the HTTP-date delay under an injected clock,
  the cap, the fixed-backoff fallback, the terminal 404, and the
  exhausted-retry snapshot preservation. The README JWKS section
  documents the behaviour.
- `JwksKeyStore` now sends conditional refreshes (backlog #1169):
  after a successful `refresh()` whose response carried an `ETag`,
  the store remembers the validator and sends it as `If-None-Match`
  on the next fetch, so a publisher that supports conditional
  requests can answer `304 Not Modified` instead of re-serving an
  unchanged key set. A 304 is a success, never an error and never
  retried: the body is never read (`json()` is not called), the
  snapshot is kept exactly as it was, and only `lastRefreshedAt`
  advances to the fetch time. A 200 replaces the snapshot as usual
  and updates the remembered `ETag` from its own response; a 200
  without an `ETag` (or with an empty one) clears the remembered
  validator, and `clear()` and both snapshot restores clear it too.
  `JwksFetchImpl` gains an optional second argument
  `{ headers?: Record<string, string> }` carrying the header; with
  no remembered `ETag` no second argument is passed, so legacy
  single-argument implementations keep working untouched. `stats()`
  gains `conditionalRefreshes` and `notModified` (the demo's pinned
  observability and clear-segment stats, and its printed `stats()`
  lines, now show all six counters). A 304 that lands over
  plaintext http is still rejected under `requireHttps`. Fifteen new
  tests in `test/jwksConditionalRefresh.test.ts`, including a 304
  that must not call `json()`, the effective-TTL freeze across a
  304, and the ETag reset on both restore paths. The README JWKS
  section documents the conditional refresh.
- `fromNodeRequest` now accepts HTTP/2 requests from Node's `http2`
  compatibility API (backlog #1168): a request there carries no `host`
  header — only the `:authority` pseudo-header — so the host falls back
  to `:authority` and the scheme to the `:scheme` pseudo-header (an h2c
  socket is never TLS, so without it the scheme would misread as
  `http`); an explicit `{ scheme }` option still wins over `:scheme`,
  and both host sources missing still fails fast with the original
  `cannot rebuild the request URL without a host header` error.
  Pseudo-headers are transport framing, not HTTP fields, so they are
  stripped from the normalized headers map (a covered component never
  resolves against `:method` / `:path` / `:authority` / `:scheme` as a
  header). The README Node http section documents the fallback. Eight
  new tests in `test/nodeHttpHttp2.test.ts`, including a real loopback
  h2c server whose signed `@method` / `@scheme` / `@authority` /
  `@path` request verifies end-to-end.
- The benchmark (`npm run bench`) now also measures
  `exportSignedSnapshotsByLabel` (backlog #1161) — the sealed
  multi-label snapshot path a multi-signature deployment runs to
  persist every label's replay cache at once: one measured op
  seals two fixed-clock caches (merchant and gateway, eight live
  nonces each at pinned `seenAt` values 80 to 10 seconds before
  the export instant, all live under the 3,600-second TTL) into
  HMAC-signed envelopes under one fixed secret, JSON round-trips
  the envelopes, restores both labels, and re-pins the whole pass
  (envelope version 1, 64-hex MAC, snapshot entries exactly the
  hand-pinned lists, eight entries per restored cache, every
  restored nonce still a replay, eight hits and zero misses per
  label). Outside timing the bench pins the fail-closed half
  (a tampered entry nonce or `seenAt` in one label rejects the
  whole batch with the pinned MAC-mismatch message, a wrong
  secret rejects the same way, input envelopes untouched),
  the partitioned namespaces after a good restore, and the
  empty-map round-trip. The README Benchmarks table was
  refreshed from the same run and gains the new row (~13,287
  ops/sec, Node v24.22.1 / AMD EPYC 9D25 shared host).
- The benchmark (`npm run bench`) now also measures
  `JwksKeyStore.clear` + `keyIds` (backlog #1158) — the
  key-retirement path a gateway runs when a key is distrusted or
  rotated out: one measured op lists the three cached kids, clears
  the store, and lists again, over a store holding a fixed
  three-key set (ed25519, P-256 and RSA) fetched from a real
  loopback `http` server. The bench primes one store per op from a
  pool of WARMUP + ITERATIONS stores, since `clear()` is
  destructive and a reused store would time an empty path. Every
  measured pass self-checks the 3-to-0 flip (pre-clear list exactly
  the three pinned kids in document order at size 3, post-clear
  list empty at size 0). Outside timing the bench pins the served
  document's kid set, the pre-clear kid list / size / counters, the
  post-clear emptiness (`size` 0, `keyIds()` empty,
  `lastRefreshedAt` null, `isStale()` true, `resolve` undefined
  for every kid, all four counters zero), and that a `refresh()`
  afterwards re-fetches the same kids from the same endpoint. The
  README Benchmarks table was refreshed from the same run and gains
  the new row (~651,814 ops/sec, Node v24.22.1 / AMD EPYC 9D25
  shared host).
- The benchmark (`npm run bench`) now also measures
  `createVerifiedFetchHandler` (backlog #1150) — the in-process
  fetch receive path an edge / WinterCG webhook receiver runs:
  a fresh `Request` per op from one pre-signed settlement
  POST, body buffering under the default cap, `fromFetchRequest`
  adaptation, ed25519 verification, the 200 branch into the
  business handler, and the `signResponses` response signing the
  demo #1144 shows. No TCP and no loopback: the row prices the
  handler itself, unlike the loopback `createVerifiedHandler`
  rows. Every measured pass self-checks the 200 status, the exact
  settlement body, and the response signature headers present;
  a probe round trip verifies the response signature in-process
  (`verifyResponse`: label `sig1`, the pinned server keyid /
  `ed25519` / nonce / `created`, covered `@status
  content-digest`), a tampered-signature request is answered 401
  with the pinned `SIGNATURE_MISMATCH` code and never reaches
  the business handler, and the handler-call count after the
  timed loop equals 1 + WARMUP + ITERATIONS. The README
  Benchmarks table was refreshed from the same run and gains
  the new row (~3,432 ops/sec, Node v24.22.1 / AMD EPYC 9D25
  shared host).
- The benchmark (`npm run bench`) now also measures
  `ReplayCache.release` (backlog #1149) — the single-nonce
  release path a gateway runs when a verified request's
  downstream write failed and the client retries the same
  request verbatim, which the existing `check` row never
  timed (it measures only the record-and-lookup direction).
  The fixture is a fixed batch of eight nonces under a
  fixed injected clock and a 3,600-second TTL. Every
  measured pass runs the check → release → has combination
  and self-checks the flip — the recording check reports
  first-seen, `release()` reports `true`, and the trailing
  `has()` reports `false` — and the bench pins the end
  state (`size` 0, zero hits, one miss per measured op
  including warmup, zero evictions). The unseen-nonce
  release returning `false`, the sibling untouched with
  `size` down by exactly one, the released nonce
  re-recording as first-seen, and the TTL-boundary expiry
  refusal are asserted outside timing. The README
  Benchmarks table was refreshed from the same run and
  gains the new row.
- `verifiedFetch` binary response bodies (backlog #1141):
  `VerifiedFetchOptions.responseBody?: "text" | "bytes"` (default
  `"text"`, backward compatible). In `"bytes"` mode the verified
  response body is returned as the raw `Buffer`, byte-for-byte with
  no UTF-8 decode — a signed binary receipt (a PDF statement, a
  protobuf settlement credential) no longer comes back mangled by
  lossy decoding. The content-digest verification runs over the
  exact raw bytes in both modes, so the option only changes what
  the caller receives, never what is verified; `maxBodyBytes` is
  enforced on the raw byte count in both modes. The returned body
  type is pinned to the mode by overloads (`"bytes"` returns
  `Buffer`, anything else `string`), and an illegal `responseBody`
  value throws a configuration error before any network happens.
  `test/verifiedFetchBinaryBody.test.ts` gains 9 tests (full
  0x00–0xFF round-trip, tampered body rejected with
  `BODY_DIGEST_MISMATCH`, default and explicit text mode unchanged,
  Buffer request body plus binary response, byte cap in bytes mode,
  empty binary body, illegal mode fail-fast with zero fetch calls,
  multi-label mode returning the raw `Buffer`); test count moves
  2195 → 2204.
- CLI demo gains a `ReplayCache.release` segment (backlog #1143):
  the demo now shows the single-nonce release #1138 added — a fresh
  cache records one pinned nonce, `has()` reports it tracked,
  `release()` forgets exactly that nonce, `has()` reports it gone,
  and the same nonce checks in as first-seen again, with `stats()`
  showing the size drop by one and the counters untouched; releasing
  a never-seen nonce returns `false` with the stats unchanged, and
  an illegal nonce (empty string, or a non-string) is rejected with
  a configuration error. Every outcome is asserted outside the
  printed lines against hand-pinned `DEMO_REPLAY_RELEASE_*`
  expectations, `DemoResult` gains the release fields, and the
  README demo narrative describes the segment. `test/demo.test.ts`
  gains 2 tests (segment outcomes + cross-check against a directly
  driven cache and through `verifyRequest`, printed-lines slice +
  determinism); test count moves 2204 → 2206.
- CLI demo gains a `createVerifiedFetchHandler` segment (backlog
  #1144): the demo now shows the fetch twin of the
  `createVerifiedHandler` segment #1047 added — no server and no
  network, the handler is called in-process with standard fetch
  `Request` objects (the same build-a-`Request`-from-a-signed-request
  shape the `verifiedFetch` tests use). A signed request reaches
  the business handler (200) and the response comes back signed
  under `signResponses` (verified in-process with `verifyResponse`
  against the segment key); a request with one base64 character of
  its signature flipped is answered 401 with
  `SIGNATURE_MISMATCH` before the business handler runs; and an
  unsigned request whose 108-byte body exceeds the segment's
  64-byte `maxBodyBytes` is answered 413 with `BODY_TOO_LARGE`
  before any verification runs. Every outcome is asserted outside
  the printed lines against hand-pinned
  `DEMO_VERIFIED_FETCH_HANDLER_*` expectations (body sizes 29 and
  108 bytes measured, not guessed), `DemoResult` gains the segment
  fields, and the README demo narrative describes the segment.
  `test/demo.test.ts` gains 2 tests (segment outcomes + cross-check
  against a directly driven handler, printed-lines slice +
  determinism); test count moves 2206 → 2208.
- `ReplayCache.release(nonce, now?)` (backlog #1138): a single-nonce
  release for the replay cache — the missing half of the "verified
  but never executed" retry story. When a verified request's
  downstream processing fails (e.g. the business write to the
  database fails after the signature verified) and the caller wants
  the client to retry the *same* request verbatim, `release()` forgets
  exactly that nonce: it returns `true` when the nonce was seen within
  the TTL and is now forgotten, `false` when it was unseen or already
  expired (in which case nothing changes — the expired entry is left
  for the next recording `check()` to reclaim, exactly as a `has()`
  probe leaves it). After a release `has()` reports `false` and a
  later `check()` records the nonce as first-seen; `stats().size`
  drops by one while hits/misses/evictions are untouched (a release
  is neither a hit, a miss, nor an eviction); sibling nonces keep
  their LRU recency; and a later `exportSnapshot()` no longer
  contains the released nonce. The TTL boundary matches `check()` (a
  nonce seen exactly `ttlSec` ago counts as expired and is not
  released), an explicit `now` (unix seconds) is accepted like
  `check()`/`has()`, and an empty or non-string nonce throws a
  configuration error, the same caliber as `has()`. The JSDoc states
  the safety boundary explicitly: release reopens the replay window
  for exactly that nonce, so only release a nonce whose request was
  *never executed* — releasing one after its request ran lets the
  same signed request run twice — and the library never releases
  anything on its own. `test/replayCacheRelease.test.ts` gains 11
  tests (release true + has false, unseen release false + no state
  change, post-release check first-seen, expired release false at
  the TTL boundary via injected and explicit clocks, counters
  untouched except size, no sibling LRU refresh, snapshot excludes
  the released nonce, invalid-nonce throws, release after clear
  false, re-record after release leaves siblings intact), and the
  test count moves 2184 → 2195.
- `createVerifiedFetchHandler(verifyOpts, handler, opts?)` (backlog
  #1136): the fetch-API twin of `createVerifiedHandler` — the same
  buffer→adapt→verify→401 loop for WinterCG / edge runtimes, returning
  `(req: Request) => Promise<Response>`. It streams the request body
  through the reader up to `maxBodyBytes` (default
  `DEFAULT_MAX_BODY_BYTES`, 1 MiB; past the cap it cancels the reader
  and answers 413 before any verification runs, so the key resolver is
  never called), adapts it with `fromFetchRequest`, and verifies it
  with `verifyRequest` (or `verifyAllLabels` when opt-in, every label
  must pass, an unsigned request is a 401 `MISSING_SIGNATURE_INPUT`).
  A verification failure is answered 401 with exactly `{ error, code }`
  and the business handler is never called; a request that cannot be
  adapted is answered 400 `MALFORMED_REQUEST`. Opt-in `signResponse` /
  `signResponses` sign the handler's `Response` bound to the request it
  just verified (same options and creation-time dry-run validation as
  the Node handler, with `createVerifiedFetchHandler:`-prefixed error
  messages); a signing failure, or a business handler that throws, is
  answered 500 `INTERNAL_ERROR` with nothing unsigned returned. Honest
  limits (README + SECURITY.md): TLS is still the caller's job, the
  body is held in memory up to the cap, a fetch `Request` carries no
  trailers so a covered `;tr` component cannot verify through this
  handler, and the request body stream is consumed by verification.
  `test/nodeHttpVerifiedFetchHandler.test.ts` gains 18 tests (signed
  POST pass with `VerifyResult`, unsigned/tampered/wrong-key/expired
  401s, 401 body shape, over-cap 413 with zero resolver calls,
  exactly-at-cap pass, creation-time `maxBodyBytes`/`verifyOpts`/
  mutual-exclusion/`requiredLabels` validation, single- and dual-label
  response signing verified via `verifyResponse` /
  `verifyAllResponseLabels`, multi-label verification with an aggregate
  result, stripped co-signature 401, handler-throw 500, malformed 400,
  consumed-body pin), and the test count moves 2166 → 2184.
- CLI demo fetch-request segment (backlog #1131): the demo now covers
  the fetch-API inbound direction — the same signed payment request
  (`DEMO_BODY`, `@method`/`@authority`/`@path`/`content-digest`/
  `content-type` covered) is sent with the global `fetch()` to a
  real loopback server, which rebuilds a standard fetch `Request`
  from the wire message, adapts it with `fromFetchRequest(req, body)`
  and verifies it with `verifyRequest` (label/keyid/alg/nonce
  pinned). A one-byte body tamper (amount `100` -> `101`) through
  the same adapted path is rejected with `BODY_DIGEST_MISMATCH`, and
  the same message rebuilt under a different authority is rejected
  with `SIGNATURE_MISMATCH` (the covered `@authority` binds the
  exact URL). `DemoResult` gains `fetchRequestRequest`,
  `fetchRequestVerification` and `fetchRequestTamperedVerification`;
  `test/demo.test.ts` gains 4 tests (segment assertions, printed
  lines, byte-identical output across runs, authority binding with
  a re-sign round-trip), and the test count moves 2162 → 2166.
- `ReplayCache.has(nonce, now?)` (backlog #1128): a read-only probe
  for the replay cache — reports whether the nonce was already seen
  within the TTL without recording anything. An unseen nonce stays
  unseen (a later `check()` still sees it as first-seen), a seen
  nonce's LRU recency is not refreshed, expired entries report as
  unseen without triggering reclamation, and the `stats()` counters
  are untouched. The TTL boundary matches `check()` (a nonce seen
  exactly `ttlSec` ago counts as expired). An empty or non-string
  nonce throws a configuration error, the same caliber as `check()`.
  `test/replayCacheHas.test.ts` gains 10 tests (seen/unseen,
  probe-does-not-record, TTL boundary via injected and explicit
  clocks, stats untouched, invalid-nonce throws, clear resets,
  no LRU refresh, expired probe triggers no reclamation, size
  unchanged), and the test count moves 2152 → 2162.
- `fromFetchRequest(req, body)` (backlog #1125): the inbound fetch-API
  twin of `fromNodeRequest` — normalizes a fetch-style server's
  `Request` (undici / WinterCG / edge runtime) into a `RequestLike`
  (`FetchRequestLike`: method/url/headers, headers as a `Headers`
  instance or an entries iterable), so `verifyRequest` plugs straight
  into verifying signed requests where there is no
  `IncomingMessage`. The absolute `Request.url` passes through
  verbatim (port included, so a covered `@authority` binds exactly
  what the signer signed); an origin-form path is rebuilt as
  `http://<host><path>` from the `host` header, the `fromNodeRequest`
  convention. Fail-fast on a missing method/url, on an absolute URL
  with no host (checked against the raw string, because WHATWG URL
  parsing would silently promote the first path segment of
  `https:///v1/charge` to host `v1`), on an unparseable absolute URL,
  and on an origin-form path with no `host` header. Headers normalize
  with the same conventions as `fromNodeRequest` (lowercased names,
  multi-value fields joined with `", "`); the body is read by the
  caller and passed in as `string | Buffer | Uint8Array` (a
  `Uint8Array` is copied into a `Buffer`, `req.body` is never
  consumed), and the result never gains a `trailers` field.
  `test/nodeHttpFetchRequest.test.ts` gains 13 tests (real `Request`
  sign → adapt → verify round-trip, minimal-double round-trip,
  multi-value normalization parity with a covered header, host:port
  preservation, missing method/url/host and unparseable-URL throws,
  origin-form rebuild + verify, string/Buffer passthrough and
  `Uint8Array` copy, `Headers`-instance vs entries-array parity,
  `req.body` never consumed), and the test count moves 2139 → 2152.
- Benchmark gains a multi-label `verifiedFetch` end-to-end row
  (backlog #1122): the same loopback settlement response, now
  dual-signed (merchant ed25519 via `signResponse`, gateway
  hmac-sha256 via `addResponseSignature`), is verified in a single
  `verifiedFetch` call with `verify.verifyAllLabels`
  (`requiredLabels: ["merchant", "gateway"]`, per-label keys) — one
  full sign → fetch → dual-verify round trip per measured op, with
  both labels' identities (label / keyid / alg / nonce /
  `@status content-digest`) self-checked on every pass, and a
  tampered-body delivery pinned outside timing to fail with
  `BODY_DIGEST_MISMATCH`. In the 2026-11-14 run it measured ~648.9
  ops/sec (1541.12 µs/op) against ~766.9 ops/sec (1303.87 µs/op)
  for the single-label row. The Benchmarks table is refreshed with
  the same run (123 rows, Node v24.22.1 on linux/x64, AMD EPYC
  9D25); the test count is unchanged at 2139 (bench-only change).
- `CreateVerifiedHandlerOptions.signResponses` (backlog #1121):
  multi-label response signing — the signing twin of the
  `verifyAllLabels` verify mode. One entry per label, in wire
  order: the first is signed with `signResponse`, each later entry
  appended with `addResponseSignature`, every entry bound to the
  just-verified request (covered `;req` components resolve against
  it). Mutually exclusive with `signResponse` (both set throws at
  creation); an empty array throws, and a repeated label (an
  omitted label counts as `"sig1"`) throws at creation too. Each
  entry is validated at creation by the same dry-run sign as
  `signResponse`, and a failure in any label at request time is
  answered 500 `INTERNAL_ERROR` with nothing on the wire —
  including labels that signed fine. `test/
  nodeHttpVerifiedHandlerSignResponses.test.ts` gains 11 tests
  (loopback dual-label re-sign verified via
  `verifyAllResponseLabels`, per-label `;req` independence,
  single-label regression, 401 never re-signed, second-label
  failure → 500 with no bytes, mutual-exclusion / empty-array /
  duplicate-label / invalid-entry creation throws, tampered body
  fails both labels, wrong key fails only its label), and the test
  count moves 2128 → 2139.
- Demo gains a multi-label `verifiedFetch` segment (backlog #1119):
  the same loopback settlement response, now dual-signed (merchant
  ed25519 via `signResponse`, gateway hmac-sha256 via
  `addResponseSignature`), is verified in a single `verifiedFetch`
  call with `verify.verifyAllLabels` (`requiredLabels: ["merchant",
  "gateway"]`, per-label keys) — the client twin of the
  `addResponseSignature` segment, so both co-signatures are checked
  in the one call that signs the request and fetches the response.
  `DemoResult` gains `verifiedFetchMultiLabelStatus` /
  `verifiedFetchMultiLabelBody` /
  `verifiedFetchMultiLabelVerification` (the aggregate: `ok`, empty
  `label`, per-label results in `perLabelResults`) /
  `verifiedFetchMultiLabelVerifications` (wire order: merchant,
  gateway). `test/demo.test.ts` gains 3 tests (per-label field
  assertions, printed lines and placement between the single-label
  verified-fetch and allowed-algs segments, byte-identical output
  across runs), and the test count moves 2125 → 2128.
- `SignOptions.expiresInSec` (backlog #1117): relative expiry — the wire
  `expires` is exactly `created + expiresInSec` (explicit `created`, or
  the defaulted now), so "valid for five minutes" is `expiresInSec: 300`
  instead of a hand-computed `now + 300`. Must be a positive integer and
  is mutually exclusive with `expires` (both set is a configuration
  error). The wire value stays the absolute `expires` parameter, so
  verifiers need no change; `signResponse`, `addSignature`, and
  `addResponseSignature` inherit it through delegation.
- `verifiedFetch` supports `AbortSignal` (backlog #1112):
  `VerifiedFetchInit` gains `signal?: AbortSignal`, forwarded to the
  fetch implementation — the default global `fetch` and any injected
  `fetchImpl` receive it (`VerifiedFetchFn`'s init gains the same
  field). A signal already aborted throws `verifiedFetch: request
  aborted` before any network happens (the `verifiedFetch` wording
  of the `webhook delivery aborted` shape `deliverSettlementWebhook`
  uses, #112); an abort while the fetch is in flight passes the
  fetch's own abort error through untouched, never wrapped as a
  verification failure; an abort while the response body streams
  cancels the reader and throws the signal's abort reason — a
  cancelled read resolving `done: true` cannot let a partial body
  through to verification. A non-`AbortSignal` value is a
  configuration error, thrown before any network happens.
  `test/verifiedFetchAbortSignal.test.ts` gains 10 tests (pre-abort
  fail-fast with zero fetch calls, in single- and multi-label mode;
  illegal signal values; non-aborted signal round-trip over an
  injected `fetchImpl`, which receives the exact signal object;
  in-flight abort of a hung `fetchImpl`; body-stream abort cancelling
  the reader; abort winning over a bad signature so verification
  never runs on a partial body; default-fetch pass-through against a
  hung loopback server, and a normal default-fetch round-trip with a
  live signal), and the test count moves 2102 → 2112.

- Benchmark gains a `verifiedFetch` end-to-end row (backlog #1107):
  one `verifiedFetch` call per op over a loopback server (a POST
  with a JSON settlement instruction, signed with a fixed client
  ed25519 key; the gateway re-signs the same settlement response
  with its own ed25519 key, `now` pinned to the signature's
  `created` + 60s) prices the whole client round trip — request
  signing + fetch + response verification. Every measured pass
  pins the 200 status, the exact settlement body, and the
  verification identity (label `sig1`, pinned gateway keyid /
  `ed25519` / nonce, covered `@status content-digest`); a delivery
  whose body was flipped after signing is pinned outside timing to
  throw `VerifyError` with `BODY_DIGEST_MISMATCH`. Real run
  (2026-11-13, Node v24.22.1, linux/x64, AMD EPYC 9D25):
  `verifiedFetch (signed POST, loopback)` ~470.5 ops/sec
  (2125.49 µs/op); the Benchmarks table is refreshed from the same
  run (121 → 122 rows). Numbers are machine-local, not guarantees.

- CLI demo gains a `verifiedFetch` segment (backlog #1106): the
  loopback settlement response is now also exercised through the
  client one-call helper — one `verifiedFetch` call per
  round-trip (a GET with no body, a POST with a JSON settlement
  instruction) signs the request, fetches it, and verifies the
  signed response, so no step can be skipped; each response
  verifies under the pinned gateway keyid with its own nonce
  (`demo-verified-fetch-get-nonce-1` / `demo-verified-fetch-post-nonce-1`),
  and the fixture also asserts each request arrived signed and
  the POST carried a `content-digest` header. `DemoResult`
  gains `verifiedFetchGetStatus` / `verifiedFetchGetBody` /
  `verifiedFetchGetVerification` and the POST counterparts.
  `test/demo.test.ts` gains 3 tests (GET + POST round-trip
  fields with label/keyid/alg/nonce pinned, the printed lines
  between the fetch-adapter and allowed-algs segments, and
  byte-identical output across runs), and the test count moves
  2099 → 2102.

- `verifiedFetch` verifies multi-label responses (backlog #1105):
  `verify.verifyAllLabels` (exactly the `VerifyAllResponseOptions`
  the response API takes, minus `request`, which the helper still
  anchors to the request it just signed) verifies every signature
  on the response with `verifyAllResponseLabels` in the same one
  call — the merchant-ed25519 / gateway-hmac settlement flow,
  mirroring the `createVerifiedHandler` multi-label mode (#1090).
  Fail-closed: every label must pass; the first failing label's
  code / reason / label is thrown as the `VerifyError`, with the
  full per-label array attached to the error as `verifyResults`
  (`VerifyError` gains the optional `verifyResults` field) and to
  a successful result as `verifyResults`, with `verifyResult` as
  the aggregate (`ok: true`, empty `label`, `perLabelResults`,
  exactly as `createVerifiedHandler` reports it). An unsigned
  response throws `MISSING_SIGNATURE_INPUT`, never passes
  vacuously; `requiredLabels` names the labels that must be
  present (a stripped co-signature is a synthetic
  `MISSING_REQUIRED_LABEL` failure). Illegal label policies —
  empty / duplicate / non-string `requiredLabels`, no key source,
  or a verification option left on the outer `verify` object —
  throw before any network happens, via a pre-flight dry run over
  a synthetic signed response mirroring the handler's. Without
  `verifyAllLabels`, the single-label behavior is unchanged.
  `test/verifiedFetchMultiLabel.test.ts` gains 11 tests
  (loopback dual-sign round-trip, one bad label failing the whole
  call with the other label's result visible on the error, missing
  required label, unsigned response, single-label default
  unchanged, four fail-fast policy cases, `;req` binding success
  and mismatch), and the test count moves 2088 → 2099.

- Optional `expiresAt` expiry on both signed snapshot envelopes
  (backlog #1104), mirroring the dataquest (#1076) and escrow
  (#1103) envelopes: `ReplayCacheSignedSnapshotEnvelope` and
  `JwksSignedSnapshotEnvelope` gain an optional `expiresAt`
  (canonical ISO-8601 UTC string), set via
  `exportSignedSnapshot(secret, { expiresAt })` or
  `{ maxAgeMs, now }` (`ReplayCacheSignedSnapshotExportOptions` /
  `JwksSignedSnapshotExportOptions`; `expiresAt` and `maxAgeMs` are
  mutually exclusive, `now` without `maxAgeMs` is a configuration
  error). The timestamp sits inside the MAC coverage (MAC over
  `{ expiresAt, snapshot }` when present, over the snapshot alone
  otherwise, so pre-expiry envelopes still verify byte-identically),
  and restore rejects an expired envelope after the MAC verifies and
  before any snapshot parsing (`now > expiresAt` is expired,
  restoring at exactly `expiresAt` still succeeds; a non-canonical
  `expiresAt` fails the envelope before the MAC is computed). The
  restore clock is injectable — `ReplayCache` reuses the
  `ReplayCacheOptions.now` seconds clock, `JwksKeyStore` takes an
  optional `JwksSignedSnapshotRestoreOptions.now` (default the
  store's own clock) — and a failed restore leaves the current
  snapshot untouched; the per-label by-label restore stays atomic,
  so one expired label rejects the whole batch.
  `test/signedSnapshotExpiry.test.ts` gains 14 tests (both families:
  legacy no-expiry restore, future-expiry round-trip, inclusive
  boundary, tampered `expiresAt` → MAC mismatch, illegal `expiresAt`
  and option misuse at export, `maxAgeMs` resolution, expiry-before-
  parsing with a MAC-valid malformed snapshot, by-label atomic
  rejection with the valid label unaffected, JWKS store untouched on
  expired restore), and the test count moves 2074 → 2088.
- RFC 3230 `Digest` legacy gateway interop (backlog #1100):
  `digest(body, alg)` emits a `Digest` header value in the same
  `alg=:base64:` rendering as `contentDigest` (sha-256/sha-512 only;
  the `alg` is required so the caller names the algorithm the peer
  expects, and illegal body input or an unsupported algorithm throws).
  On the verify side, a signature covering `digest` now binds the body
  through the Digest value exactly like `content-digest`: a missing
  header, an md5/unknown algorithm, or a value that does not match the
  body fails with `BODY_DIGEST_MISMATCH` (sha-512 preferred when both
  entries are present). An uncovered Digest header is not checked — the
  binding only applies when `digest` is covered — and the classic bare
  `SHA-256=base64` form is not accepted (fail-closed). Content-Digest
  stays the preferred binding; Digest exists only for legacy gateways
  that still send it. `test/digest.test.ts` gains 19 tests (sha-256 /
  sha-512 golden values verbatim, sign→verify round-trips for both
  algorithms, tampered body, signer-emitted wrong digest, post-sign
  header swap → `SIGNATURE_MISMATCH`, dual Digest + Content-Digest
  coverage, covered-but-missing header, md5 and unknown-algorithm
  fail-closed, uncovered-Digest scope, no-body behavior, multi-entry
  sha-512 preference, illegal input). README gains the Digest
  explanation in "What it implements", Limitations, and
  Interoperability, and the test count moves 2055 → 2074.
- `generateHmacSecret(alg?, bytes?)` HMAC secret generator (backlog
  #1099): mints a fresh CSPRNG-drawn `Buffer` at exactly the
  per-algorithm floor by default — 32 bytes for `hmac-sha256`, 64 for
  `hmac-sha512` (RFC 2104 §3) — so webhook/gateway callers no longer
  hand-roll `crypto.randomBytes` and count bytes themselves. An explicit
  `bytes` only ever goes longer: a below-floor length throws with exactly
  the same wording `assertHmacSecretLength` uses on the sign/verify
  side, and non-integer / negative / NaN lengths fail fast. Wrap the
  result with `secretKey()` before passing it to `signRequest` /
  `verifyRequest`.
- `createVerifiedHandler` supports multi-label verification (backlog
  #1090): opt-in `CreateVerifiedHandlerOptions.verifyAllLabels`
  (exactly `VerifyAllOptions` minus `label` — per-label `keys` /
  `keyResolvers` / `candidateKeysByLabel` / `expectedKeyIds` /
  `expectedTags` / `requiredLabels` and the rest work as
  `verifyAllLabels` documents them). When set, the wrapper verifies
  with `verifyAllLabels` instead of `verifyRequest`: every label must
  pass before the business handler runs — with `requiredLabels` set, a
  missing required label is a 401 `MISSING_REQUIRED_LABEL`; without
  it, every label present on the wire must pass, and a request
  carrying no signature at all is a 401 `MISSING_SIGNATURE_INPUT`
  (an empty result set never passes vacuously). A failure is answered
  401 with exactly `{ error: "signature verification failed", code }`,
  where `code` is the first failing label's code, the same body shape
  as the single-label path. The business handler receives an aggregate
  `VerifyResult` (`ok: true`, empty `label`) whose new
  `perLabelResults` field carries each label's own `VerifyResult` in
  wire order, for logging and audit per signer. The first argument
  `verifyOpts` is still required and still validated at creation, but
  is not consulted per request while this option is set. The
  multi-label options are validated at handler-creation time by a dry
  run over a synthetic signed request — an unsigned dry run cannot
  reach the per-label map checks, because `verifyAllLabels` returns
  early for a request with no `signature-input` header — so a bad
  per-label key, resolver, candidate list, or pin throws
  `createVerifiedHandler: invalid verifyAllLabels: …` when the handler
  is built, never on the first live request; an empty
  `requiredLabels` array is rejected the same way (omit the field to
  require every label on the wire). `test/
  nodeHttpVerifiedHandlerMultiLabel.test.ts` gains 12 tests (loopback
  dual-signed round-trip with per-label results, tampered gateway
  signature → 401, tampered body → 401 `BODY_DIGEST_MISMATCH`,
  missing required label → 401, unsigned request → 401 with and
  without `requiredLabels`, `requiredLabels` subset pass, per-label
  keyid pin mismatch → 401, wrong-key merchant signature → 401,
  four creation-time configuration errors, single-label regression,
  and 401 answers never signed while 200 answers are). README gains
  a multi-label handler section; SECURITY.md gains the honest limits
  (multi-signature is not key distribution, two labels are not proof
  of two signers, a label left out of `requiredLabels` is never
  checked).

- Client one-call `verifiedFetch(input, init?, opts)` (backlog #1087):
  signs the request (`opts.sign`, the `signRequest` options), fetches
  it (`opts.fetchImpl`, defaulting to the global `fetch`), reads the
  response body under `opts.maxBodyBytes` (default
  `DEFAULT_MAX_BODY_BYTES`, 1 MiB, the same value as
  `createVerifiedHandler` — the stream reader is cancelled as soon as
  the cap is passed, so an unbounded body cannot be buffered; the
  `arrayBuffer()` fallback for doubles without a stream reads fully
  and then enforces the cap), adapts it with `fromFetchResponse`, and
  verifies it with `verifyResponse` — returning `{ response, body,
  verifyResult }` and throwing `VerifyError` on a failed verification
  (the response API itself still returns wire failures; this helper
  is the caller's explicit opt-in to the throwing entry point). The
  response is anchored to the request just signed, so a peer covering
  a `;req` component binds its signature to that request; a
  caller-supplied `verify.request` is a configuration error. Invalid
  sign/verify configuration (including a verifier with no key source,
  and key+resolver together) throws before any network happens, via
  the `signRequest` call and a pre-flight dry-run verification over a
  synthetic unsigned response. A non-2xx response is still verified
  and returned, never rejected on status alone; fetch-layer errors
  pass through untouched. The body is returned as a UTF-8 string —
  binary bodies are out of scope. `test/verifiedFetch.test.ts` gains
  14 tests (loopback POST/GET round-trips with label/keyid/alg/
  covered-components pinned, `;req` binding, tampered body →
  `BODY_DIGEST_MISMATCH`, wrong key → `SIGNATURE_MISMATCH`, unsigned
  response → `MISSING_SIGNATURE_INPUT`, non-2xx returned verified,
  oversized body rejected over both the stream and the `arrayBuffer()`
  fallback, zero-network injected-`fetchImpl` round-trip, and four
  fail-fast configuration errors with zero fetch calls); a mutation
  run with the `VerifyError` throw disabled turns the three
  failure-mode tests red, and one with the cap checks disabled turns
  the `arrayBuffer()` cap test red and hangs the stream cap test on
  its never-ending stream (the cap is the only bound). README gains
  a client section and a "What it implements" entry; SECURITY.md
  gains the honest limits (no TLS replacement, binary bodies out of
  scope, cap rejects rather than truncates).

- `createVerifiedHandler` validates `verifyOpts` at creation time
  (backlog #1077): after the `maxBodyBytes` check, a dry-run
  `verifyRequest` over a synthetic unsigned request exercises every
  configuration check the verifier runs (key selection, candidate
  lists, freshness windows, header limits, required components,
  allowed algorithms, Structured Field types, clock options), and a
  verifier with no key source at all is rejected explicitly (the
  unsigned dry run cannot reach the check `verifyRequest` only throws
  after a signature header parses). A misconfiguration throws
  `createVerifiedHandler: invalid verifyOpts: …` when the handler is
  built, never as a 500 `INTERNAL_ERROR` on the first live request;
  the per-request 500 remains only as defense-in-depth (e.g. if the
  caller mutates the `verifyOpts` object after creation). The dry run
  has no side effects: it never calls the key resolver and never
  fetches. `test/verifiedHandlerVerifyOptions.test.ts` gains 20 tests
  (17 creation-time rejections, a counting-resolver zero-calls-at-
  creation test, a JWKS no-fetch test, and a 200/401/401 loopback
  behavior test); a mutation run with the validation disabled turns
  17 of the 20 red. Per-label maps are out of scope by construction:
  they belong to `VerifyAllOptions`, which this handler never calls.

- CLI demo signing-side guard rejection segment (backlog #1070):
  the demo closes with the sign-side twin of its verify-side
  rejections — the same fixed payment request is signed three
  ways that must all be refused (`alg: "none"`, a 257-character
  tag, 65 covered components), each refusal printed with the
  guard's exact message and asserted outside the printed lines
  against hand-pinned `DEMO_SIGN_GUARD_ERRORS`, the input
  request's headers shown byte-identical after the refusals, and
  the same request signed the legal way with ed25519 printed
  verifying. `DemoResult` gains `signGuardRejections`,
  `signGuardRequestHeadersUnchanged`, `signGuardControlSigned`
  and `signGuardControlVerification`. `test/demo.test.ts` gains
  two tests (segment values + cross-check against `signRequest`
  called directly, byte-exact closing lines + determinism), and
  the verified-handler test's "closes the demo" assertion now
  points at the guard segment. Two guard short-circuit
  mutations (unknown-alg check, tag cap) were verified to turn
  the new demo tests red.

- CLI demo `createVerifiedHandler` end-to-end segment (backlog
  #1047): the demo closes with a real loopback `http` server running
  `createVerifiedHandler` — a `signRequest`-signed POST reaches the
  business handler (200), a POST with one base64 character of its
  signature flipped is answered 401 with `SIGNATURE_MISMATCH`, and
  an unsigned POST is answered 401 with `MISSING_SIGNATURE_INPUT`,
  both 401s before the business handler ever runs. Only the
  statuses and failure codes are printed, never signature bytes or
  the port, so the segment is byte-identical between runs.
  `DemoResult` gains the five verdict fields and the README demo
  prose gains a paragraph for the segment.

- End-to-end `createVerifiedHandler` benchmark rows (backlog #1027):
  `benchmarkCreateVerifiedHandler` and
  `benchmarkCreateVerifiedHandlerUnsigned` over a loopback `http`
  server (one ed25519 key, `maxBodyBytes` default, `now` pinned to
  the signature's `created` + 60s, request signed once outside
  timing). Each measured op is one full HTTP round trip: the signed
  row sends a pre-signed POST and pins the 200 status plus exactly
  one business-handler call per delivery (1 + 200 warmup + 3000
  timed), the unsigned row sends the same body with no signature
  headers and pins 401 with the handler never called. In this run
  the signed row measured ~1,441 ops/sec (693.79 µs/op) and the
  unsigned row ~3,350 ops/sec (298.53 µs/op) — the unsigned path is
  about 2.3× faster because it rejects before any cryptography,
  while the signed path pays a fresh TCP connection plus the full
  verify. README Benchmarks table refreshed from the same run
  (Node v24.22.1, shared host) and a prose paragraph added for the
  new rows.

- Private-key JWK exporters (backlog #1026): `exportPrivateKeyJwk`
  (ed25519), `exportPrivateKeyJwkP256` / `P384` / `P521`, and
  `exportPrivateKeyJwkRsa` — one exporter per key family, each returning
  exactly the shape `importPrivateKeyJwk` accepts (`{ kty, crv, x, y, d }`
  for EC, `{ kty, n, e, d, p, q, dp, dq, qi }` for RSA, no extra
  members), so generate → export → wire round-trip → import → sign
  closes without a PEM detour. Fail-closed in reverse: a public key, a
  symmetric secret, a wrong-curve key, or an RSA key below the 2048-bit
  floor is refused at export, and the original `KeyObject` keeps working
  after export. `test/exportPrivateKeyJwk.test.ts` gains 13 tests (five
  family round-trips with `x`/`d` byte-identical to node:crypto's own
  export, RSA serving both `rsa-pss-sha512` and `rsa-v1_5-sha256`,
  byte-identical re-export after import, deterministic double export,
  public-key / curve-mismatch / cross-family / `oct` refusals, 1024-bit
  RSA refused at export, original key still signs). A dropped-floor
  mutation was verified to turn exactly the weak-RSA test red. Private
  JWKs are secret material by design: trusted migration / backup only,
  never logged, never published (`buildJwksDocument` still refuses
  private keys).

- Opt-in response signing for the verified handler (backlog #1025):
  `CreateVerifiedHandlerOptions.signResponse` (a
  `VerifiedHandlerSignResponseOptions` — exactly the `signResponse`
  options, minus `request`) makes `createVerifiedHandler` sign the
  business handler's response before sending it, with the request it
  just verified attached as `request`, so a covered `;req` component
  (e.g. `@method;req`) binds the signature to that request. The
  wrapper buffers the response in full (`writeHead` / `write` /
  `flushHeaders` held, not sent) and flushes the signed headers and
  body in one go on `end`; a signing failure at request time is
  answered 500 `INTERNAL_ERROR` with nothing unsigned on the wire,
  and the wrapper's own 400/401/413/500 rejections are never signed.
  The options are validated at handler-creation time by a dry-run
  sign (bad key shape, alg, or label throws when the handler is
  built), forgiving only a covered header the handler sets per
  response. `test/nodeHttpVerifiedHandlerSignResponse.test.ts` gains
  14 tests (loopback `http.createServer`): signed response verifies
  via `verifyResponse` with label/keyid/alg pinned, `;req` binding
  fails verification against a different method or path, no
  `signResponse` means no signature headers, 401/413 rejections
  carry no signature, creation-time throws for a public key, a
  non-KeyObject key, an unknown alg, a swapped RSA/ed25519 pair and
  illegal labels, custom label and `coveredComponents` take effect,
  hmac-sha256 round-trip, `write()`-streamed handler still signed, a
  covered header the handler never sets answers 500, tampered body
  and wrong key fail verification. A dropped-`request` mutation was
  verified to turn exactly the `;req` test red.

- CLI demo JWKS publishing segment (backlog #1023): `src/demo.ts`
  gains the publish half of the JWKS loop the demo previously only
  showed from the consumption side — a new `fetchJwksPublishedDocument`
  helper generates an ed25519 pair and a P-256 pair, assembles their
  public halves with `buildJwksDocument`, serves the document from a
  real loopback `http` server at `/.well-known/jwks.json`, and a plain
  `JwksKeyStore` fetches it once and resolves both kids; one request
  signed with each private key verifies through the store's resolver.
  The segment runs before the JWKS resolution segment, asserts the
  document shape (two keys, pinned kids in order, no private
  material), the fetch count, the store size and both verified
  identities, and prints only kids, key types and outcomes — never
  key material — so its lines are byte-identical between runs.
  `test/demo.test.ts` gains two tests (structure + printed lines,
  ordering and double-run determinism).

- Benchmark row for the single-call `verifyAllResponseLabels`
  dual-label response path (backlog #1022): `bench/bench.ts` gains
  `benchmarkVerifyAllResponseLabels`, reusing the
  `benchmarkAddResponseSignature` dual-signed fixture — the merchant
  signs the settlement response with `signResponse` (ed25519) and
  the gateway appends its hmac-sha256 label with
  `addResponseSignature`, both with `created` pinned — and every
  measured pass verifies both labels in one `verifyAllResponseLabels`
  call, pinning each label's alg / keyid / covered components in wire
  order; a flipped gateway-signature byte is pinned outside timing to
  fail exactly the gateway label with `SIGNATURE_MISMATCH` while the
  merchant label still verifies. The new row measured ~5,063 ops/sec
  (197.51 µs/op) in this run, slightly faster than the two-call
  `addResponseSignature + verifyResponse` row (~4,872 ops/sec), as
  expected for a single call that parses the `signature-input` header
  once instead of once per label. The README Benchmarks table was
  refreshed from the same run (Node v24.22.1, shared host).

- Node `http` signature-verifying handler `createVerifiedHandler`
  (backlog #1016): a standard `http.RequestListener` that closes the
  loop the adapters left open — it streams the request body into
  memory (default cap 1 MiB, `DEFAULT_MAX_BODY_BYTES`, configurable
  via `CreateVerifiedHandlerOptions.maxBodyBytes`), adapts it with
  `fromNodeRequest`, verifies it with the `VerifyOptions` given at
  creation, and only then calls `handler(req, res, result)` with the
  raw Node pair and the `VerifyResult` (`result.ok` is always true
  there). A verification failure is answered 401 with exactly
  `{ error: "signature verification failed", code }` — the
  `VerifyResult.code`, no `reason`, no stack, no key material — and
  the business handler is never called; a body past the cap is
  answered 413 `{ error: "request body too large", code:
  "BODY_TOO_LARGE" }` before any verification runs (the key resolver
  is never called) and the socket is closed once the 413 is flushed.
  A request that cannot be adapted gets 400 `MALFORMED_REQUEST`, a
  misconfigured `verifyOpts` gets 500 `INTERNAL_ERROR`, and a stream
  error mid-body gets 500 `BODY_READ_FAILED` — all without verifying.
  A non-positive or non-integer `maxBodyBytes` throws a configuration
  `Error` at creation time; a body exactly at the cap still verifies.
  New types `VerifiedRequestHandler` and
  `CreateVerifiedHandlerOptions` are exported. 10 new tests in
  `test/nodeHttpVerifiedHandler.test.ts` (loopback `http.createServer`
  end-to-end).
- JWKS publishing via `buildJwksDocument` (backlog #1015): the
  publishing half of `JwksKeyStore`'s consuming half — it assembles
  a `{ keys: [...] }` JWKS document from public keys plus their
  `kid`s (ed25519 / P-256 / P-384 / P-521 / RSA, reusing the
  `exportPublicKeyJwk*` helpers), so a signer serving
  `/.well-known/jwks.json` never hand-assembles the document and
  mistypes a `kty`/`crv` or forgets a `kid`. Fail-fast at build
  time: `kid` must be a non-empty string and unique across the
  document, a symmetric secret key is refused (a JWKS publishes
  public keys only), and so is a private key (pass the public
  half); unsupported key shapes throw a configuration error. The
  document never carries private material (no `"d"` member). New
  types `JwksDocument`, `JwksDocumentEntry` and `JwksDocumentKey`
  are exported. 14 new tests in `test/buildJwksDocument.test.ts`.
- `memoizeKeyResolver` cache observability (backlog #1014): the
  returned resolver is now a callable object (still directly usable
  as a `VerifyOptions.keyResolver`) carrying `.stats()` — a detached
  `{ size, hits, misses, evictions }` snapshot in the same shape as
  `ReplayCacheStats` — and `.clear()` (empties the cache and resets
  every counter). `evictions` counts both routes out of the cache:
  expired entries reclaimed on read or while making room, and
  least-recently-used entries evicted from a full cache, so a caller
  can tell whether the cache is absorbing lookups and whether a
  stream of one-off `keyid`s is driving evictions. New types
  `MemoizedKeyResolver` and `MemoizeKeyResolverStats` are exported.
  8 new tests in `test/memoizeKeyResolverStats.test.ts`.
- Opt-in `JwksKeyStore` auto-refresh (backlog #1008):
  `startAutoRefresh(intervalMs, { onError, setIntervalImpl })`
  calls `refreshIfStale()` on a timer, so a long-lived gateway
  verifier picks up key rotation without a hand-written polling
  loop. The timer is `unref()`d (it never holds the process open),
  a failed tick never throws — it goes to `onError` when one is
  given and is silently swallowed otherwise (a throwing `onError`
  is swallowed too) — and the call returns an idempotent `stop()`
  (`clear()` stops the timer as well). Starting a second
  auto-refresh while one runs is a fail-fast configuration error.
  Auto-refresh fetches count in `stats()` exactly like manual
  ones. 13 new tests in `test/jwksAutoRefresh.test.ts`.
- Private-key JWK import demo segment (backlog #1005): the CLI
  demo closes with an `importPrivateKeyJwk` segment — a fixed
  ed25519 private JWK (demo-only) is carried through a JSON wire
  round-trip, read back with `importPrivateKeyJwk`, and the
  imported key completes an ed25519 sign -> verify round-trip
  against the public half derived from it, the asymmetric half of
  JWK key distribution for KMS-exported signing keys. A copy with
  its `d` member stripped is shown rejected at import with the
  pinned missing-member error. Only the JWK's shape is printed,
  never the `d` or `x` bytes. 2 new tests in
  `test/demo.test.ts`.
- Multi-label response verification (backlog #1002):
  `verifyAllResponseLabels(res, opts)` verifies every label on a
  signed response and returns one `VerifyResult` per label in wire
  order — the response-side twin of `verifyAllLabels`, for the
  multi-party settlement flow `addResponseSignature` documents
  (merchant ed25519 signs, gateway hmac appends). `requiredLabels`
  missing from the wire are reported as synthetic
  `MISSING_REQUIRED_LABEL` failures; `@status` still binds the
  status code and `;req` components still resolve against the
  attached triggering request (`request` option); the per-label
  option maps (`keys`, `keyResolvers`, `expectedKeyIds`, …) behave
  exactly as in `verifyAllLabels`, since the implementation
  delegates to it through the `RequestLike` synthesis
  `verifyResponse` uses (now shared as `responseToRequestLike`).
  A request-derived component without `;req`, or a `;req`
  component with no request attached, throws a configuration
  error — checked for every label. 12 new tests in
  `test/verifyAllResponseLabels.test.ts`.
- Cached kid listing for key-rotation audit (backlog #1000):
  `JwksKeyStore.keyIds()` returns the kids of the current snapshot in
  snapshot order as a fresh array (empty before the first refresh and
  after `clear()`; a JWKS document listing the same kid twice lists
  it once, last entry wins) — so a caller can check whether a retired
  kid has left the cache, or a new kid has been fetched, without
  probing `resolve()` kid by kid. 8 new tests in
  `test/jwksKeyIds.test.ts`.
- Single-key JWKS fallback for keyid-less signatures (backlog #996):
  `JwksKeyStore.resolveOnlyKey()` returns the cached key only when
  the snapshot holds exactly one key, and `VerifyOptions.singleKeyFallback`
  (the store instance, opt-in) lets `verifyRequest` try that key for a
  signature carrying no `keyid` — multi-key and empty snapshots never
  fall back, and keyid-carrying signatures resolve exactly as before.
  Fail-fast pairing: `keyResolver` must be that store's `resolve`
  (a non-JWKS resolver, a static `key`, or `candidateKeys` alongside
  the opt-in throws a configuration error); `verifyAllLabels` applies
  the same rule per label. 16 new tests in
  `test/singleKeyFallback.test.ts`, including a mutation check
  (breaking `resolveOnlyKey` fails 6 of them).
- `importPrivateKeyJwk` private JWK import (backlog #989): one
  function dispatching on `kty` imports a private key from a JWK
  object — `OKP` / `Ed25519` (`d` + `x`), `EC` / `P-256` / `P-384` /
  `P-521` (`d` + `x` + `y`), `RSA` with the full CRT set
  (`n` / `e` / `d` / `p` / `q` / `dp` / `dq` / `qi`), and `oct`
  (`k`, same canonical-`k` check and per-`alg` secret floor as
  `importSymmetricKeyJwk`) — so a KMS-exported private JWK no
  longer has to be converted to PEM first. Fail-closed throughout:
  a public JWK (no `"d"`) is refused, `use` must be `"sig"` when
  present, `key_ops` must include `"sign"` when present, and an RSA
  key below the 2048-bit floor is refused at import. 20 new tests
  in `test/importPrivateKeyJwk.test.ts`, including a mutation check
  (flipping the `use` gate makes the key-use test fail).
- `;key` consults the `structuredFieldTypes` registry (backlog
  #985): `resolveComponent`'s `;key` branch now looks the field up
  in the same per-field registry `;sf` uses before parsing it as a
  Dictionary. A field registered as `"dictionary"` behaves exactly
  as before and an unregistered field keeps the Dictionary parse,
  but a field registered as `"list"` or `"item"` fails closed and
  names the registered type — fail-fast on the sign side and with
  `SIGNATURE_BASE_BUILD_FAILED` on the verify side (including
  `verifyRequestOrThrow` and per-label registries in
  `verifyAllLabels`) — instead of silently parsing the value as a
  Dictionary. The `;sf` and `;key` parameters now agree on what
  type a field is. 11 new tests in `test/keyRegistry.test.ts`,
  including a mutation check (disabling the registry gate makes 8
  of the 11 tests fail).
- `JwksKeyStore` follows `Cache-Control: max-age` (backlog #983):
  after a successful `refresh()` the snapshot's effective TTL is
  `min(ttlSec, max-age)` — a publisher declaring `max-age=60` retires
  its keys after 60 seconds instead of the configured 300, while a
  publisher declaring `max-age=3600` is still re-fetched every 300
  seconds (a publisher may shorten the TTL, never lengthen it).
  `store.effectiveTtlSec` exposes the TTL the current snapshot is
  actually fresh for, and `isStale()` / `refreshIfStale()` judge
  staleness against it. A missing or malformed `max-age` leaves
  `ttlSec` in force, a failed refresh never moves the effective TTL,
  a later refresh re-derives it from its own header, and restored
  snapshots (no cache headers in the snapshot format) always use
  `ttlSec`. `Expires` is not consulted — only `max-age`. 11 new tests
  in `test/jwksCacheControl.test.ts`, including a mutation check
  (parser forced to return `null` makes the max-age tests fail).
- CLI demo JWKS body-limit segment (backlog #980): the demo now covers
  the `JwksKeyStore` `maxBodyBytes` cap end to end — a store capped at
  128 bytes with a clock pinned to the demo's fixed instant refreshes a
  healthy one-key document (119 bytes), rejects an oversized two-key
  document (228 bytes, no `Content-Length`) with the pinned
  received-bytes error before parsing, and rejects a response whose
  `Content-Length` claims 999999 bytes before reading the body at all
  (the fake fetch counts `text()` calls to prove it). After both
  failures the snapshot still holds the one scripted key, `resolve()`
  still returns it, `lastRefreshedAt` still reads the healthy refresh
  instant, and a request signed with the scripted key still verifies
  through the store's resolver. New `DemoResult` fields
  (`jwksMaxBodyError` / `jwksMaxBodyContentLengthError` /
  `jwksMaxBodyFetchCalls` / `jwksMaxBodyTextCalls` / `jwksMaxBodySize` /
  `jwksMaxBodyResolved` / `jwksMaxBodyLastRefreshedAt` /
  `jwksMaxBodyVerification`) and 3 new tests in `test/demo.test.ts`,
  asserting the pinned constants, an independent reproduction of the
  same three refreshes outside `runDemo()`, and the byte-exact printed
  lines.
- CLI demo fetch-adapter segment (backlog #977): the demo now covers
  the fetch-side receive path — the same loopback settlement response
  the gateway segments serve, signed with `signResponse` and fetched
  with the global `fetch()`, read with `arrayBuffer()`, adapted with
  `fromFetchResponse` and verified with `verifyResponse`, so the
  webhook-receiver shape (a callback arriving as a fetch `Response`)
  is shown end to end. Tampering one body byte (the settlement amount
  `10000` -> `10001`) through the same adapted path is rejected with
  `BODY_DIGEST_MISMATCH`. New `DemoResult` fields
  (`fetchResponseRequest` / `fetchResponseVerification` /
  `fetchResponseTamperedVerification`) and 1 new test in
  `test/demo.test.ts`, asserting the adapted structure, the pinned
  keyid/alg/nonce, the `@status content-digest` coverage, and the
  byte-exact printed lines.
- Verify-side signature header length limits (backlog #976):
  `VerifyOptions` gains `maxSignatureInputLength` /
  `maxSignatureLength` (each default 65,536 bytes; must be a positive
  integer), enforced fail-closed before any parsing — an oversized
  `signature-input` header returns `SIGNATURE_INPUT_TOO_LARGE` and an
  oversized `signature` header `SIGNATURE_TOO_LARGE`, without the
  parser ever running over them. Length is measured in UTF-8 bytes on
  the joined header value the parser would see (multi-value fields
  after joining, non-ASCII in bytes not characters). `VerifyAllOptions`
  gains the per-label maps `maxSignatureInputLengthByLabel` /
  `maxSignatureLengthByLabel` (the global/default bound gates
  pre-parse before the header is split into labels, a tighter
  per-label bound then applies inside `verifyRequest`); `verifyResponse`
  gates before its own guard parse too. The defaults are calibrated on
  measured headers (2026-11-08): a single-label ed25519 signature over
  four components is 97 bytes, seven components 138 bytes, a two-label
  ed25519 header 197 bytes, and an RSA-PSS signature value 351 bytes —
  the 64 KiB default is more than 180x the largest. 17 new tests in
  `test/verifyHeaderLimits.test.ts`, covering request, response, and
  multi-label paths.
- `JwksKeyStore` response body limit (backlog #973): the new
  `maxBodyBytes` option (default `1_048_576`, 1 MiB; must be a positive
  integer) caps how much a JWKS endpoint may make `refresh()` swallow
  into memory before shape validation — previously `fetchAndSwap`
  called `res.json()` with no size bound anywhere in the fetch path.
  Enforcement is two-layer, before any parse: a `Content-Length`
  precheck rejects an over-limit body without reading it, and the body
  is then read as text and its UTF-8 byte length checked before
  `JSON.parse`. An over-limit response throws
  `JwksKeyStore: JWKS response from <url> exceeds the <max> byte body
  limit (...)`, leaves the previous snapshot and freshness timestamp
  untouched, and is terminal for retries. `JwksFetchResponse` gains
  optional `text()` and `headers` members (the native `Response`
  always provides both, so the default fetch gets both layers); a
  custom `fetchImpl` whose response offers only `json()` cannot be
  measured, so the limit is documented as unenforced there and the
  document is parsed via `json()` exactly as before. The 1 MiB
  default is calibrated on measured bodies: a three-key JWKS document
  is 645 bytes, 100 ed25519 keys 9,800 bytes, 20 RSA-2048 keys 7,860
  bytes (2026-11-08) — roughly 100x headroom over a 100-key rotation
  set. 14 new tests in `test/jwksMaxBody.test.ts`, including loopback
  coverage of both layers on the default fetch and a mutation check
  (weakening the post-read check turns 7 of them red).
- Two new JWKS refresh benchmark rows (backlog #969): a serial
  `JwksKeyStore.refresh` row over a real loopback `http` server
  serving a fixed three-shape JWKS document (ed25519 / P-256 / RSA)
  through the store's default fetch — one measured op builds a fresh
  store and refreshes it once, self-checking that all three pinned
  kids resolve with exactly one `stats().refreshes` and zero
  failures — and a `JwksKeyStore.refreshIfStale` row on a fresh
  snapshot, self-checking that the call reports no refresh, fetches
  nothing, and still resolves the pinned kid. The stale
  `refreshIfStale` row this item also contemplated already existed
  (added after the item was written), so no duplicate row was added.
  In the 2026-11-07 run the loopback row measured ~774.2 ops/sec
  (~1291.66 µs/op) and the fresh row ~3,181,964 ops/sec (~0.31
  µs/op); the README Benchmarks table was refreshed from the same
  run (118 rows).
- `JwksKeyStore.clear()` (backlog #964): drops the cached key snapshot
  and the freshness timestamp at once (`size` 0, `lastRefreshedAt`
  `null`, `isStale()` `true`) and resets the `stats()` counters to
  zero — the `ReplayCache.clear()` semantics, applied to this store.
  After it, every `resolve()` returns `undefined` and verification
  fails closed with `KEY_RESOLUTION_FAILED`, until a `refresh()`
  re-fetches or a snapshot is restored into the cleared store; a
  refresh already in flight still installs its snapshot when it
  settles. `npm run demo` shows the whole sequence in its JWKS clear
  segment (verify, clear, rejected verification, re-fetch,
  re-verification).
- Fetch response adapter (backlog #961):
  `fromFetchResponse(res, body, opts?)` (plus the `FetchResponseLike`
  / `FromFetchResponseOptions` types) normalizes a `fetch()`
  `Response` into a `RequestLike`, the fetch-API twin of
  `fromNodeResponse`: `res.status` bound via `@status` (missing or
  non-integer statuses fail fast, same boundary rule), header names
  lowercased and multi-value fields joined with `", "` (a real
  `Headers` instance, or any iterable of `[name, value]` pairs),
  `opts.request` attached as `RequestLike.request` for covered `;req`
  binding or an explicit `opts.method` + `opts.url` pair instead.
  The body is read by the caller and passed in as
  `string | Buffer | Uint8Array` — the adapter never consumes
  `res.body`, and a `Uint8Array` body is copied into a `Buffer`.
  A fetch `Response` carries no trailers, so the resulting
  `RequestLike` never gains a `trailers` field and `;tr` components
  cannot verify through this adapter.
- Per-label signed replay-cache snapshots (backlog #952):
  `exportSignedSnapshotsByLabel(caches, secret)` exports one
  HMAC-SHA256 envelope per label of a `replayCacheByLabel` map, and
  `ReplayCache.restoreSignedSnapshotsByLabel(envelopes, secret,
  opts)` (plus the `fromSignedSnapshotsByLabel` alias) MAC-verifies
  and restores every label atomically — any label failing rejects
  the whole batch and installs nothing. `opts.expectedLabels`
  optionally pins the label set: an unknown/extra label (including
  a copied envelope filed under a label the deployment never had —
  the MAC covers a label's snapshot, not its name) or a missing
  expected label fails the restore. The unsigned per-label snapshot
  stays trusted configuration only, like the single-cache one.
- Demo gains a per-label ReplayCache signed snapshot segment (backlog
  #958): two requests — one per label (`merchant`, `gateway`), each
  with its own fixed nonce — verify against their own caches, and the
  pair is exported with `exportSignedSnapshotsByLabel`, crossed over a
  JSON wire round-trip, and restored together with
  `ReplayCache.restoreSignedSnapshotsByLabel` pinned to the two labels
  with `expectedLabels`. Each label's request still replays against
  its own restored cache, the merchant nonce is fresh under the
  gateway cache, a fresh nonce verifies against the restored merchant
  cache, and a rewritten gateway envelope rejects the whole batch
  with a MAC mismatch while the good restore stays usable. Only the
  envelope versions and the entry counts are printed, never the secret
  or the MACs; `DemoResult` gains the segment's shape fields,
  verifications and the pinned rejection message, and the demo
  fail-fasts on all of them. Zero network, zero randomness: the
  segment is byte-identical between runs.
- Demo gains an HMAC `oct` JWK key-distribution segment (backlog
  #944): a fixed 32-byte HMAC secret is exported with
  `exportSymmetricKeyJwk` (HS256 + kid `hmac-key-1`), read back
  through a JSON wire round-trip with `importSymmetricKeyJwk`, and
  the imported key completes an hmac-sha256 sign -> verify
  round-trip under the exported kid — the symmetric half of JWK key
  distribution, for gateway key rotation over JWKS. A 31-byte secret
  is shown rejected at export and a 16-byte `k` JWK at import, both
  by the per-alg secret floor the sign/verify paths enforce. Only
  the JWK's shape (kty/kid/alg and the 43-character `k` length) is
  printed, never the secret bytes; `DemoResult` gains the segment's
  shape fields, verification and both pinned rejection messages,
  and the demo fail-fasts on all of them. Zero network, zero
  randomness: the segment is byte-identical between runs.
- Demo gains a required co-signatures segment (backlog #942): the
  dual-signed request (merchant `sig1` + gateway) is verified with
  `verifyAllLabels` under `requiredLabels: ["sig1", "gateway"]`
  (both labels ok), then the gateway label's members are stripped
  from the `signature-input` and `signature` headers and the same
  call reports the merchant label still ok while the gateway label
  comes back as a synthetic `MISSING_REQUIRED_LABEL` failure — a
  downgrade that drops a co-signature is a fail-closed policy
  failure, not a silent absence. `DemoResult` gains
  `requiredLabelsVerification` /
  `requiredLabelsStrippedVerification`; the demo fail-fasts on both
  results and the new tests pin the printed lines and the
  byte-identical slice. Zero network, zero randomness: the section
  reuses the in-process dual-signed request.
- `JwksKeyStore.refresh()` skips entries that declare a non-signing
  purpose (backlog #940): a JWKS entry whose `use` is present and is
  not `"sig"` (RFC 7517 §4.2 — e.g. `use: "enc"`), or whose
  `key_ops` is present and does not list `"verify"` (§4.3), is not a
  verification key and is now skipped, like kid-less entries, while
  its siblings still import — before this, such an entry was imported
  and `resolve()` could hand an encryption key to a verifier.
  Entries declaring neither field are kept (both are optional in a
  JWKS document), a malformed value (non-string `use`, non-array
  `key_ops`) is likewise skipped rather than coerced, and a skipped
  entry never shadows a later same-`kid` signing entry. Snapshot
  restore is unchanged (a snapshot carries no `use` / `key_ops`).
  New `test/jwks.test.ts` entries (8 tests) cover the `use: "enc"`
  skip with a verifying sibling, `use: "sig"` kept, `key_ops`
  without `"verify"` skipped (including empty and malformed values),
  `key_ops` with `"verify"` kept, neither-field entries kept, the
  same-`kid` non-shadowing case, the skipped kid resolving to
  `KEY_RESOLUTION_FAILED`, and an all-non-signing document refreshing
  to an empty snapshot.
  (backlog #939): a shared `assertNoDuplicateCoveredComponents`
  guard (exported, with its `coveredComponentKey` normalizer) runs
  before the signature base is built and before any crypto —
  `["@method", "@method"]` threw nothing before and minted a base
  with the `@method` line twice, which the verifier rebuilds
  identically and accepts. The comparison lowercases the base and
  parameter names and strips surrounding quotes, and the parameter
  suffix counts: `"@method"` + `"@METHOD"` and `"@method";req` +
  `"@METHOD";REQ` are rejected, while `"@method"` + `"@method";req`
  stays legal — `;req` reroutes the component to the associated
  request, so the two bind different values (the coexistence the
  `reqComponent` "same base" test pins). `addSignature` /
  `addResponseSignature` inherit the guard through `signRequest` /
  `signResponse`; the verify side is unchanged, so a foreign
  signature minted over a duplicated list still verifies. New
  `test/duplicateCoveredComponent.test.ts` (9 tests) covers the
  exact / case-variant / quoted / same-parameter-case-variant
  rejections, the `;req` non-duplicate, the clean-list round-trip,
  both append paths, and the unchanged verify behavior.

- Benchmark row for the `addResponseSignature` dual-label
  response path (backlog #938): `bench/bench.ts` gains
  `benchmarkAddResponseSignature`, the response-side mirror of
  `benchmarkMultiLabel` — the merchant signs the settlement
  response with `signResponse` (ed25519) and the gateway appends
  its hmac-sha256 label with `addResponseSignature`, both with
  `created` pinned, and every measured pass verifies both labels
  per label with `verifyResponse` (no loopback adapter), pinning
  each label's alg / keyid / covered components; a flipped
  gateway-signature byte is pinned outside timing to fail exactly
  the gateway label with `SIGNATURE_MISMATCH` while the merchant
  label still verifies. The new row measured ~5,306 ops/sec
  (188.47 µs/op) in this run, close to the request-side
  `verifyAllLabels (2 labels)` row, as expected for a path whose
  cost is dominated by the ed25519 merchant verification. The
  README Benchmarks table was refreshed from the same run (Node
  v24.22.1, shared host).

- `signRequest` / `signResponse` fail fast on an algorithm/key-type
  mismatch (backlog #936): the shape predicate behind the verify
  side's `algFallback: "infer"` check (`verify.ts`
  `assertAlgMatchesKeyShape`) moved to `keys.ts` as the shared
  `algMatchesKeyShape` / `describeKey` (both exported), and
  `signRequest` calls it before building the signature base or
  touching any crypto — an RSA key paired with `alg: "ed25519"`
  (or any other swapped pair, including a P-256 key on the P-384
  curve) now throws `signRequest: alg "…" is incompatible with the
  key (…)` instead of a cryptic node:crypto error.
  `signResponse`, `addSignature`, and `addResponseSignature`
  inherit the check through `signRequest`. New
  `test/algKeyMismatch.test.ts` cases (14) cover every alg ×
  wrong-key pairing, the RSA `rsa-v1_5-sha256` positive control,
  all eight correct pairings round-tripping, the check firing
  before base building, and all three inherited paths. One
  existing `test/rsaV15.test.ts` expectation was updated to the
  new uniform sign-side message (the verify-side wording is
  unchanged).

- Demo gains an `addResponseSignature` multi-party response
  segment (backlog #929): `src/demo.ts` signs the loopback
  settlement response with `signResponse` (merchant label,
  ed25519) and appends the gateway label with
  `addResponseSignature` (hmac-sha256, a different key), then
  adapts it with `fromNodeResponse` and verifies both labels
  with `verifyAllLabels`; tampering the gateway label's
  signature bytes fails only that label. `DemoResult` gains
  `addResponseSignatureResponseRequest` /
  `addResponseSignatureResponseVerification` /
  `addResponseSignatureResponseTamperedVerification`. New
  `test/demo.test.ts` cases (2) pin the segment's structure
  and byte-identical printed lines across runs.
- `;sf` supports the RFC 9651 Date and Display String types
  (backlog #926): `src/structuredFields.ts` adds `parseDate` (`@` +
  an integer number of seconds, §3.3.7 — a negative delta is a valid
  pre-epoch timestamp per the RFC, and a Decimal Date fails closed)
  and `parseDisplayString` (`%` + a double-quoted run, §3.3.8 —
  percent-escapes take lowercase hex only, the accumulated bytes
  must decode as strict UTF-8, and there are no backslash escapes),
  with strict serialization (Date as canonical `@<int>`; Display
  String re-encoded per §4.1.11, percent-encoding `%`, DQUOTE, and
  bytes outside printable ASCII with lowercase hex). No registry
  change was needed: the type is determined by the first character,
  so the Dictionary → List → Item trial order and
  `canonicalizeStructuredFieldValueAs` cover the new types, and
  `;key` member selection serializes Date and Display String members
  strictly too. A foreign signer covering a Date or Display String
  header with `;sf` previously failed with
  `SIGNATURE_BASE_BUILD_FAILED` even when the signature was valid.
  New `test/structuredFieldDateDisplayString.test.ts` (19 cases)
  pins the shape: Date round-trip and canonical form, negative Dates,
  Dates in Dictionaries/Lists/Inner Lists/parameters, invalid Dates
  (decimal, non-numeric, empty, 16-digit), Display String ASCII and
  non-ASCII round-trips, DQUOTE/backslash via `%22`/`%5c`, uppercase
  and malformed percent-escapes rejected, non-UTF-8 bytes rejected,
  raw non-ASCII/control characters rejected, backslash-literal
  behaviour, RFC 8941 core types unaffected, and `;sf` sign→verify
  round-trips for Date, Display String, and a Date Dictionary member
  via `;key`, plus a tampered Date failing with
  `SIGNATURE_MISMATCH`.
  (backlog #923): labels that must be present on the request for
  multi-party verification to pass — every required label that never
  appears on the wire is appended as a synthetic failure (`{ ok: false,
  code: "MISSING_REQUIRED_LABEL", label }`, new failure code) after
  the wire-order results, in `requiredLabels` order, including when
  the request carries no `signature-input` header at all (which
  otherwise yields `[]` and would pass a bare
  `results.every((r) => r.ok)` check). An empty list means "no
  check"; duplicate or empty-string entries are a configuration
  error, validated before any verification runs, even for unsigned
  requests. A present-but-failing label keeps its real failure code
  with no synthetic entry. New `test/requiredLabels.test.ts` (12
  cases) pins the shape: both labels present, stripped gateway label,
  unsigned request, empty list, duplicate/empty/non-array/non-string
  configuration errors (including on unsigned requests), present-but-
  failing label, synthetic-entry ordering, `verifyRequest` path
  unaffected, and `verifyAllLabelsOrThrow` throwing
  `MISSING_REQUIRED_LABEL`.
- HMAC-signed `ReplayCache` snapshot envelope (backlog #920): new
  `ReplayCacheSignedSnapshotEnvelope` (`{ v: 1, snapshot, mac }`) in
  `src/replay.ts`, mirroring the JWKS signed snapshot format —
  `exportSignedSnapshot(secret)` (HMAC-SHA256 hex over the snapshot's
  canonical JSON; the secret is never written into the envelope) and
  `static restoreSignedSnapshot(envelope, secret, opts?)` (verifies
  the MAC with a constant-time comparison before parsing the snapshot;
  a tampered entry, a tampered `seenAt`, or a wrong secret is rejected
  and installs nothing, and a MAC-valid but structurally broken
  snapshot still fails the strict snapshot validation), plus the
  `fromSignedSnapshot` alias. The unsigned `exportSnapshot()` /
  `restore()` path is unchanged and remains trusted-configuration
  only. New `test/replaySignedSnapshot.test.ts` (14 cases) pins the
  shape: signed JSON round-trip with replay still reported
  (`NONCE_REPLAY`) end-to-end through `verifyRequest`, tampered entry
  / `seenAt` / wrong secret all rejected, empty and non-string secrets
  fail fast on both sides, key-reordered JSON still verifies (canonical
  MAC) while reordered entries fail it, MAC-valid malformed snapshots
  rejected, Buffer secrets equivalent to the same string secret, and
  expired entries excluded from the signed snapshot.
- Throwing multi-label verification (backlog #914): new
  `verifyAllLabelsOrThrow(req, opts)` in `src/verify.ts` returns the
  per-label success results when every label verifies and otherwise
  throws a `VerifyError` carrying the first failing label's stable
  `code` and `label` (plus the wire fields `keyId` / `alg` / `nonce` /
  `tag` / `created` / `expires` the failure result reported, mirroring
  `verifyRequestOrThrow`); an unsigned request returns `[]` without
  throwing, exactly as `verifyAllLabels` does, and caller
  configuration errors (mutually exclusive key options) still throw a
  plain `Error`. New `test/verifyAllLabelsOrThrow.test.ts` (10 cases)
  pins the shape: both-label success with `coveredComponents`, a
  tampered label throwing `SIGNATURE_MISMATCH` for that label, an
  expired label throwing `EXPIRED`, a replayed nonce throwing
  `NONCE_REPLAY` on the second verify, first-failure-wins across two
  differently failing labels, malformed `signature-input` throwing
  `MALFORMED_SIGNATURE_INPUT`, and the `[]` / config-error paths.
- Response-side `content-digest` sha-256 coverage (backlog #906): new
  `test/responseContentDigestSha256.test.ts` (8 cases) pins that
  `signResponse` / `verifyResponse` inherit the request-side digest
  semantics — `contentDigestAlg: "sha-256"` emits the sha-256 wire
  shape and verifies end-to-end, a tampered body reports
  `BODY_DIGEST_MISMATCH`, a hand-built dual-algorithm header
  (sha-512 + sha-256) verifies with sha-512 preferred (a tampered
  sha-256 entry still verifies, a tampered sha-512 entry reports
  `BODY_DIGEST_MISMATCH`), a sha-256-only header verifies via the
  fallback, and a body-less (`@status`-only) response carries no
  digest and verifies. No source change: the forwarding already
  behaved correctly; this round adds the missing response-side proof.
- Response-side `algFallback: "infer"` coverage (backlog #905): new
  `test/responseAlgFallback.test.ts` (10 cases) pins that
  `verifyResponse` enforces `VerifyOptions.algFallback` exactly as
  `verifyRequest` does — hand-built response signatures that omit the
  optional `alg` parameter verify under `algFallback: "infer"` for
  both ed25519 and hmac-sha256 (with `alg`, `keyId`, and `created`
  echoed back), the same hmac wire fails with `VERIFICATION_ERROR`
  without the opt-in and with an explicit `algFallback: false` (the
  legacy default is ed25519), an ed25519 wire without `alg` still
  verifies without the opt-in (the default IS ed25519), a wrong key
  or secret still reports `SIGNATURE_MISMATCH` rather than being
  masked by the inference, and body-less (`@status`-only) responses
  follow the same infer/default split. No source change: the
  forwarding already behaved correctly; this round adds the missing
  response-side proof.
- Response-side multi-party signing (backlog #904): new
  `addResponseSignature(signedRes, opts)` in `src/response.ts` mirrors
  `addSignature` for responses — the second signature base is built
  over the unsigned response (existing `signature-input` / `signature`
  headers stripped), the label must be unique, appending to an
  unsigned response fails fast, the wire `content-digest` algorithm
  wins over `opts.contentDigestAlg` (a contradictory choice, or a
  digest algorithm this library cannot emit, is a configuration
  error), `;req` components are covered when the triggering request
  is passed as `opts.request`, and the input response is never
  mutated. New `test/addResponseSignature.test.ts` (13 cases) pins
  merchant (ed25519) + gateway (hmac) dual labels verifying per label
  through `verifyResponse` and together through `fromNodeResponse` +
  `verifyAllLabels`, a real loopback server dual-signing a response
  verified by an `http.get` client, label collision / empty label /
  unsigned-input errors, digest-algorithm conflict and un-emittable
  algorithm errors, a tampered gateway label leaving the merchant
  label intact, a body-less `@status`-only double signing round-trip
  with status tampering failing both labels, input immutability,
  wire label order with a stable content-digest, and `;req` binding
  for both labels (a swapped request fails both).
- Response-side `structuredFieldTypes` type-registry coverage (backlog
  #900): new `test/responseStructuredFieldTypes.test.ts` (9 cases) pins
  that `verifyResponse` enforces `VerifyOptions.structuredFieldTypes`
  exactly as `verifyRequest` does — a registered List header
  (`x-scopes: "read", "write"`) and a registered Dictionary header
  (`scope=read, level=2`) each round-trip through `signResponse` /
  `verifyResponse` with `@status` covered alongside, the sign side
  throws when a Dictionary-shaped value is registered as a List, the
  verify side fails closed with `SIGNATURE_BASE_BUILD_FAILED` when a
  signature minted without a registry is verified under a mismatched
  List registry, an unregistered `;sf` field keeps the default trial
  order next to a registered one, registry field names match
  case-insensitively, a malformed registry (unknown type name,
  non-object, empty field name) is a configuration error on both
  sides, a forgery still reports `SIGNATURE_MISMATCH` rather than
  being masked by the registry, and a body-less (`@status`-only)
  response with a `;sf` header verifies the same way. No source
  change: the forwarding already behaved correctly; this round adds
  the missing response-side proof.
- Response-side `clockSkewToleranceSec` / `expiredToleranceSec`
  clock-tolerance coverage (backlog #899): new
  `test/responseClockTolerance.test.ts` (10 cases) pins that
  `verifyResponse` enforces both clock-tolerance options exactly as
  `verifyRequest` does — a future `created` inside the default 60s
  skew verifies, one second past it fails with `CREATED_IN_FUTURE`
  (reason pins the clock-skew wording), exactly at the default skew
  boundary verifies (the check is a strict `>`), the same future
  signature verifies under a wide tolerance and fails under a tight
  one, an expired signature inside the `expiredToleranceSec` grace
  verifies, one second past the grace fails with `EXPIRED`, exactly
  at the grace boundary verifies, the default grace of 0 rejects an
  expired signature one second past `expires`, a forgery still
  reports `SIGNATURE_MISMATCH` rather than being masked by either
  tolerance, and body-less (`@status`-only) responses follow the
  same skew and grace rules. No source change: the forwarding already
  behaved correctly; this round adds the missing response-side proof.
- Response-side `maxSignatureAgeSec` age-cap coverage (backlog #898):
  new `test/responseMaxSignatureAge.test.ts` (8 cases) pins that
  `verifyResponse` enforces `VerifyOptions.maxSignatureAgeSec` exactly
  as `verifyRequest` does — a response signature inside the 300s cap
  verifies, one second past it fails with `SIGNATURE_TOO_OLD`
  (reason pins the measured age), exactly at the cap verifies (the
  check is a strict `>`), a hand-built response signature with no
  `created` bypasses the age check entirely, a bogus window (negative,
  NaN, Infinity, non-number) throws a configuration error, a forged
  old signature still reports `SIGNATURE_MISMATCH` rather than being
  masked by the age check, a body-less (`@status`-only) response is
  aged the same way, and with the cap unset an old response signature
  still verifies for backwards compatibility. No source change: the
  forwarding already behaved correctly; this round adds the missing
  response-side proof.
- Response-side `memoizeKeyResolver` cache coverage (backlog #897):
  new `test/responseMemoizeKeyResolver.test.ts` (8 cases) pins that
  a `memoizeKeyResolver`-wrapped resolver passed to `verifyResponse`
  survives the response path's fresh internal RequestLike rebuild —
  the same keyid verified twice costs one underlying call, different
  keyids have independent entries, a throwing resolver is not cached
  (a retry re-invokes it and then verifies), an unknown keyid is
  never cached, TTL expiry re-invokes the resolver, a cache hit does
  not extend the TTL, a cache-hit result matches the direct resolver
  result field for field, and a body-less (`@status`-only) response
  is cached the same way. No source change: the forwarding already
  behaved correctly; this round adds the missing response-side proof.
- Response-side presence-gate and keyid-binding coverage (backlog #896):
  new `test/responsePresenceBinding.test.ts` (11 cases) pins that
  `verifyResponse` enforces `VerifyOptions.requireTag`,
  `requireNonce`, and `expectedKeyId` exactly as `verifyRequest`
  does — an untagged response is rejected with `MISSING_TAG`, a
  nonce-less response with `MISSING_NONCE`, a wrong keyid and a
  keyid-less signature with `KEYID_MISMATCH`, a fully conforming
  signature passes all three gates with tag, nonce, and keyid
  echoed, the same batch verifies with all gates off, a forged
  signature still reports `SIGNATURE_MISMATCH` rather than being
  masked by a policy gate, and a body-less (`@status`-only)
  response is gated the same way. No source change: the forwarding
  already behaved correctly; this round adds the missing
  response-side proof.
- Response-side `candidateKeys` rotation coverage (backlog #895):
  new `test/responseCandidateKeys.test.ts` (10 cases) pins that
  `verifyResponse` walks a `VerifyOptions.candidateKeys` rotation
  list exactly as `verifyRequest` does — a signature minted with
  the second candidate verifies with its keyid, alg, and covered
  components pinned, a first-candidate hit verifies with its own
  keyid, no matching candidate reports `SIGNATURE_MISMATCH` (not
  `KEY_RESOLUTION_FAILED`), an empty list and non-KeyObject entries
  throw configuration errors naming the offending index, `key` +
  `candidateKeys` and `keyResolver` + `candidateKeys` together
  throw the mutual-exclusion configuration error, an old key still
  in the list keeps verifying during the rotation window while the
  same key removed from the list is rejected, and a body-less
  (`@status`-only) response walks the list the same way. No source
  change: the forwarding already behaved correctly; this round
  adds the missing response-side proof.
- Response-side `keyResolver` gateway coverage (backlog #894):
  new `test/responseKeyResolver.test.ts` (9 cases) pins that
  `verifyResponse` resolves a response signature's keyid through
  `VerifyOptions.keyResolver` exactly as `verifyRequest` does —
  both rotating keyids verify, an unknown keyid reports
  `KEY_RESOLUTION_FAILED`, a keyid-less signature reports the same
  code, a resolver returning the wrong key still reports
  `SIGNATURE_MISMATCH`, `key` + `keyResolver` together throws the
  mutual-exclusion configuration error, a throwing resolver
  surfaces `VERIFICATION_ERROR` without escaping, a retired keyid
  is rejected while the new keyid verifies, and a body-less
  (`@status`-only) response resolves the same way. No source
  change: the forwarding already behaved correctly; this round
  adds the missing response-side proof.
- Signed-snapshot benchmark rows (backlog #891): `bench/bench.ts`
  now measures `JwksKeyStore.exportSignedSnapshot` and
  `JwksKeyStore.restoreSignedSnapshot` (JSON round-trip) over a
  pinned three-shape store (ed25519 / P-256 / RSA) and fixed
  secret — export ~8,105 ops/sec (123.38 µs/op), restore
  ~7,280 ops/sec (137.35 µs/op) on this run. Every measured call
  re-pins the envelope (version, fetch time, kid order, per-shape
  `kty`, public-only JWK fields, 64-hex MAC, no secret in the
  persisted JSON) or the restore contract (size, original fetch
  time, pinned-kid resolution); the full three-shape
  `verifyRequest` round-trip over the restored keys and the
  tampered-envelope / wrong-secret rejections (old store
  untouched, re-exported envelope identical) are pinned outside
  timing. The README Benchmarks table is refreshed from this
  run (113 rows, 2026-11-05); mutation check (expected restored
  size forced wrong) fails the bench self-check, restored to
  full green.
- Per-label `;sf` type registries for `verifyAllLabels` (backlog
  #886): `VerifyAllOptions.structuredFieldTypesByLabel` maps a
  signature label to its own field-name → type registry, validated
  per label with the same rules as the global
  `structuredFieldTypes`; a mapped registry replaces the global one
  for that label (not merged), unmapped labels fall back to the
  global registry, and a malformed map or registry throws a caller
  configuration error naming the label. New
  `test/structuredFieldTypesByLabel.test.ts` (12 cases) pins the
  routing both ways on one shared field, the replacement (not
  union) semantics, the empty-registry case, the global fallback,
  case-insensitive field matching, and the malformed-map errors;
  mutation check (forcing the global registry for every label)
  turns 6 of the 12 cases red, restored to full green.
- Response-side nonce replay-cache tests (backlog #883): new
  `test/responseReplayCache.test.ts` pins that `verifyResponse`
  inherits the request-side `replayCache` semantics through its
  `verifyRequest` delegation — first verification passes and
  records the nonce, a second verification returns `NONCE_REPLAY`,
  failed verifications (tampered status, wrong key) never pollute
  the cache, nonce-less responses bypass the cache, no cache
  configured keeps the old accept-twice behaviour, distinct nonces
  are tracked independently, and a nonce is reusable after its TTL
  expires. Note recorded in the test file: no
  `verifyResponseOrThrow` exists (the response API returns wire
  failures, never throws them), so the backlog item's OrThrow
  clause is covered by its result-code equivalent.
- Benchmark rows for `verifyResponse` × `allowedAlgs` (backlog
  #880): the same ed25519 response fixture as the plain
  `verifyResponse` row, measured twice — a hitting whitelist
  (`["ed25519"]`, full ed25519 verification, ~3,953 ops/sec /
  252.98 µs/op in this run) and a missing whitelist
  (`["hmac-sha256"]`, pre-cryptographic `ALG_NOT_ALLOWED`
  rejection, ~107,566 ops/sec / 9.30 µs/op, about 27.2× the hit
  throughput) — each row self-checking every measured pass and
  pinning the opposite half plus the no-whitelist default
  outside timing, with the README Benchmarks table refreshed
  from the same run (Node v24.22.1 / AMD EPYC 9D25 shared host).
- CLI demo response-signing segment (backlog #868): the demo now
  shows the direct `signResponse` / `verifyResponse` entry points
  (not the loopback gateway segment, which signs through
  `signRequest` and adapts with `fromNodeResponse`) — the same
  ed25519 key pair signs a settlement response with `@status`
  plus `content-digest` covered by default and verifies, and a
  200 -> 500 status tamper is rejected with
  `SIGNATURE_MISMATCH`; `DemoResult` carries the signed response
  and both verifications, and the demo tests pin the new output
  lines and their byte-identical double-run output. README test
  count updated to the real 1385.
- Benchmark rows for `signResponse` / `verifyResponse` (backlog
  #865): one ed25519 fixture signed outside timing with `created`
  pinned, measured as a sign row and a verify row, each
  self-checked per iteration (`@status` plus `content-digest`
  covered; verify pins ok / alg / keyid / covered components)
  with a 200 -> 500 status tamper pinned `SIGNATURE_MISMATCH`
  outside timing; zero network, so the rows isolate the wrapper
  cost from the loopback `fromNodeResponse` rows. README
  Benchmarks table refreshed from one real run.
- `signResponse` / `verifyResponse` accept an opt-in `request` option
  (backlog #861): with the triggering request attached on both sides,
  a covered `;req` component resolves against it, binding the
  response signature to that request so a gateway callback cannot be
  transplanted onto another request; a `;req` component with no
  request attached is still a configuration error, and a
  request-derived component without `;req` is always rejected (it
  would resolve against the response itself, which has no method or
  URL — cover the `;req` form instead). A response `;req` component
  reads the triggering request itself, not the request's signature
  values.
- `signResponse` / `verifyResponse` response signing entry points
  (backlog #854): thin wrappers over `signRequest` / `verifyRequest`
  (zero new cryptography) taking the response shape directly
  (`{ status, headers, body? }`), covering `@status` by default
  (plus `content-digest` when a body is present); the sign side
  returns a response shape with `coveredComponents` echoed, the
  verify side returns the plain `VerifyResult`. Response components
  only: a covered request-derived component (`@method`, `@scheme`,
  `@authority`, `@path`, `@query`, `@query-param`, `@target-uri`,
  `@request-target`) or a `;req` component with no request attached
  is a caller configuration error pointing at the request-side API,
  never a fabricated method or URL (the opt-in `request` exception
  arrived later, backlog #861, see the entry above).
- `VerifyOptions.allowedAlgs` verification algorithm whitelist (backlog
  #851): when set, only signatures whose algorithm is in the list
  verify — any other algorithm fails with the new `ALG_NOT_ALLOWED`
  error code, checked before any cryptographic work (a wire `alg`
  outside the list is rejected after header parsing, before the
  signature base is rebuilt or any key is resolved; an alg-less
  signature is judged by its effective algorithm — the legacy
  `ed25519` default, or the key-shape inference under
  `algFallback: "infer"`). An empty list, a non-array, or an entry
  naming an unimplemented algorithm is a caller configuration error
  (throw); unset means the previous behavior (every implemented
  algorithm accepted). `VerifyAllOptions.allowedAlgsByLabel` applies
  the same rule per label (a mapped list replaces the global list
  for that label; unmapped labels fall back to it), and a rejected
  attempt never reaches the nonce replay cache. `src/verify.ts`
  gains the option, the per-label map, and both validators;
  `src/errors.ts` gains the code; the README error-code table and
  feature list document it; `test/allowedAlgs.test.ts` adds 17
  cases (whitelist pass / wire rejection / backwards-compatible
  unconfigured pass / multi-alg list / four configuration-error
  shapes / alg-less legacy and infer judgments / per-label
  independence, fallback, replace-not-union, and malformed-map
  errors / `verifyRequestOrThrow` code / nonce-cache non-pollution).
- CLI demo JWKS signed snapshot restart segment (backlog
  #848): the demo now shows the #842 HMAC envelope's
  restart story — a store refreshes once through a counting
  fake fetch, exports with `exportSignedSnapshot()` (only
  the envelope version and key count are printed, never
  the secret or the MAC), round-trips the envelope through
  JSON text, and cold-starts a new store with
  `restoreSignedSnapshot()` over a fetch that throws if
  called, so the unchanged fetch count proves the restore
  performed no network access. A detached envelope copy
  with one key rewritten is rejected with the pinned MAC
  mismatch message, and verification through the restored
  store still passes afterwards, proving the failed
  restore left the good snapshot untouched.
- Benchmark `;sf` type-registry group (backlog #845):
  `bench/bench.ts` measures the fixed eight-value
  `SF_REGISTRY_FIXTURE` corpus (each value carrying its registered
  type) under both routes — the default Dictionary → List → Item
  trial order and the direct `canonicalizeStructuredFieldValueAs`
  parse — with both routes self-checked outside timing against
  hand-pinned RFC 8941 §4 serializations and a wrong registered
  type failing closed, so a corrupted registry entry aborts the
  bench run instead of timing a wrong result. The README
  Benchmarks table is refreshed from one real run on 2026-11-03
  (trial order over the registry corpus ~16,826 ops/sec, registry
  direct ~87,755 ops/sec, machine-local numbers, not guarantees).
- `JwksKeyStore` snapshot opt-in HMAC signed envelope (backlog
  #842): `exportSignedSnapshot(secret)` wraps the snapshot in
  `{ v: 1, snapshot, mac }`, where `mac` is HMAC-SHA256 (hex) over
  the canonical JSON of the snapshot (object keys sorted
  recursively, array order preserved) under the caller's secret,
  and `restoreSignedSnapshot(envelope, secret)` rejects a tampered
  key, a tampered `fetchedAtSec`, or a wrong secret with the old
  snapshot untouched — authenticity is checked before snapshot
  parsing, so a MAC-valid but malformed snapshot still fails on
  validation and never partially installs. An envelope with an
  unknown field (including a smuggled `secret`), a version other
  than `1`, or a malformed `mac` is rejected; an empty secret is a
  caller-configuration error on both sides; the secret is never
  written into the envelope, and the envelope is integrity
  protection only, not encryption. The unsigned
  `exportSnapshot()` / `restore()` paths are unchanged, and the two
  forms do not cross-accept. `src/jwks.ts` gains the exported
  `JwksSignedSnapshotEnvelope` type, `src/index.ts` exports it, and
  `test/jwksSignedSnapshot.test.ts` adds 12 cases (signed
  round-trip through JSON persistence verifying all three key
  types, Buffer secret, key-order-insensitive canonical JSON,
  tampered key/timestamp/mac and wrong secret rejected with the old
  store untouched, unknown-field and version/mac-shape rejections,
  empty-secret rejections, MAC-valid malformed snapshot failing
  closed, unsigned-path regression and non-cross-acceptance, and
  export-before-refresh plus no refresh-counter movement on a
  failed signed restore). The README snapshot section, Limitations,
  and SECURITY.md now describe the signed envelope alongside the
  unchanged unsigned trusted-configuration semantics, and both
  test-count mentions move 1328 → 1340.

- Per-field `;sf` type registry (backlog #839): `SignOptions` and
  `VerifyOptions` gain optional `structuredFieldTypes` (a field name
  → `"dictionary" | "list" | "item"` map, matched case-insensitively).
  A registered field is parsed only as its registered type, so a
  Dictionary-shaped value registered as a List fails fast on the sign
  side and with `SIGNATURE_BASE_BUILD_FAILED` on the verify side
  instead of being rescued by the default Dictionary → List → Item
  trial order; unregistered fields keep that trial order unchanged.
  An empty field name, a case-duplicate key, or an unknown type name
  is a caller configuration error on both sides (thrown before any
  crypto runs, and for `verifyAllLabels` before the per-label walk).
  The registry is caller configuration, never wire data, and it
  applies to `;sf` only: `;bs` (raw bytes) and `;key` (one Dictionary
  member) keep their own rules, `;sf` combined with either still
  fails closed, and `verifyAllLabels` applies the same registry to
  every label (there is no per-label registry map). `src/
  structuredFields.ts` gains `canonicalizeStructuredFieldValueAs`
  and the exported `StructuredFieldType` type; `buildSignatureBase`
  and `resolveComponent` accept the registry via
  `ResolveComponentOptions`. `test/structuredFieldTypes.test.ts`
  adds 14 cases (registered dictionary/list/item round-trips,
  sign- and verify-side fail-closed mismatches, unregistered-field
  trial order, case-insensitive keys, illegal registries on both
  sides, `;req;sf` and `;tr;sf` combinations, unchanged `;key`/`;bs`
  paths, per-label independent reporting in `verifyAllLabels`,
  direct `buildSignatureBase` use, and no registry leakage into
  `signature-input`). The README `;sf` section and Limitations now
  describe the opt-in registry instead of the old "no registry"
  claim, and both test-count mentions move 1314 → 1328.

- `JwksKeyStore` with `requireHttps: true` now intercepts a fetch
  redirected from https to http (backlog #836): `JwksFetchResponse`
  gains an optional `url` (the final URL after redirects, populated
  by the default fetch from the native `Response.url`), and
  `fetchAndSwap` throws
  `JwksKeyStore: JWKS fetch redirected to insecure http: <url>` before
  parsing anything from the downgraded response, leaving the previous
  snapshot and `lastRefreshedAt` untouched and counting one refresh
  failure. A custom `fetchImpl` that reports no final `url` cannot be
  checked on this path and passes through unchecked — documented as a
  limitation, not treated as verified. `test/jwksHttpsRedirect.test.ts`
  adds 8 cases: http redirect rejected with an empty snapshot and one
  refresh failure, redirect failure over a prior good snapshot leaving
  it and its timestamp untouched, https final URL passing, no-url
  custom impl passing (honest exemption), guard-off and explicit
  `requireHttps: false` passing, uppercase HTTP final URL intercepted,
  and the construction-time http rejection regression. The README JWKS
  section, SECURITY.md, and the CLI demo's requireHttps line are
  rewritten from the old "construction-time only" claim to the new
  redirect-interception semantics.

- CLI demo gains a closing request-target override segment
  (backlog #833): the same URL is signed four times — default
  origin-form, explicit absolute-form, authority-form and
  asterisk-form `RequestLike.requestTarget` overrides — and each
  form's `@request-target` base line is printed verbatim with its
  verification, plus a tampered override (asterisk-form signed,
  `/v1/refunds` presented) rejected with `SIGNATURE_MISMATCH`.
  `DemoResult` gains `requestTargetForms`,
  `requestTargetVerifications` and `requestTargetTamperVerification`;
  the `;bs` segment's lines test now expects the request-target
  segment to follow it, and `test/demo.test.ts` adds 2 cases
  (structure plus byte-exact closing lines with determinism).
  No source-code change: the override feature (#617) was already
  implemented and library-tested, the demo had never shown it.

- `JwksKeyStore` validates a JWKS entry's declared `alg` against its
  key family (backlog #830): `src/jwks.ts` gains `assertJwkEntryAlg`,
  run in `fetchAndSwap` before import — OKP only accepts `EdDSA`,
  P-256 only `ES256`, P-384 only `ES384`, P-521 only `ES512`, and RSA
  only `PS512` or `RS256`; a mismatch or a non-string `alg` makes
  `refresh()` throw and leaves the previous snapshot untouched, while
  an entry with no `alg` is unchecked and snapshot restore is
  unaffected (snapshots carry no `alg`). `test/jwksAlg.test.ts` adds
  12 cases: correct `alg` for all five families (plus RSA `RS256`),
  one mismatch per family with the old snapshot untouched, non-string
  `alg`, missing-`alg` regression, snapshot-restore round-trip,
  kid-less mismatched entries still skipped, and unknown `kty`
  still failing as unsupported. The README JWKS section documents
  the mapping table and the missing-`alg` limitation.

- Test coverage pinning duplicate signature-input label first-wins
  semantics (backlog #827): `test/duplicateLabel.test.ts` adds 10
  cases and changes no source code — `listSignatureLabels` returns a
  duplicate label once, `parseSignatureInput`/`parseSignatureField`
  return the first member's components, params and signature bytes,
  `verifyAllLabels` and `verifyRequest` return a single verdict
  decided by the first member, corrupting or retargeting only the
  second member leaves the verdict unchanged, corrupting the first
  member fails with `SIGNATURE_MISMATCH`, a third occurrence still
  converges to one result, and `addSignature` still refuses a
  duplicate label at sign time. The README multi-signature section
  now states the full first-wins rule explicitly: a duplicate label
  on the wire is not rejected, and the later occurrence is never
  verified.

- Benchmark row for `verifyAllLabels` x `;key` x `JwksKeyStore`
  per-label resolvers (backlog #822): `bench/bench.ts` gains
  `benchmarkVerifyAllJwksKeyComponents`, measuring `verifyAllLabels`
  with each label resolving through its own offline-restored
  `JwksKeyStore` (snapshot restore, fetch throws if called, zero
  network) while covering its own dictionary member (merchant
  `x-dict;key="b"`, gateway `x-dict;key="c"`, per-label selection
  as #817 records). One measured op verifies the fresh dual
  (both labels ok, each keyid echoed, each covered list including
  its own `;key` member). Outside timing, tampering either
  label's selected member fails only that label with
  `SIGNATURE_MISMATCH`, editing only unselected members still
  verifies both labels, and a merchant store whose snapshot holds
  only the rotated kid fails only the merchant label exactly
  `KEY_RESOLUTION_FAILED` with the pinned reason while the
  gateway label still verifies. The README Benchmarks table is
  refreshed from this run's real output (103 rows, 2026-11-02,
  Node v24.22.1), with the new row at ~3,045 ops/sec
  (328.40 µs/op). No source change: the combination was
  unmeasured on the bench side, not unimplemented.

- Test coverage for `verifyAllLabels` mixed per-label key sources
  (backlog #795): `test/verifyAllLabelsJwksCandidateKeys.test.ts`
  adds 4 cases — a dual-signed request verifies with the merchant
  label resolved through an offline-restored `JwksKeyStore` and the
  gateway label verified against its own `candidateKeysByLabel`
  rotation list (old + new HMAC secrets, with `keyId`/`alg` echoed
  per label); the gateway still verifies with its old secret during
  the rotation window; after a merchant rotation refresh retires
  `merchant-key-1`, only the merchant label fails with
  `KEY_RESOLUTION_FAILED` while the gateway label still verifies
  (no silent fallback to the rotated key); and pairing a resolver
  with candidate keys on the same label throws the
  mutual-exclusion configuration error. No source change: the
  combination was untested, not unimplemented.

- Test coverage for `;sf` structured-field components x
  `JwksKeyStore` key discovery (backlog #794):
  `test/sfComponentJwks.test.ts` adds 5 cases — a dictionary
  component (`a=1, b=2;x=1`) covered with `;sf` verifies through
  an offline-restored `JwksKeyStore` (key resolved by `kid`, with
  `keyId`/`alg` echoed); re-spacing the dictionary wire value in
  either direction still verifies, because `;sf` signs the strict
  serialization, not the raw bytes; tampering a member value
  (`b=2` -> `b=3`) or a parameter (`x=1` -> `x=2`) fails with
  `SIGNATURE_MISMATCH`; after a rotation refresh retires the kid,
  the same signature fails with `KEY_RESOLUTION_FAILED`, never a
  silent fallback to the new key; and a snapshot past its TTL
  still resolves and verifies with zero fetches attempted
  (stale-but-serving). No source change: the combination was
  untested, not unimplemented.

- Test coverage for `verifyAllLabels` x trailers x
  `replayCacheByLabel` (backlog #793):
  `test/verifyAllLabelsTrailersReplayCache.test.ts` adds 5 cases —
  a dual-signed response verifies both labels through
  `fromNodeResponse`, each binding its own `;tr` trailer and
  recording its nonce in its own store (exactly 1 entry each);
  re-presenting the same response replays on both labels with
  `NONCE_REPLAY`; reusing only one label's nonce fails only that
  label; tampering one trailer fails only that label with
  `SIGNATURE_MISMATCH` while the other label still verifies, and
  the failed presentation is never recorded (a corrected
  re-presentation then passes the tampered label but replays the
  other); and tampering the other trailer is symmetric. No
  source change: the combination was untested, not
  unimplemented.

- Test coverage for `JwksKeyStore` fetch retries x `requireHttps`
  (backlog #785): `test/jwksFetchRetryHttps.test.ts` adds 3 cases
  — an `http:` endpoint with `requireHttps: true` and
  `fetchRetries: 3` is rejected at construction with the
  `requireHttps` error before any fetch is attempted (0 fetches,
  no backoff sleep: the rejection is terminal, never retried;
  this corrects the backlog's "fetch exactly 1" premise, since
  #554 ships `requireHttps` as a construction-time check, not a
  refresh-time one); an `https:` endpoint answering 500, 500,
  then 200 succeeds on the third fetch with `fetchRetries: 2`
  and two recorded backoff sleeps; and an `https:` endpoint
  answering persistent 500 exhausts its retries after exactly
  3 fetches and throws while the previously seeded snapshot,
  `lastRefreshedAt`, and refresh counters stay untouched. No
  source change: the combination was untested, not
  unimplemented.

- Test coverage for `verifyAllLabels` x `fromNodeResponse` x
  expected tags per label (backlog #784):
  `test/nodeHttpResponseVerifyAllLabelsExpectedTags.test.ts`
  adds 7 cases — a dual-signed response verifies both labels
  through `fromNodeResponse`, each pinned to its own
  `expectedTags` entry; one label's tag mismatch fails only
  that label with `TAG_MISMATCH`; a tagless label fails only
  itself with `TAG_MISMATCH` when the map pins it; tags
  swapped between labels fail both labels with
  `TAG_MISMATCH` (a cross-protocol transplant is rejected by
  the pins, not the signatures, since tag pinning is checked
  after crypto verification); adapter and direct paths agree
  on a mixed pass/fail pair; a label absent from the map
  stays unchecked through the adapter when no global
  `expectedTag` is set; and the global `expectedTag`
  fallback applies through the adapter to labels the map
  does not name. No source change: the combination was
  untested, not unimplemented.

- Test coverage for `verifyAllLabels` x `fromNodeResponse` x
  keyid pinning per label (backlog #783):
  `test/nodeHttpResponseVerifyAllLabelsKeyidPinning.test.ts` adds
  5 cases — a dual-signed response verifies both labels through
  `fromNodeResponse`, each pinned to its own `expectedKeyIds`
  entry; a label re-signed under a rotated kid fails only that
  label with `KEYID_MISMATCH` (the pin, not the signature,
  rejects it, since pinning is checked after crypto
  verification); a wrong pin on one label fails only that
  label; a label missing from the pin map stays unchecked on
  both the adapter and the direct path, even after its kid
  rotates; and the global `expectedKeyId` fallback applies
  through the adapter to labels the map does not name. No
  source change: the combination was untested, not
  unimplemented.

- Test coverage for `verifyAllLabels` x `fromNodeResponse` x
  `replayCacheByLabel` (backlog #782):
  `test/nodeHttpResponseVerifyAllLabelsReplayCache.test.ts` adds
  4 cases — a dual-signed response first verifies both labels
  through `fromNodeResponse` and records the shared nonce in each
  label's own store; re-presenting the same response replays on
  both labels with `NONCE_REPLAY`; reusing only the merchant
  nonce fails only that label while the gateway label with a
  fresh nonce still verifies; and a re-signed response over a
  new body is first-seen only with fresh nonces, since replay
  identity is the nonce, not the body. No source change: the
  combination was untested, not unimplemented.

- Test coverage for `verifyAllLabels` x `fromNodeResponse` x
  trailers x JwksKeyStore (backlog #781):
  `test/nodeHttpResponseVerifyAllLabelsTrailersJwks.test.ts` adds
  4 cases — a dual-signed response verifies both labels through
  `fromNodeResponse`, the merchant label covering `@status` +
  `x-checksum;tr` and resolved from its own offline-restored
  JwksKeyStore while the gateway label covers `@status` only
  from its own store; a tampered trailer fails only the merchant
  label with `SIGNATURE_MISMATCH`; a rotation that retires the
  merchant kid fails only that label with
  `KEY_RESOLUTION_FAILED`; and the same pair verifies through
  `rawTrailers`. No source change: the combination was untested,
  not unimplemented; it is the response-side mirror of the
  request-side four-way coverage.

- Test coverage for `verifyAllLabels` x `fromNodeResponse` x
  JwksKeyStore (backlog #780):
  `test/nodeHttpResponseVerifyAllLabelsJwks.test.ts` adds 4 cases —
  a dual-signed response verifies both labels through
  `fromNodeResponse`, each label resolved from its own
  offline-restored JwksKeyStore; a rotation that retires one kid
  fails only that label with `KEY_RESOLUTION_FAILED`; a label
  minted over a different body fails alone with
  `SIGNATURE_MISMATCH` (signing-history divergence); and a
  post-signing body swap fails both content-digest labels with
  `BODY_DIGEST_MISMATCH`, because the verifier's body check runs
  whenever a wire content-digest header is present — the
  per-label isolation form is the divergence case, not the swap.
  No source change: the combination was untested, not
  unimplemented; it is the response-side mirror of the #759
  request-side JWKS coverage.

- Test coverage for `verifyAllLabels` x `fromNodeResponse` x
  trailers (backlog #777):
  `test/nodeHttpResponseVerifyAllLabelsTrailers.test.ts` adds 5 cases —
  a dual-signed response whose trailer label covers `@status` +
  `x-checksum;tr` and whose plain label covers `@status` only
  verifies both labels through `fromNodeResponse`, with a
  mixed-case trailer name lowercased by the adapter; a tampered
  trailer fails only the trailer label with `SIGNATURE_MISMATCH`;
  a missing trailer fails only the trailer label with
  `SIGNATURE_BASE_BUILD_FAILED`; the same pair verifies through
  `rawTrailers`; and each label is checked against its own key.
  No source change: the combination was untested, not
  unimplemented; it is the response-side mirror of the #757
  request-side trailers coverage.

- Test coverage for `verifyAllLabels` x `replayCacheByLabel` x
  sha-512 content-digest (backlog #775):
  `test/verifyAllLabelsReplayCacheDigest.test.ts` adds 4 cases — a
  dual-signed request whose two labels share one sha-512
  `Content-Digest` header verifies both labels, each label
  recording the shared nonce in its own `ReplayCache`; a body swap
  after signing fails both labels with `BODY_DIGEST_MISMATCH`
  (not `SIGNATURE_MISMATCH`) and records nothing in either cache;
  a nonce pre-seeded in only the merchant store replays only the
  merchant label while the gateway label still verifies; and after
  a digest failure the true message still verifies and records
  both nonces. No source change: the combination was untested, not
  unimplemented; it is the replay-cache counterpart of the #767
  digest coverage and the digest counterpart of the #643
  per-label replay coverage.

- Benchmark row for `fromNodeRequest` x `verifyAllLabels` x
  trailers (backlog #773): `bench/bench.ts` adds
  `benchmarkFromNodeRequestVerifyAllLabelsTrailers` — a real
  loopback dual-signed POST (trailer label covering `@method` +
  `x-checksum;tr`, plain label covering `@method` only) whose
  trailer travels as a genuine HTTP trailer (chunked request +
  `addTrailers`, mixed-case name, so the measured pass also pays
  the adapter's lowercasing and raw-trailer precedence); every
  measured pass re-adapts the captured live request and pins
  both labels ok with their pinned keyids, the trailer label's
  `x-checksum;tr` coverage, and the plain label not claiming
  trailer coverage. Asserted outside timing: a forged trailer
  fails only the trailer label with `SIGNATURE_MISMATCH` while
  the plain label still verifies, and a request received without
  its trailers fails only the trailer label with
  `SIGNATURE_BASE_BUILD_FAILED` while the plain label still
  verifies. The README Benchmarks table is refreshed from this
  run. No source change: the combination was benched, not
  unimplemented; it is the bench variant of the #757 test
  coverage and the combination of the dual-label request row
  and the single-label trailer row.

- Test coverage for `verifyAllLabels` x `fromNodeRequest` x
  trailers x `JwksKeyStore` (backlog #769):
  `test/nodeHttpRequestVerifyAllLabelsTrailersJwks.test.ts` adds 4
  cases — a dual-signed request received through `fromNodeRequest`
  verifies both labels, each key resolved from its own
  offline-restored `JwksKeyStore`, with the merchant label binding
  `@method` + `x-checksum;tr` and the gateway plain label covering
  `@method` only; a tampered trailer fails only the merchant label
  with `SIGNATURE_MISMATCH` while the gateway label still verifies;
  a refresh that retires the merchant kid fails only the trailer
  label with `KEY_RESOLUTION_FAILED` while the gateway label still
  verifies; and the mirror retirement of the gateway kid fails
  only the plain label while the merchant trailer label still
  verifies. No source change: the combination was untested, not
  unimplemented; it is the trailer counterpart of the #759 JWKS
  coverage and the JWKS counterpart of the #757 trailer coverage.

- Test coverage for `verifyAllLabels` x `JwksKeyStore` x
  sha-256-only content-digest (backlog #767):
  `test/verifyAllLabelsJwksSha256Digest.test.ts` adds 4 cases — a
  dual-signed request whose signatures each resolve from their own
  offline-restored `JwksKeyStore` verifies both labels over the
  shared sha-256-only `Content-Digest` header (sha-512 absent, so
  the sha-256 fallback path is exercised, not the sha-512 path
  pinned in #751); a body swap after signing fails both labels
  with `BODY_DIGEST_MISMATCH` (not `SIGNATURE_MISMATCH`); a
  refresh that retires the merchant kid fails that label with
  `KEY_RESOLUTION_FAILED` while the gateway sha-256 label still
  verifies; and the combined retired-kid plus body-swap case
  keeps both codes exactly as in the single-failure cases, so a
  neighbour's key failure does not change the other label's
  digest failure code. No source change: the combination was
  untested, not unimplemented; it is the sha-256 counterpart of
  the #751 sha-512 coverage and the JWKS counterpart of the #730
  sha-256 fallback coverage.

- Test coverage for `verifyAllLabels` x `JwksKeyStore` x
  `expiredToleranceSecByLabel` (backlog #762):
  `test/verifyAllLabelsJwksExpiredToleranceByLabel.test.ts` adds 4
  cases — a dual-signed request whose signatures both expired 60s
  ago, each label's key resolved from its own offline-restored
  `JwksKeyStore`, verifies merchant `EXPIRED` at a 0s tolerance
  while gateway passes at 120s; expiry exactly at a 60s per-label
  tolerance passes through the JWKS resolvers; a JWKS refresh that
  re-publishes both signing kids leaves both tolerance verdicts
  unchanged (refresh does not reset the tolerance clock); and a
  refresh that retires the merchant kid fails that label with
  `KEY_RESOLUTION_FAILED` even at a generous 120s tolerance while
  the gateway label still passes. No source change: the combination
  was untested, not unimplemented; it is the tolerance counterpart
  of the `verifyAllLabelsJwksKeyResolvers` coverage and the JWKS
  counterpart of the `expiredToleranceSecByLabel` coverage.

- Test coverage for `verifyAllLabels` x `fromNodeRequest` x
  `JwksKeyStore` (backlog #759):
  `test/nodeHttpRequestVerifyAllLabelsJwks.test.ts` adds 4 cases —
  a dual-signed request adapted with `fromNodeRequest`, one label
  covering `@method` and the business header `x-event-type` and the
  other covering only `@method`, verifies both labels with each
  label's key resolved from its own offline-restored `JwksKeyStore`
  (snapshot restore, zero real network, fetch stub throws if ever
  called); a rotated merchant store retires the old kid so only the
  merchant label fails with `KEY_RESOLUTION_FAILED` while the
  gateway label still verifies; a mismatched gateway store key fails
  only the gateway label with `SIGNATURE_MISMATCH`; and a tampered
  `x-event-type` wire value fails only the covering merchant label
  while the gateway label still verifies. No source change: the
  combination was untested, not unimplemented; it is the JWKS
  counterpart of the #747 dual-signed request coverage and the
  adapter counterpart of the `verifyAllLabelsJwksKeyResolvers`
  coverage.

- Test coverage for `verifyAllLabels` x `fromNodeRequest` x
  trailers (backlog #757):
  `test/nodeHttpRequestVerifyAllLabelsTrailers.test.ts` adds 5 cases —
  a dual-signed request adapted with `fromNodeRequest`, one label
  covering `@method` and `x-checksum;tr` and the other covering
  only `@method`, verifies both labels with their own keyids and
  covered components; a tampered trailer fails only the trailer
  label with `SIGNATURE_MISMATCH` while the plain label still
  verifies; a missing trailer fails only the trailer label with
  `SIGNATURE_BASE_BUILD_FAILED` while the plain label still
  verifies; the same dual verifies through the `rawTrailers` path;
  and a rotated trailer key fails only the trailer label while the
  plain label still verifies. No source change: the combination was
  untested, not unimplemented; it is the trailer counterpart of
  the #747 dual-signed request coverage and the multi-label
  counterpart of the single-label `nodeHttpTrailers` coverage.

- Benchmark for `verifyAllLabels` x `JwksKeyStore` x
  `replayCacheByLabel` (backlog #753): `bench/bench.ts` adds
  `benchmarkVerifyAllJwksReplayCacheByLabel` — a dual-label fixture
  signed outside timing with `created` pinned, the same bare nonce
  in both labels, and each party's public key in its own
  offline-restored `JwksKeyStore`; each measured op verifies the
  dual twice against fresh per-label `ReplayCache` instances
  (first call both labels ok with their pinned keyids and each
  cache holding exactly one entry, second call both labels
  `NONCE_REPLAY` with neither cache growing), with a
  merchant-replay-only split, a rotated-merchant-key
  `KEY_RESOLUTION_FAILED` half, and cross-kid isolation pinned
  outside timing. The new row measures ~1,456 ops/sec
  (686.60 µs/op) on this run (Node v24.22.1); the README
  Benchmarks table is refreshed from the same run (99 → 100
  rows) and the intro list gains per-label JWKS key-resolution
  plus replay-cache verification. No source change: the
  combination was unmeasured, not unimplemented; it is the
  bench variant of the #742 test combination and the three-way
  counterpart of the `JwksKeyStore` and `replayCacheByLabel`
  rows.

- Benchmark for `fromNodeRequest` x `verifyAllLabels` dual-signed
  requests (backlog #752): `bench/bench.ts` adds
  `benchmarkFromNodeRequestVerifyAllLabels` — a real loopback server
  receives one dual-signed POST (merchant first, gateway appended),
  buffers the body, and answers 200; each measured op re-adapts the
  captured live request with `fromNodeRequest` and verifies both
  labels with `verifyAllLabels`, self-checked every pass against
  both labels ok with their pinned keyids, with a tampered gateway
  signature pinned outside timing to fail only that label with
  `SIGNATURE_MISMATCH` while merchant still verifies. The new row
  measures ~3,038 ops/sec (329.12 µs/op) on this run (Node v24.22.1);
  the README Benchmarks table is refreshed from the same run
  (98 → 99 rows) and the intro list gains dual-label request
  verification. No source change: the combination was unmeasured,
  not unimplemented; it is the bench variant of the #747 test
  coverage and the request-side mirror of the #743 dual-signed
  response row.

- Test coverage for `verifyAllLabels` x content-digest x
  `JwksKeyStore` per-label resolvers (backlog #751):
  `test/verifyAllLabelsContentDigestJwks.test.ts` adds 6 cases —
  dual labels each resolve through their own offline-restored
  `JwksKeyStore` and both cover `content-digest`; a body swapped
  after signing fails both labels as `BODY_DIGEST_MISMATCH` (not a
  key failure); a gateway label minted over a different body's
  digest fails alone with `SIGNATURE_MISMATCH` while merchant
  still verifies; a merchant key rotated out of its store fails
  alone with `KEY_RESOLUTION_FAILED` while the gateway digest
  label still verifies; a stale gateway snapshot still resolves
  with no fetch attempted and its digest label still verifies;
  and a sha-256-only dual via per-label stores verifies via the
  sha-256 fallback. No source change: the combination was
  untested, not unimplemented; it is the three-way counterpart
  of the #730 content-digest and #733/#742 JWKS coverage.

- Test coverage for `verifyAllLabels` x `fromNodeRequest`
  dual-signed requests (backlog #747):
  `test/nodeHttpRequestVerifyAllLabels.test.ts` adds 6 cases — a
  dual-signed request verifies both labels through the adapter with
  each label's pinned keyid echoed, a real loopback server receives a
  dual-signed POST and verifies both labels after buffering the body,
  a tampered gateway signature fails only the gateway label with
  `SIGNATURE_MISMATCH` while merchant still verifies, a gateway label
  minted over a different body fails alone the same way (the wire
  carries a single `content-digest` header, so per-label divergence
  is built in signing history, as in the #730 case), each label is
  checked against its own key (a stranger gateway key fails only the
  gateway label), and the single-label `verifyRequest` control path
  through the adapter is unchanged. No source change: the combination
  was untested, not unimplemented; the request side is the symmetric
  counterpart of the #737 `fromNodeResponse` coverage.

- Benchmark row for `fromNodeResponse` x `verifyAllLabels`
  dual-signed responses (backlog #743): `bench/bench.ts` gains
  `benchmarkFromNodeResponseVerifyAllLabels`, measuring the
  client-side `fromNodeResponse` + `verifyAllLabels` path over one
  real loopback-signed 200 settlement response (merchant first,
  gateway appended, each label covering `@status` only, exactly as
  the #737 test signs it). One measured op adapts the captured
  live response and verifies both labels, re-pinning both results
  ok, in wire order, with each label's pinned keyid echoed.
  Asserted outside timing: the captured dual-signed response
  verifies both labels, and a divergent pair (merchant signed over
  status 200, gateway over status 500, wire headers merged as the
  #737 test merges them) fails only the gateway label with
  `SIGNATURE_MISMATCH` while merchant still verifies. The README
  Benchmarks table is refreshed from this run's real output (98
  rows, 2026-10-30, Node v24.22.1), with the new row at ~1,366
  ops/sec (732.06 µs/op); the P-384 / P-521 notes under the table
  are re-based on this run's numbers too. No source change: the
  combination was unmeasured on the bench side, not unimplemented.

- Test coverage for `verifyAllLabels` x `replayCacheByLabel` x
  `JwksKeyStore` per-label resolvers (backlog #742):
  `test/verifyAllLabelsReplayCacheJwks.test.ts` adds 6 cases — a
  dual-signed request resolves each label through its own
  offline-restored `JwksKeyStore` and records the same bare nonce
  once per label (cross-kid isolation re-pinned); re-verifying the
  same request replays in each label's own store; a nonce pre-seeded
  in only the merchant store replays for merchant but stays fresh
  for gateway; a merchant kid rotated out by a stubbed refresh
  fails only that label with `KEY_RESOLUTION_FAILED` while gateway
  still verifies, records nothing for merchant, and on a second
  attempt gateway replays while merchant still fails resolution; a
  stale gateway snapshot still resolves, records, and replays; and
  per-label replay TTLs (60s merchant, 3600s gateway) expire
  independently under per-label resolvers. Pure test addition: no
  source change, since the combination was untested, not
  unimplemented. Zero real network throughout.

- Test coverage for `verifyAllLabels` x `fromNodeResponse` dual-signed
  responses (backlog #737): `test/nodeHttpResponseVerifyAllLabels.test.ts`
  adds 6 cases — a dual-signed response verifies both labels through
  the adapter (each keyid echoed, `@status` in both covered lists), a
  real loopback server dual-signs a response verified end-to-end by
  an `http.get` client, a label minted over a different status fails
  alone with `SIGNATURE_MISMATCH` while the other label still
  verifies, a wrong per-label key fails only that label, a bound
  request is attached and a `;req` component binds for both labels,
  and a status-less dual-signed response still fails fast in the
  adapter. Pure test addition: no source change, since the
  combination was untested, not unimplemented.


- Benchmark row for `verifyAllLabels` x content-digest
  (backlog #736): `bench/bench.ts` gains
  `benchmarkVerifyAllContentDigest`, measuring `verifyAllLabels`
  with both labels covering `content-digest` over the one wire
  sha-512 digest header the first signature minted (the appended
  second signature keeps that header, it mints no second one).
  One measured op verifies the dual-label fixture and re-pins
  both results ok, each keyid echoed, and `content-digest` in
  both labels' covered lists. The two tamper dimensions are
  asserted outside timing, exactly as the #730 tests pin them:
  a body swap fails both labels exactly `BODY_DIGEST_MISMATCH`
  with the pinned reason, and a digest-header swap to another
  body's digest fails both labels exactly `SIGNATURE_MISMATCH`
  with the pinned reason. The README Benchmarks table is
  refreshed from this run's real output (97 rows, 2026-10-30,
  Node v24.22.1), with the new row at ~2,565 ops/sec
  (389.90 µs/op). No source change: the combination was
  unmeasured on the bench side, not unimplemented.

- Benchmark row for `verifyAllLabels` x `JwksKeyStore` per-label
  resolvers (backlog #733): `bench/bench.ts` gains
  `benchmarkVerifyAllJwksKeyStores`, measuring `verifyAllLabels`
  with each label resolving through its own offline-restored
  `JwksKeyStore` (snapshot restore, fetch throws if called, zero
  network). One measured op verifies three duals: the fresh dual
  (both labels ok, each keyid echoed); the rotated dual, verified
  against a merchant store whose snapshot holds only the rotated
  kid (merchant exactly `KEY_RESOLUTION_FAILED` with the pinned
  reason while the gateway still verifies); and the stale dual,
  verified against a gateway store past its 300s TTL (clock pinned
  1000s past the fetch time, `isStale()` re-pinned true on every
  pass) that still resolves. The cross-kid isolation half
  (neither store resolves the other party's kid) is asserted
  outside timing. The README Benchmarks table is refreshed from
  this run's real output (96 rows, 2026-10-30, Node v24.22.1),
  with the new row at ~1,185 ops/sec (843.94 µs/op). No source
  change: the combination was unmeasured on the bench side, not
  unimplemented.

- `verifyAllLabels` x content-digest covered-component coverage
  (backlog #730): `test/verifyAllLabelsContentDigest.test.ts` adds 8
  cases combining the two previously separate surfaces — a dual
  sha-512 dual-label request verifying with `content-digest` in
  both labels' covered lists; a post-signing body swap failing
  both labels exactly `BODY_DIGEST_MISMATCH` (not masked as a
  signature failure); a digest-header swap failing both labels
  exactly `SIGNATURE_MISMATCH` (crypto is checked before the body
  binding); a label minted over a different body's digest failing
  alone with `SIGNATURE_MISMATCH` while the other label verifies
  (the wire header is shared, so per-label divergence is built in
  signing history); a sha-256-only dual verifying via the
  sha-256 fallback; a both-algorithms header whose sha-512 entry
  is of another body failing both labels `BODY_DIGEST_MISMATCH`
  even though its sha-256 entry matches (sha-512 wins); an
  `addSignature`-appended second label covering the same wire
  digest and verifying; and a label not covering
  `content-digest` still failing `BODY_DIGEST_MISMATCH` on a body
  swap, since the verifier checks the body against the wire
  digest whenever the header is present. Pure test addition: no
  source change, since the combination was untested, not
  unimplemented.

- `verifyAllLabels` x per-label age window + per-label replay cache
  coverage (backlog #727):
  `test/replayCacheByLabelMaxAgeByLabel.test.ts` adds 6 cases
  combining the two previously separate surfaces — fresh dual-label
  verification recording into each label's own store; re-verification
  replaying in both labels; a seen nonce past the merchant 60s
  window reporting `SIGNATURE_TOO_OLD` (age checked before the
  replay cache) while the gateway label reports `NONCE_REPLAY`,
  with the age failure leaving the merchant store's counters
  untouched; the window boundary being inclusive (`>` not `>=`)
  with one second past it aging out only the tight label; a replay
  in one label not failing the other; and an age failure recording
  nothing, so the same nonce verifies fresh later. Pure test
  addition: no source change, since the combination was untested,
  not unimplemented.

- `verifyAllLabels` x `JwksKeyStore` per-label resolver coverage
  (backlog #724): `test/verifyAllLabelsJwksKeyResolvers.test.ts` adds
  4 cases combining the two previously separate surfaces — each label
  resolving through its own offline-restored `JwksKeyStore` (passed
  by reference as `store.resolve`, with keyid echo and cross-kid
  isolation); a rotation refresh retiring the merchant kid so that
  label fails exactly `KEY_RESOLUTION_FAILED` while the gateway
  label still verifies; a stale-but-serving snapshot past its TTL
  that still resolves with no fetch attempted; and a third label
  absent from the `keyResolvers` map falling back to the global
  `keyResolver`. Pure test addition: no source change, since the
  combination was untested, not unimplemented.

- Benchmark row for per-label candidate keys x per-label freshness
  window verification (backlog #721): `bench/bench.ts` gains
  `benchmarkVerifyAllCandidateKeysMaxAgeByLabel`, measuring
  `verifyAllLabels` with the merchant label mapped to both
  `candidateKeysByLabel` ([old, new] rotation) and
  `maxSignatureAgeSecByLabel` (300s tight window) and the gateway
  label mapped to a single-element candidate list (the static-key
  equivalent, since `candidateKeysByLabel` is mutually exclusive
  with `keys` — the correction backlog #712 recorded) and a 7200s
  wide window. One measured op verifies five duals: the in-window
  new-key dual (both labels ok, each keyid echoed, the merchant
  found at the second candidate); the in-window old-key dual
  (both labels ok, proving list membership survives the tight
  window); the merchant-expired dual (merchant exactly
  `SIGNATURE_TOO_OLD` with the pinned 3600s/300 reason while the
  gateway still verifies); the both-expired dual (both labels
  exactly `SIGNATURE_TOO_OLD` with their pinned 8000s reasons);
  and the in-window retired-key dual (merchant exactly
  `SIGNATURE_MISMATCH` while the gateway still verifies). The
  swapped-window isolation half, the key-source-but-no-window
  acceptance half, and the illegal shapes (empty candidate list,
  negative window, `candidateKeysByLabel` + `keys` mutual
  exclusion) are asserted outside timing. The README Benchmarks
  table is refreshed from this run's real output (95 rows,
  2026-10-30, Node v24.22.1), with the new row at ~436.0 ops/sec
  (2293.77 µs/op). No source change: the combination was
  unmeasured on the bench side, not unimplemented.
- Combination test for per-label replay cache x per-label tag
  requirement (backlog #718): `test/replayCacheByLabelRequireTag.test.ts`
  adds 6 cases for `verifyAllLabels` with the merchant label on its
  own replay store (`replayCacheByLabel`) and requiring a tag
  (`requireTagByLabel`) and the gateway label with neither — a tagged
  first-seen nonce passes both labels and echoes tag + nonce, the
  same nonce replayed with its tag intact fails exactly
  `NONCE_REPLAY` while the gateway still verifies, a tag-less
  merchant fails exactly `MISSING_TAG` (and an empty-string tag
  counts as missing) without entering the cache so the same nonce
  passes once tagged, the gateway reusing the merchant's nonce —
  before or after the merchant records it — is never affected by
  the merchant store, and a forged merchant signature (wrong key,
  with or without a tag) reports `SIGNATURE_MISMATCH` (crypto
  precedes the tag check, which precedes the cache). No source
  change: the combination was untested, not unimplemented.

- Combination test for per-label key resolvers x per-label nonce
  requirement (backlog #715): `test/keyResolversRequireNonceByLabel.test.ts`
  adds 10 cases for `verifyAllLabels` with the merchant label resolving
  through a rotating keystore (`keyResolvers`, old + current keyids)
  and requiring a nonce (`requireNonceByLabel`) and the gateway label
  verifying against a static key (`keys`) with no nonce requirement —
  the nonce-carrying merchant through either rotation key passes, a
  nonce-less merchant fails exactly `MISSING_NONCE` while the gateway
  still verifies, a rotated-out merchant keyid fails exactly
  `KEY_RESOLUTION_FAILED` while the gateway still verifies, a
  merchant that is both unresolvable and nonce-less reports
  `KEY_RESOLUTION_FAILED` (resolution precedes the nonce check), a
  forged nonce-less merchant reports `SIGNATURE_MISMATCH` (crypto
  precedes the nonce check), and a nonce on the unrequired gateway is
  tolerated and echoed. Illegal combination shapes (non-function
  resolver entry, non-boolean nonce-map entry, the same label in both
  `keys` and `keyResolvers`) throw configuration errors naming the
  label. No source change: the combination was untested, not
  unimplemented.

- Combination test for per-label candidate keys x per-label freshness
  window (backlog #712): `test/candidateKeysByLabelMaxAgeByLabel.test.ts`
  adds 7 cases for `verifyAllLabels` with the merchant label on a
  single fixed key and a tight 300s window and the gateway label on a
  rotating [old, new] HMAC secret list and a wide 7200s window — the
  new key in-window and the old key inside the rotation window both
  pass; a 1h-old signature fails the merchant label with exactly
  `SIGNATURE_TOO_OLD` while the gateway still passes; out-of-window
  signatures are rejected for both labels whichever rotation key
  signed them; a retired key is rejected with `SIGNATURE_MISMATCH`
  even inside the window; and swapped windows prove neither label's
  window leaks into the other. Illegal combination shapes (empty
  candidate list, negative window, candidate keys mixed with `keys`)
  throw configuration errors naming the label. No source change: the
  combination was untested, not unimplemented.

- Benchmark row for per-label keyid pinning x nonce requirement
  verification (backlog #709): `bench/bench.ts` gains
  `benchmarkVerifyAllExpectedKeyIdsRequireNonceByLabel`, measuring
  `verifyAllLabels` with the merchant label mapped to both
  `expectedKeyIds` and `requireNonceByLabel` and the gateway label
  mapped only to `expectedKeyIds` — the combination test (#702)
  pins, so neither map joins the `keys`/`keyResolver`/`candidateKeys`
  mutual-exclusion rules and no configuration error fires. One
  measured op verifies three duals: the pinned nonce-carrying dual
  (both labels ok, merchant nonce returned, each keyid echoed at its
  pinned value); the pinned nonce-less-merchant dual (merchant exactly
  `MISSING_NONCE` with the pinned reason while the gateway still
  verifies); and the wrong-keyid nonce-carrying dual (merchant exactly
  `KEYID_MISMATCH` with the pinned reason while the gateway still
  verifies). The unmapped-label fallback to the global `expectedKeyId`
  with no nonce requirement, the wrong-global-pin fallback half, the
  same nonce-less dual's acceptance with no option passed, and an
  explicit `merchant: false` map entry are asserted outside timing.
  The README Benchmarks table is refreshed from this run's real
  output (94 rows, 2026-10-29, Node v24.22.1), with the new row at
  ~198.3 ops/sec (5042.56 µs/op). No source change: the combination
  was untested on the bench side, not unimplemented.
- Combination test for per-label key resolvers x tag requirement
  (backlog #705): `test/keyResolversRequireTagByLabel.test.ts`
  adds 8 cases for `verifyAllLabels` with each label resolving
  through its own keystore (`keyResolvers`) and carrying its own
  application tag (`requireTagByLabel` + `expectedTags`) — both
  labels pass with tags and keyids echoed, a merchant replaying
  the gateway tag (and symmetrically a gateway replaying the
  merchant tag) fails exactly `TAG_MISMATCH` while the other label
  still verifies, a tag-less merchant under presence-only options
  fails exactly `MISSING_TAG`, a key rotated out of either
  keystore fails exactly `KEY_RESOLUTION_FAILED` while the other
  label still verifies, a label absent from both maps falls back
  to the global `keyResolver` with no tag requirement, and a
  label that is both unresolvable and wrongly tagged reports the
  resolution failure (resolution precedes the tag checks). Source
  unchanged: the combination was previously untested, not
  unimplemented. Test count moves 1104 → 1112.
- Combination test for per-label keyid pinning x nonce requirement
  (backlog #702): `test/expectedKeyIdsRequireNonceByLabel.test.ts`
  adds 8 cases for `verifyAllLabels` with the merchant label pinned
  (`expectedKeyIds`) and nonce-required (`requireNonceByLabel`) and
  the gateway label pinned but nonce-free — both labels pass, a
  nonce-less merchant fails exactly `MISSING_NONCE`, a wrong-keyid
  merchant fails exactly `KEYID_MISMATCH`, a merchant violating
  both reports the keyid code (keyid check precedes the nonce
  check), simultaneous per-label failures keep their own codes, an
  empty-string nonce counts as missing, and labels absent from both
  maps fall back to the global `expectedKeyId` with no nonce
  requirement. Source unchanged: the combination was previously
  untested, not unimplemented. Test count moves 1096 → 1104.
- Benchmark row for per-label candidate-keys x tag-presence
  verification (backlog #692): `bench/bench.ts` gains
  `benchmarkVerifyAllCandidateKeysRequireTagByLabel`, measuring
  `verifyAllLabels` with the merchant label mapped to a
  `candidateKeysByLabel` rotation list [old, new] and the gateway
  label resolving through the disjoint `keys` map, under a global
  `requireTag: true` with an explicit per-label opt-out
  (`requireTagByLabel: { gateway: false }`) for the tag-less legacy
  gateway — the disjoint key sources the combination test (#618)
  pins, so no mutual-exclusion error fires. One measured op
  verifies four duals: the new-key tagged dual (both labels ok,
  merchant tag returned, merchant key found at the second
  candidate); the old-key tagged dual (both labels ok inside the
  rotation window); the new-key tag-less-merchant dual (merchant
  exactly `MISSING_TAG` with the pinned reason while the gateway
  still verifies); and the retired-key tagged dual (merchant
  exactly `SIGNATURE_MISMATCH` while the gateway still verifies,
  proving a tag cannot rescue a key the rotation list no longer
  contains). The opt-in default, an explicit `merchant: false`
  map entry, and the global flag rejecting the tag-less gateway
  when the opt-out is dropped are asserted outside timing. The
  README Benchmarks table is refreshed from this run's real
  output (93 rows, 2026-10-29), with the new row at ~101.2
  ops/sec (9879.20 µs/op). No source change: the combination was
  untested on the bench side, not unimplemented.

- Benchmark row for per-label nonce-presence x freshness-window
  verification (backlog #691): `bench/bench.ts` gains
  `benchmarkVerifyAllRequireNonceMaxAgeByLabel`, measuring
  `verifyAllLabels` with the merchant label mapped to both
  `requireNonceByLabel` and `maxSignatureAgeSecByLabel` (60s window)
  and the gateway label mapped to neither (3600s window). One
  measured op verifies four duals: the fresh nonce-carrying dual
  (both labels ok, merchant nonce returned); the fresh
  nonce-less-merchant dual (merchant exactly `MISSING_NONCE` with
  the pinned reason while the gateway still verifies); the old
  nonce-carrying dual (merchant exactly `SIGNATURE_TOO_OLD` with
  the pinned reason while the gateway still verifies); and the old
  nonce-less-merchant dual (merchant exactly `SIGNATURE_TOO_OLD`,
  pinning that the age check precedes the nonce-presence check,
  the precedence backlog #642 tested). The opt-in default and an
  explicit `merchant: false` map entry are asserted outside timing.
  The README Benchmarks table is refreshed from this run's real
  output (92 rows, 2026-10-29), with the new row at ~761.1
  ops/sec (1313.94 µs/op). No source change: the combination was
  untested on the bench side, not unimplemented.

- Orthogonal-combination tests for per-label algorithm fallback x
  candidate keys (backlog #690):
  `test/algFallbackByLabelCandidateKeysByLabel.test.ts` pins
  `verifyAllLabels` with the merchant label mapped to both an
  `algFallbackByLabel` strategy and a `candidateKeysByLabel` rotation
  list, and the gateway label mapped to neither — a pairing the
  existing per-label tests never made. The fallback is inferred per
  candidate inside the rotation walk: a no-`alg` P-256 merchant wire
  passes on the second candidate (after the ed25519 candidate
  mismatches) and reports `ecdsa-p256-sha256`, and passes on the
  first candidate when the list order is reversed; a retired P-256
  wire with both dimensions exhausted reports `SIGNATURE_MISMATCH`
  while the gateway passes; the same new-key wire under a strict
  merchant never infers and fails against every candidate; an infer
  walk advances past a mismatching secret candidate to the real
  ed25519 key, while the strict walk stops at the secret candidate's
  `VERIFICATION_ERROR` and never tries the real key, pinning that
  only `SIGNATURE_MISMATCH` advances the walk. No source change:
  the combination was untested, not unimplemented. The README test
  count moves 1090 → 1096.

- Orthogonal-combination tests for per-label candidate keys x required
  nonce (backlog #689):
  `test/candidateKeysByLabelRequireNonceByLabel.test.ts` pins
  `verifyAllLabels` with the merchant label mapped to both a rotating
  candidate-key list and a nonce requirement, and the gateway label
  mapped to neither — a pairing the existing per-label tests never
  made. A rotated merchant key carrying a nonce verifies while the
  nonce-less static gateway passes; a nonce-less merchant signature
  from a valid rotated key reports `MISSING_NONCE` while the gateway
  passes; the old rotation key with a nonce still verifies; a retired
  key carrying a nonce reports `SIGNATURE_MISMATCH`, so the nonce
  dimension cannot mask a key failure; and a forged nonce-less
  merchant signature from a retired key reports `SIGNATURE_MISMATCH`
  rather than `MISSING_NONCE`, pinning that the cryptographic check
  runs before the nonce presence check. Global true plus a mapped
  `false` gateway leaves only the merchant checked. No source change:
  the combination was untested, not unimplemented. The README test
  count moves 1084 → 1090.

- Per-label candidate-keys plus key-id-pinning benchmark (backlog #688):
  `bench/bench.ts` gains `benchmarkVerifyAllCandidateKeysExpectedKeyIds`,
  measuring `verifyAllLabels` with `candidateKeysByLabel` (merchant:
  [old, new]) combined with `expectedKeyIds` (merchant: new-kid,
  gateway: gateway-kid) and the gateway resolving through `keys` — the
  disjoint per-label key sources the combination test (#627) pins. One
  measured op verifies four dual-label fixtures: the new-key dual
  (both labels ok, keyids echoing their pins, merchant found at the
  second candidate), the old-key dual re-pinned to the old key's keyid
  (both labels ok), the wrong-kid dual (merchant `KEYID_MISMATCH`
  with the pinned reason, gateway ok), and the retired-key dual
  re-pinned to the retired key's keyid (merchant `SIGNATURE_MISMATCH`,
  gateway ok). No-pinning acceptance, the global `expectedKeyId`
  fallback (and its wrong-global failure mode), and the same-label
  `candidateKeysByLabel` + `keys` mutual-exclusion error are pinned
  outside timing. The README Benchmarks table is refreshed from this
  run (new row: ~446.0 ops/sec, 2241.96 µs/op, Node v24.22.1 / AMD
  EPYC 9D25 shared host). No test count change: the bench adds no
  tests.

- Per-label dual-required freshness-existence benchmark (backlog #678):
  `bench/bench.ts` gains `benchmarkVerifyAllRequireCreatedExpiresByLabel`,
  measuring `verifyAllLabels` with `requireCreatedByLabel` /
  `requireExpiresByLabel` both mapped `true` on the merchant label and the
  gateway label mapped on neither (globals unset) — one measured op
  verifies four dual-label fixtures: the fully dated dual, the
  no-created-merchant dual (`MISSING_CREATED`), the no-expires-merchant
  dual (`MISSING_EXPIRES`), and the undated-gateway dual (both labels
  ok). A both-missing merchant dual reporting `MISSING_CREATED` first,
  no-option acceptance of all undated duals, and explicit `false` map
  entries letting them through are pinned outside timing. The README
  Benchmarks table is refreshed from this run (new row: ~793.7 ops/sec,
  1259.86 µs/op, Node v24.22.1 / AMD EPYC 9D25 shared host). No test
  count change: the bench adds no tests.

- Orthogonal-combination tests for per-label required created x
  maximum signature age (backlog #677):
  `test/requireCreatedMaxAgeByLabel.test.ts` pins `verifyAllLabels`
  with the merchant label mapped to both time checks
  (`requireCreatedByLabel` plus a narrow
  `maxSignatureAgeSecByLabel` window) and the gateway label mapped
  to neither — a pairing the existing per-label freshness tests
  never made. A merchant signature missing `created` reports
  `MISSING_CREATED` while a gateway signature missing the same
  field passes; a 1-hour-old merchant signature against a 300s
  window reports `SIGNATURE_TOO_OLD` while the same-age gateway
  signature passes; an undated merchant signature under both maps
  reports `MISSING_CREATED` first, never `SIGNATURE_TOO_OLD`
  (the age check bypasses undated signatures and the presence
  check runs first, so the two dimensions cannot be violated at
  once); a fresh merchant and an undated gateway both pass; a
  forged undated merchant signature still reports
  `SIGNATURE_MISMATCH`, pinning that the cryptographic check runs
  before the presence checks; global true plus mapped false on
  the gateway leaves only the merchant checked; and the 300s
  window boundary is inclusive under the combination (exactly
  300s old passes, 301s old fails). No source change: the
  combination was untested, not unimplemented. The README test
  count moves 1077 → 1084.

- Orthogonal-combination tests for per-label required created x
  required expires (backlog #675):
  `test/requireCreatedExpiresByLabel.test.ts` pins `verifyAllLabels`
  with the merchant label mapped to both requirements and the
  gateway label mapped to neither — a pairing the existing
  per-label freshness tests never made (they pair one requirement
  per label). A merchant signature missing only `created` reports
  `MISSING_CREATED` while a gateway signature missing the same
  field passes; missing only `expires` is the mirror image with
  `MISSING_EXPIRES`; missing both reports `MISSING_CREATED` first
  (the global pair's check order); a fully dated merchant and a
  fully undated gateway both pass; a forged merchant signature
  missing both still reports `SIGNATURE_MISMATCH`, pinning that
  the cryptographic check runs before the presence checks; and
  global true plus mapped false on the gateway on both axes
  leaves only the merchant checked. No source change: the
  combination was untested, not unimplemented. The README test
  count moves 1071 → 1077.

- Benchmark `;tr` trailer verification row (backlog #673):
  `bench/bench.ts` adds `benchmarkVerifyNodeRequestTrailer`, the
  request-side mirror of the `fromNodeResponse` adapt+verify row —
  one measured op adapts a Node-shaped incoming double carrying
  a mixed-case `x-checksum` trailer and verifies a signature
  covering `x-checksum;tr` alongside `@method`/`@authority`/`@path`
  (200 warmup + 3000 timed iterations, the per-label bench caliber),
  asserting the adapted trailer value and a passing verification
  on every pass; self-checks outside timing pin a forged trailer
  (`SIGNATURE_MISMATCH`), a dropped trailer failing closed
  (`SIGNATURE_BASE_BUILD_FAILED`), and raw trailers beating a stale
  parsed-trailers object. The row measured ~6,436 ops/sec
  (~155.37 µs/op) in this run, and the README Benchmarks table is
  refreshed wholesale from that same run (88 rows → 89 rows, the
  new row included) with a prose note for the new row.

- CLI demo `;bs` byte-sequence segment (backlog #670): `src/demo.ts`
  closes with a section signing `x-charge-ref: "ch_42, settled "`
  while covering `x-charge-ref;bs` — the original request verifies,
  the rebuilt signature base contains the pinned byte-sequence line
  `"x-charge-ref";bs: :Y2hfNDIsIHNldHRsZWQg:`, a one-byte change
  fails with `SIGNATURE_MISMATCH`, and stripping the trailing space
  (which plain normalization would erase) also fails with
  `SIGNATURE_MISMATCH`; the segment states honestly that `;bs`
  changes only the serialization, not where the value comes from.
  The README test count moves 1069 → 1071.

- CLI demo `@query-param` segment (backlog #667): `src/demo.ts`
  closes with a section signing `?a=1&b=2` while covering only
  `@query-param;name="a"` — the original request verifies, changing
  only the unbound `b` still verifies, and changing the bound `a`
  fails with `SIGNATURE_MISMATCH`; the segment states the exact-match,
  no-normalization limitation honestly. The README test count moves
  1067 → 1069.

- Orthogonal-combination tests for per-label expiry tolerance x
  maximum signature age (backlog #664):
  `test/expiredMaxAgeByLabel.test.ts` pins `verifyAllLabels` with
  the merchant label mapped to a 0s expiry tolerance and a 60s
  maximum age and the gateway label mapped to a 120s tolerance and
  a 3600s window: a signature expired 60s ago reports `EXPIRED`
  for the merchant and passes for the gateway — even though the
  merchant also violates its 60s age window, pinning that the
  expiry check runs before the maximum-age check; a 300s-old but
  unexpired signature reports `SIGNATURE_TOO_OLD` for the merchant
  only; fresh signatures pass both labels; a gateway-only expiry
  failure does not mask a passing merchant; expiry exactly at the
  gateway tolerance and age exactly at the merchant window both
  still pass (strict-greater comparisons). The README test count
  moves 1061 → 1067.

- Orthogonal-combination tests for per-label clock skew x required
  components (backlog #663): `test/clockSkewRequiredComponentsByLabel.test.ts`
  pins `verifyAllLabels` with the merchant label mapped to a 5s clock
  tolerance and an `@path` coverage requirement and the gateway label
  mapped to a 300s tolerance and a `content-digest` requirement, both
  signatures 120s in the future: a future-created merchant signature
  missing `@path` reports `MISSING_REQUIRED_COMPONENT` (the policy
  gate runs before the clock window), the same signature with
  components complete reports `CREATED_IN_FUTURE`, each label reports
  its own dimension with no cross-label masking, a missing component
  beats a bad signature (gate before cryptography), and a bad
  signature beats the clock code (clock window after cryptography).
  The README test count moves 1056 → 1061.

- Orthogonal-combination tests for per-label replay cache x nonce
  requirement (backlog #662): `test/replayCacheByLabelRequireNonceByLabel.test.ts`
  requirement (backlog #662): `test/replayCacheByLabelRequireNonceByLabel.test.ts`
  pins `verifyAllLabels` with the merchant label mapped to its own
  `ReplayCache` and to `requireNonceByLabel: true` while the gateway
  label is mapped to neither: the same nonce passes both labels on
  first presentation and then replays only for the merchant; the
  gateway's nonce reuse never pollutes the merchant store; a
  nonce-less (or empty-string) merchant signature reports
  `MISSING_NONCE` — never `NONCE_REPLAY`, since there is no nonce to
  look up — and pollutes nothing, so a later well-formed nonce still
  passes; a forged merchant signature reports `SIGNATURE_MISMATCH`
  ahead of both checks and records nothing; and a mapped
  `requireNonceByLabel: false` relaxes a global requirement for the
  gateway alone while the merchant store still binds. The README
  test count moves 1049 → 1056.

- CLI demo section for per-label maximum signature age (backlog #661):
  `src/demo.ts` now demonstrates `verifyAllLabels` with
  `maxSignatureAgeSecByLabel` over a dual ed25519 fixture whose
  merchant and gateway signatures are both 300s old: the merchant
  label alone fails with `SIGNATURE_TOO_OLD` under its 60s window
  while the gateway label verifies under its 3600s window,
  proving one global window cannot split them. The same fixture
  re-verified under a global `maxSignatureAgeSec` of 3600s plus a
  merchant-only map still fails the merchant label under its
  mapped window while the gateway label verifies by falling back
  to the global window, proving an unmapped label falls back to
  the global window rather than skipping the age check. The demo
  asserts every outcome, code, reason and keyid and fails
  (non-zero exit) if any fixture breaks;
  `test/demo.test.ts` gains two tests pinning the same shapes
  and the printed lines (the per-label replay-cache segment's
  closing-lines assertion now points at the new closing segment).
  The README test count moves 1047 → 1049.

- Benchmark row for per-label replay cache (backlog #660):
  `bench/bench.ts` now measures `verifyAllLabels` with
  `replayCacheByLabel` over a dual ed25519 fixture whose merchant and
  gateway signatures carry the same bare nonce string: one measured op
  verifies the dual twice against fresh per-label caches (first call
  records the nonce in each store, both labels ok; second call is
  replay-rejected in both stores with `NONCE_REPLAY`), with the
  shared-global-cache contrast, the unmapped-label global fallback,
  and the no-cache default asserted outside timing. The README
  Benchmarks table is refreshed from this run (new row
  ~565.6 ops/sec, Node v24.22.1, shared host).

- CLI demo section for per-label replay cache (backlog #659):
  `src/demo.ts` now demonstrates `verifyAllLabels` with
  `replayCacheByLabel` over a dual ed25519 fixture whose
  merchant and gateway signatures carry the same bare nonce
  string (each party mints nonces in its own namespace): the
  merchant store is pre-seeded with that nonce before the dual
  verification, so the merchant label alone fails with
  `NONCE_REPLAY` (its second presentation) while the gateway
  label passes (its first presentation in its own store),
  proving the stores partition the nonce namespace per label
  rather than sharing one bare-nonce namespace. The same
  fixture re-verified under a single shared global
  `replayCache` with no map passes the merchant label and
  fails the gateway label with `NONCE_REPLAY`, proving the
  shared contract is unchanged and that a label with no map
  entry falls back to the global store. The demo asserts
  every outcome, code, reason, keyid and nonce and fails
  (non-zero exit) if any fixture breaks;
  `test/demo.test.ts` gains two tests pinning the same
  shapes and the printed lines (the per-label algorithm
  fallback segment's closing-lines assertion now points at
  the new closing segment). The README test count moves
  1045 → 1047.
- CLI demo section for per-label algorithm fallback (backlog #658):
  `src/demo.ts` now demonstrates `verifyAllLabels` with
  `algFallbackByLabel` over a dual-label fixture with neither
  signature carrying an `alg` parameter (a foreign-signer shape,
  hand-built because `signRequest` always emits `alg`): a fresh
  P-256 merchant key pair plus a fixed 32-byte HMAC gateway
  secret, verified under a global `algFallback: "infer"` plus
  `algFallbackByLabel: { merchant: "infer", gateway: false }`,
  so the merchant label verifies as `ecdsa-p256-sha256` by
  inference while the gateway label alone fails with
  `VERIFICATION_ERROR` (the legacy default for a missing `alg`
  is `ed25519`, which the crypto layer rejects against a secret
  key). The same fixture re-verified under the global `"infer"`
  alone verifies both labels, proving a mapped `false`
  overrides the global strategy rather than being ignored,
  with a segment note that inference is key-shape inference
  only (an RSA key infers `rsa-pss-sha512`, never
  `rsa-v1_5-sha256`). The demo asserts every outcome, code,
  reason and algorithm and fails (non-zero exit) if any
  fixture breaks; `test/demo.test.ts` gains two tests pinning
  the same shapes and the printed lines (the per-label
  required components segment's closing-lines assertion now
  points at the new closing segment). The README test count
  moves 1043 → 1045.
- CLI demo section for per-label required components (backlog #657):
  `src/demo.ts` now demonstrates `verifyAllLabels` with
  `requiredComponentsByLabel` over a dual ed25519 fixture
  (both signatures covering `@method` and `@path` only):
  the merchant label verifies against its `@method`/`@path`
  requirement while the gateway label alone fails with
  `MISSING_REQUIRED_COMPONENT` against its
  `@method`/`content-digest` requirement, with a segment note
  that a coverage check runs before any crypto work, so a
  missing component is a policy rejection, not an
  authenticity verdict. The same fixture re-verified under a
  global `content-digest` requirement plus a per-label map
  (merchant to `@method`/`@path`, gateway to `[]`) verifies
  both labels, proving a mapped list replaces the global list
  rather than unioning with it, and that `[]` switches the
  check off for that label outright. The demo asserts every
  outcome, code, reason and keyid and fails (non-zero exit)
  if any fixture breaks; `test/demo.test.ts` gains two tests
  pinning the same shapes and the printed lines (the
  per-label expired tolerance segment's closing-lines
  assertion now points at the new closing segment). The
  README test count moves 1041 → 1043.
- CLI demo section for per-label expired tolerance (backlog #656):
  `src/demo.ts` now demonstrates `verifyAllLabels` with
  `expiredToleranceSecByLabel` over a dual ed25519 fixture
  (merchant tolerance 0s, gateway tolerance 120s, both signatures
  expired 60s before the verifier clock): the merchant label
  alone fails with `EXPIRED` while the gateway label
  still verifies, with a segment note that a grace period only
  widens the verifier-side past-expires window and never
  changes the signature itself, and that expired tolerance and
  clock-skew tolerance are two independent windows on the same
  verify chain. The demo asserts every outcome, code, reason
  and keyid and fails (non-zero exit) if any fixture breaks;
  `test/demo.test.ts` gains two tests pinning the same shapes
  and the printed lines (the per-label clock-skew segment's
  closing-lines assertion now points at the new closing
  segment). The README test count moves 1039 → 1041.
- CLI demo section for per-label clock-skew tolerance (backlog #655):
  `src/demo.ts` now demonstrates `verifyAllLabels` with
  `clockSkewToleranceSecByLabel` over a dual ed25519 fixture
  (merchant tolerance 5s, gateway tolerance 300s, both signatures
  created 120s ahead of the verifier clock): the merchant label
  alone fails with `CREATED_IN_FUTURE` while the gateway label
  still verifies, with a segment note that a tolerance only
  widens the verifier-side created/freshness window and never
  changes the signature itself. The demo asserts every outcome,
  code, reason and keyid and fails (non-zero exit) if any fixture
  breaks; `test/demo.test.ts` gains two tests pinning the same
  shapes and the printed lines. The README test count moves
  1037 → 1039.
- Orthogonal test coverage for per-label clock-skew tolerance combined
  with per-label expired tolerance (backlog #654):
  `test/clockSkewExpiredToleranceByLabel.test.ts` pins a dual-label
  fixture (merchant strict on both windows — clock skew 5s, expired
  tolerance 0s; gateway loose on both — 300s and 120s) and asserts
  a future-created dual splits on the clock dimension only
  (`CREATED_IN_FUTURE` for the merchant, gateway passes) even with
  the expired map configured, an expired dual splits on the expiry
  dimension only (`EXPIRED` for the merchant, gateway passes) even
  with the clock map configured, a single call violating both
  dimensions (merchant future-created, gateway expired beyond its
  grace) reports each label's own code with no cross-label masking,
  and swapped strictness flips both splits (the maps follow the
  label, not the position). A single minted signature cannot
  violate both windows at once — `signRequest` refuses
  `expires < created` — so the both-violated case is pinned at the
  call level, not the single-signature level. The README test count
  moves 1033 → 1037.
- CLI demo section for per-label application-tag pinning (backlog #648):
  `src/demo.ts` now demonstrates `verifyAllLabels` with `expectedTags`
  over a dual ed25519 fixture (merchant tag
  `payment-initiation-v1`, gateway tag `settlement-webhook-v1`):
  both labels pass under the fully matching map with each tag
  reported back, the gateway label alone fails with `TAG_MISMATCH`
  under a wrong per-label pin while the merchant label still
  verifies, and a label missing from the map falls back to the
  global `expectedTag`. The demo asserts every outcome, code,
  reason and tag and fails (non-zero exit) if any fixture breaks;
  `test/demo.test.ts` gains two tests pinning the same shapes and
  the printed lines. The README test count moves 1031 → 1033.
- Benchmark row for per-label algorithm-inference strategies (backlog #647):
  `bench` now measures `verifyAllLabels` with `algFallbackByLabel`
  over a dual-label fixture signed outside timing with `created`
  pinned and the verifier's `now` injected — both signatures carry
  no `alg` parameter (the foreign-signer shape of
  `test/algFallbackByLabel.test.ts`): the merchant label (P-256 key,
  mapped `"infer"`) verifies with the inferred `ecdsa-p256-sha256`
  algorithm while the gateway label (HMAC secret, mapped `false`)
  is exactly `VERIFICATION_ERROR`, so the row pays the per-label map
  resolution and the key-shape inference for each label. The reversed
  split (P-256 merchant strict is exactly `SIGNATURE_MISMATCH`
  while the gateway infers `hmac-sha256`), the mapped-`false`-
  overrides-global half, the unmapped-label global-fallback halves
  in both directions, and the no-option default (both labels fail)
  are asserted outside timing. The README Benchmarks table is
  refreshed from this run, including the new row at 5,840 ops/sec
  (171.24 µs/op), and the per-label algorithm-inference path is
  documented there.
- Benchmark row for per-label component-coverage lists (backlog #646):
  `bench` now measures `verifyAllLabels` with
  `requiredComponentsByLabel` over a dual ed25519 fixture signed
  outside timing with `created` pinned and the verifier's `now`
  injected (merchant must cover `content-digest`, gateway must cover
  `@query`, request carrying `?ref=abc`) — each measured op verifies
  the split dual, merchant exactly `MISSING_REQUIRED_COMPONENT`
  with the pinned reason while the gateway label still verifies, so
  the row pays the per-label map resolution and the
  pre-cryptographic coverage check for each label. The reverse split,
  the replace-not-union half (a mapped list replaces the global list,
  including a mapped `[]` disabling the check for that label while
  the unmapped label still falls back to the global list), the
  gateway-only-map fallback in the other direction, and the no-option
  default (both labels verify, since the check is opt-in) are
  asserted outside timing. The README Benchmarks table is refreshed
  from this run, including the new row at 3,731 ops/sec
  (268.01 µs/op), and the per-label component-coverage path is
  documented there.
- Benchmark row for per-label expiry-grace tolerances (backlog #645):
  `bench` now measures `verifyAllLabels` with
  `expiredToleranceSecByLabel` over a dual ed25519 fixture signed
  outside timing with `created` pinned 3600s before the injected
  `now` and `expires` pinned 60s before it (merchant tolerance 0s,
  gateway tolerance 120s) — each measured op verifies the split dual,
  merchant exactly `EXPIRED` with the pinned reason while the gateway
  label still verifies, so the row pays the per-label map resolution
  and the expiry comparison for each label. The exact-tolerance
  boundary (both labels at 60s pass), the unmapped-label global
  fallback (merchant-only map under a wide global, gateway-only map
  under a narrow global) and the no-option default (both labels fail
  under the 0s default) are asserted outside timing. The README
  Benchmarks table is refreshed from this run, including the new row
  at 3,133 ops/sec (319.20 µs/op), and the per-label expiry-grace
  path is documented there.
- Benchmark row for per-label clock-skew tolerances (backlog #644):
  `bench` now measures `verifyAllLabels` with
  `clockSkewToleranceSecByLabel` over a dual ed25519 fixture signed
  outside timing with `created` pinned 120s ahead of the injected
  `now` (merchant tolerance 5s, gateway tolerance 300s) — each
  measured op verifies the split dual, merchant exactly
  `CREATED_IN_FUTURE` with the pinned reason while the gateway
  label still verifies, so the row pays the per-label map
  resolution and the future-created comparison for each label.
  The unmapped-label global fallback (merchant-only map under a
  wide global, gateway-only map under a narrow global) and the
  no-option default (both labels fail under the 60s default) are
  asserted outside timing. The README Benchmarks table is
  refreshed from this run, including the new row at ~1,700
  ops/sec (588.41 µs/op), and the per-label clock-skew path is
  documented there.
- Per-label nonce replay stores for multi-party signatures (backlog
  #643): `VerifyAllOptions.replayCacheByLabel` maps a signature label
  to its own `NonceStore`, checked in `verifyAllLabels` in place of
  the global `replayCache` for that label only; unmapped labels fall
  back to the global store, and with no global store an unmapped label
  is never replay-checked. A malformed map or a store value without a
  `check` function fails fast as a caller configuration error
  (validated for the whole map, including labels absent from the
  request). `test/replayCacheByLabel.test.ts` (11 cases) pins the
  same bare nonce passing in both labels in one call and replaying
  in each label's own store on re-verification, a nonce pre-seen by
  the merchant store still passing in the gateway store, the global
  fallback, the no-global bypass, both fail-fast shapes, failed
  verifications polluting neither store, the unchanged shared-store
  contract without the map, per-label TTLs (60s vs 3600s), the
  stable `NONCE_REPLAY` code from `verifyRequestOrThrow`, and an
  absent-label map entry being ignored. The README test count moves
  1020 → 1031, and the per-label replay stores section plus the
  shared-cache contract note are updated (partitioning is opt-in
  only; it does not change the default one-nonce-per-label
  contract).
- Orthogonal test coverage for per-label freshness windows combined
  with per-label nonce requirements (backlog #642):
  `test/maxSignatureAgeByLabelRequireNonceByLabel.test.ts` pins a
  dual-label fixture (merchant window 60s with
  `requireNonceByLabel: { merchant: true }`, gateway window 3600s
  with no nonce requirement) and asserts a fresh nonce-less
  merchant fails `MISSING_NONCE` while the gateway passes, an old
  nonce-carrying merchant fails `SIGNATURE_TOO_OLD` while the
  gateway inside its window passes, an old AND nonce-less
  merchant fails `SIGNATURE_TOO_OLD` (the age check runs before
  the nonce check in `verifyRequest` — this corrects the backlog
  wording, which read as old-and-nonce-less implying
  `MISSING_NONCE`), a fresh nonce-carrying dual passes with
  nonces and keyids echoed, and a forged old nonce-less
  merchant still reports `SIGNATURE_MISMATCH`. The README test
  count moves 1015 → 1020.
- Orthogonal test coverage for per-label key resolvers combined with
  per-label keyid pinning (backlog #641):
  `test/keyResolversExpectedKeyIds.test.ts` pins a dual-label
  fixture (each label with its own resolver and its own pin) and
  asserts the consistent dual passes with both keyids echoed, a
  resolver that follows a rotation to an unpinned keyid fails
  `KEYID_MISMATCH` while the other label still passes, a resolver
  that maps a pinned keyid to the wrong public key fails
  `SIGNATURE_MISMATCH` (crypto runs before the pin check, so the
  pin is never reached — this clarifies the backlog wording, which
  could be read as wrong-key implying `KEYID_MISMATCH`), an
  unresolvable keyid fails `KEY_RESOLUTION_FAILED` before any pin
  check, a label unmapped in `keyResolvers` falls back to the
  global `keyResolver` while its pin still holds, and a label
  unmapped in `expectedKeyIds` passes on resolution plus crypto
  alone. The README test count moves 1009 → 1015.
- Orthogonal test coverage for per-label keyid pinning combined with
  per-label tag presence (backlog #640):
  `test/expectedKeyIdsRequireTagByLabel.test.ts` pins a dual-label
  fixture (both keyids pinned, only the merchant label required to
  carry a `tag`) and asserts the pinned dual passes with both keyids
  echoed, a tag-less merchant with a correctly pinned keyid fails
  `MISSING_TAG` (not a keyid error), a keyid mismatch on either
  label fails `KEYID_MISMATCH` while the other label still passes,
  and a label unmapped in the tag map falls back to the global
  (unset) tag rule. The README test count moves 1004 → 1009.
- Benchmark row for the JWKS https-only endpoint rule (backlog #639):
  `bench` now measures `JwksKeyStore` with `requireHttps: true`
  over an https endpoint restored offline — each measured op
  resolves the pinned kid against that store, so the row measures
  the same per-request resolve cost as the plain `resolve` row
  (the rule is construction-time only and `resolve` never
  consults it). The http-endpoint rejection (pinned error,
  zero fetches) and the https-endpoint construction (zero
  fetches) are asserted outside timing. The README Benchmarks
  table is refreshed from this run, including the new row,
  and the endpoint-rule path is documented there.
- Benchmark row for per-label freshness windows (backlog #638):
  `bench` now measures `verifyAllLabels` with
  `maxSignatureAgeSecByLabel` over a dual ed25519 fixture signed
  outside timing with `created` pinned 120s before the injected
  `now` — each measured op verifies the split dual (the merchant
  label, 60s window, is exactly `SIGNATURE_TOO_OLD` with the
  pinned reason while the gateway label, 3600s window, still
  verifies, proving one label's staleness never blocks the other
  label's verdict). The fallback halves (an unmapped label
  falling back to the global `maxSignatureAgeSec`, matching and
  mismatching) and the opt-in default are asserted outside
  timing. The README Benchmarks table is refreshed from this
  run, including the new row, and the per-label
  freshness-window path is documented there.
- Benchmark row for per-label tag pinning (backlog #637):
  `bench` now measures `verifyAllLabels` with `expectedTags` over a
  dual ed25519 fixture signed outside timing with `created` pinned —
  each measured op verifies the fully pinned dual (both labels ok,
  each tag echoed at its pinned value) and the
  differently-tagged-gateway dual (merchant still ok while the
  gateway label is exactly `TAG_MISMATCH` with the pinned reason,
  proving the failure is the tag value rather than a signature
  error). The fallback halves (an unmapped label falling back to
  the global `expectedTag`, matching and mismatching) and the
  opt-in default are asserted outside timing. The README
  Benchmarks table is refreshed from this run, including the new
  row, and the per-label tag-pinning path is documented there.
- Per-label `alg` fallback strategies for `verifyAllLabels` (backlog
  #636): `VerifyAllOptions.algFallbackByLabel` maps a signature label
  to its own `algFallback` value, falling back to the global strategy
  for unmapped labels — a merchant signature from a foreign signer
  that omits the optional `alg` parameter can now be inferred from
  the key shape while a gateway signature on the same request keeps
  the strict legacy default, without one global switch being too lax
  or too strict. A mapped value overrides the global one in both
  directions (`"infer"` enables inference for that label only, and
  `false` keeps that label strict even when the global strategy is
  `"infer"`), and each value must be exactly `"infer"` or `false`,
  otherwise a caller configuration error (throw). The README
  multi-party section documents the option with a merchant-`infer` /
  gateway-`false` example, and `test/algFallbackByLabel.test.ts`
  covers the split verdicts in both directions, fallback to the
  global strategy (and to the legacy default), the global strategy
  applying to both labels without the map, fail-fast on malformed
  maps and values (including a mapped `false` staying valid), and
  the unchanged single-label `verifyRequest` global path.
- Per-label component-coverage policies for `verifyAllLabels`
  (backlog #635): `VerifyAllOptions.requiredComponentsByLabel` maps a
  signature label to its own `requiredComponents` list, falling back
  to the global list for unmapped labels — a merchant signature that
  must cover `content-digest` and a gateway signature that must cover
  `@query` can now be verified on the same request without one global
  list being too lax or too strict. A mapped list replaces the global
  list for that label (it is not unioned with it, so `[]` disables the
  check for that label), each list follows the global list's rules (an
  array of non-empty strings, otherwise a caller configuration error),
  and a missing component reuses `MISSING_REQUIRED_COMPONENT` at the
  same fail-fast-before-crypto position. The README multi-party section
  documents the option with a content-digest/`@query` example, and
  `test/requiredComponentsByLabel.test.ts` covers the split verdicts
  in both directions, case-insensitivity, fallback to the global list,
  replace-not-union (including `[]` disabling), the global list
  applying to both labels without the map, fail-fast on malformed maps
  and lists, and the unchanged single-label `verifyRequest` path.
- Per-label expiry tolerances for `verifyAllLabels` (backlog
  #633): `VerifyAllOptions.expiredToleranceSecByLabel` maps a
  signature label to its own `expiredToleranceSec`, falling back to
  the global tolerance (default 0s) for unmapped labels — a merchant
  signer whose signatures must die on time and a gateway signer that
  needs a wider grace period for clock lag and retries can now be
  verified on the same request without one global window being too
  lax or too strict. Each map value must be a non-negative finite
  number (zero is the strict default, so it is a valid per-label
  value), otherwise a caller configuration error (throw). The README
  multi-party section documents the option with a 0s/120s example,
  and `test/expiredToleranceSecByLabel.test.ts` covers the split
  verdict (60s-expired: merchant `EXPIRED`, gateway ok), the
  exact-boundary pass and one-second-over failure, fallback to the
  global tolerance and to the 0s default, fail-fast on
  negative/non-finite/non-numeric values, and the unchanged
  single-label `verifyRequest` global path.
- Per-label clock-skew tolerances for `verifyAllLabels` (backlog
  #631): `VerifyAllOptions.clockSkewToleranceSecByLabel` maps a
  signature label to its own `clockSkewToleranceSec`, falling back to
  the global tolerance (default 60s) for unmapped labels — a merchant
  signer on a tight clock and a gateway signer on a drifting clock can
  now be verified on the same request without one global window being
  too lax or too strict. Each map value must be a positive finite
  number, otherwise a caller configuration error (throw). The README
  multi-party section documents the option with a 5s/300s example, and
  `test/clockSkewToleranceSecByLabel.test.ts` covers the split
  verdict (120s skew: merchant `CREATED_IN_FUTURE`, gateway ok), the
  exact-boundary pass, fallback to the global tolerance and to the
  60s default, and fail-fast on non-positive/non-finite/non-numeric
  values.
- Benchmark section for `verifyAllLabels` with `expectedKeyIds` plus the
  global `requireTag` (backlog #629): `benchmarkVerifyAllExpectedKeyIdsRequireTag`
  in `bench/bench.ts` verifies three dual-label fixtures per measured op
  (fully tagged dual both ok with pinned keyids echoed; merchant-untagged
  dual merchant exactly `MISSING_TAG` while the gateway still verifies;
  wrong-gateway-keyid dual gateway exactly `KEYID_MISMATCH` while the
  merchant still verifies) with the opt-in halves pinned outside timing
  (no-option and explicit `requireTag: false` let the untagged dual
  through; no keyid pins let the wrong-keyid dual through). The README
  Benchmarks table is refreshed from this run (new row: ~211.4 ops/sec,
  4731.06 µs/op) with a matching prose paragraph. A scratch-copy mutation
  run (pinned tag reason altered) fails exactly at this section's
  outside-timing self-check, proving the guard bites.
- Orthogonal-combination tests for `verifyAllLabels` with
  `candidateKeysByLabel` and `expectedKeyIds` (backlog #627):
  `test/candidateKeysByLabelExpectedKeyIds.test.ts` pins a dual-label
  gateway where the merchant label rotates ed25519 keys and the
  gateway label uses one static key — the rotated merchant key
  verifies with its keyid echoing the pinned value, the old merchant
  key still verifies inside the rotation window when re-pinned to its
  own keyid, a merchant or gateway keyid mismatch fails exactly
  `KEYID_MISMATCH` (not a rotation error), a key removed from the
  rotation list fails `SIGNATURE_MISMATCH` even when its keyid is
  pinned, a label missing from the pin map falls back to the global
  `expectedKeyId` (and a global mismatch fails only that label),
  and with no pinning configured rotation alone does not pin.
- Benchmark section for `verifyAllLabels` with `requireCreatedByLabel` /
  `requireExpiresByLabel` (backlog #622): `benchmarkVerifyAllRequireFreshnessByLabel`
  in `bench/bench.ts` verifies three hand-built dual-label fixtures per measured
  op (fully dated dual both ok; no-created merchant exactly `MISSING_CREATED`
  while the gateway still verifies; no-expires gateway exactly `MISSING_EXPIRES`
  while the merchant still verifies) with the globals left unset, plus the
  no-option and explicit-`false` opt-in halves outside timing. The README
  Benchmarks table is refreshed from this run (new row: ~195.3 ops/sec,
  5120.31 µs/op) with a matching prose paragraph.
- The CLI demo (`npm run demo`) now closes with a per-label
  required-freshness segment (backlog #621): two hand-built
  dual-label fixtures (a merchant signature carrying `expires`
  but no `created` paired with a fully dated gateway signature,
  and a fully dated merchant signature paired with a gateway
  signature carrying `created` but no `expires`) verified with
  `requireCreatedByLabel: { merchant: true }` /
  `requireExpiresByLabel: { gateway: true }` and the globals
  left unset — the no-created merchant label fails exactly
  `MISSING_CREATED` while the gateway label still verifies, the
  no-expires gateway label fails exactly `MISSING_EXPIRES`
  while the merchant label still verifies — and each fixture
  re-verified with its global explicitly false plus the map
  entry true, pinning that a mapped true overrides a global
  false. `DemoResult` gains the segment's signed requests and
  verification results, and the demo tests gain two cases
  pinning the segment end-to-end (970 tests in total). Every
  clock in the segment is injected, so the printed lines are
  byte-identical between runs.
- Orthogonal-combination tests for `verifyAllLabels` with
  `candidateKeysByLabel` and the global `requireTag` (backlog #618):
  `test/candidateKeysByLabelRequireTag.test.ts` pins a dual-label
  gateway where the merchant label rotates ed25519 keys and the
  gateway label uses one static key — the rotated merchant key with
  a tag verifies while the tag-less gateway still passes (via an
  explicit `requireTagByLabel: { gateway: false }` opt-out of the
  global flag), a valid rotated merchant key without a tag fails
  exactly `MISSING_TAG` (not a key error), the old merchant key
  still verifies inside the rotation window, a key removed from
  the list fails `SIGNATURE_MISMATCH`, a forged tag-less merchant
  signature reports `SIGNATURE_MISMATCH` (crypto before tag
  presence), and dropping the gateway opt-out makes the global
  flag reject the tag-less gateway too — so the gateway pass is
  the explicit override, not a silent exemption.
- `RequestLike.requestTarget`: an explicit request-target override
  for the `@request-target` derived component (backlog #617). When
  set, that exact string — the absolute-form URI, the
  authority-form (`host[:port]`), or the asterisk-form (`*`) as a
  proxy or gateway saw it on the request line — becomes the
  component value instead of the origin-form reconstruction from
  `url`; when unset, the origin form applies unchanged. An empty
  string is a caller configuration error (fail-fast on the sign
  side, `SIGNATURE_BASE_BUILD_FAILED` on the verify side). The
  override is carried through `signRequest` and `addSignature` so a
  signed message verifies without the caller re-attaching it, and
  resolves against the associated request under `;req`;
  `fromNodeRequest` never sets it — an override is always the
  caller's explicit choice. Covered by 8 new tests in
  `test/requestTargetOverride.test.ts` (three forms round-tripping,
  tamper rejection, empty-string rejection on both sides, unset
  origin-form behavior, `;req` override).
- The benchmark (`npm run bench`) gains a `verifyAllLabels
  requireTagByLabel (2 labels)` row: one measured op verifies two
  dual-label fixtures with `requireTagByLabel: { merchant: true }` and
  no global `requireTag` — the tag-carrying dual (both labels ok, the
  merchant tag returned, the tag-less gateway still ok by falling back
  to the unset global) and the tag-less-merchant dual (merchant exactly
  `MISSING_TAG` with the pinned reason while the gateway label still
  verifies) — with the tag-less dual verifying with no option passed,
  an explicit `merchant: false` map entry letting it through, and a
  differently-tagged merchant fixture still verifying (presence, never
  value), all pinned outside timing. The README Benchmarks table is
  refreshed from the same real run, including the new row (~565.4
  ops/sec).
- The benchmark (`npm run bench`) gains a `verifyRequest requireTag`
  row: one measured op verifies a pinned ed25519 fixture carrying the
  pinned tag with `requireTag: true`, re-pinning that the result is ok
  and the returned tag is the pinned value — with the tag-less fixture
  under the option returning exactly `MISSING_TAG` with the pinned
  reason, a differently-tagged fixture still verifying (requireTag
  checks presence, never value), and the tag-less fixture verifying
  with no option passed, all pinned outside timing. The README
  Benchmarks table is refreshed from the same real run, including the
  new row (~4,103 ops/sec).
- The benchmark (`npm run bench`) gains a `JwksKeyStore.refresh
  (fetchRetries 2, 500/500/200)` row: one measured op is one `refresh()`
  with `fetchRetries: 2` over a counting fake fetch scripted 500, 500,
  200 — exactly three fetches, exactly two recorded sleeps of the
  pinned 250ms backoff (a stub sleep, so no wall-clock backoff is
  measured), exactly one `stats().refreshes`, and the pinned kid
  resolving afterwards — with the terminal-4xx case (one fetch, zero
  sleeps, pinned HTTP 404 error) and the exhausted-retries case
  (three fetches, two sleeps, pinned HTTP 500 error, exactly one
  `stats().refreshFailures`) pinned outside timing. The README
  Benchmarks table is refreshed from the same real run, including the
  new row (~32,006 ops/sec).
- The benchmark (`npm run bench`) gains a `verifyAllLabels
  candidateKeysByLabel (2 labels)` row: one measured op verifies three
  dual-label fixtures with `candidateKeysByLabel: { merchant: [merchant
  key], gateway: [old secret, new secret] }` and no global
  `candidateKeys` — the new-secret dual (both labels ok, the gateway
  found at the second candidate), the old-secret dual (both labels ok
  inside the rotation window), and the swapped-merchant-list dual
  (merchant exactly `SIGNATURE_MISMATCH` while the gateway label still
  verifies, proving each label tries only its own candidate list) —
  with the unmapped-label fallback to the global `candidateKeys` and
  the `candidateKeysByLabel` + `keys` mutual-exclusion error pinned
  outside timing. The README Benchmarks table is refreshed from the
  same real run, including the new row (~1,406 ops/sec).
- The benchmark (`npm run bench`) gains a `verifyAllLabels
  requireNonceByLabel (2 labels)` row: one measured op verifies two
  dual-label fixtures with `requireNonceByLabel: { merchant: true }`
  and the global `requireNonce` unset — the nonce-carrying dual (both
  labels ok, merchant nonce returned) and the nonce-less-merchant dual
  (merchant exactly `MISSING_NONCE` with the pinned reason while the
  unmapped gateway label still verifies by falling back to the unset
  global) — with the no-option acceptance and an explicit
  `merchant: false` map entry pinned outside timing. The README
  Benchmarks table is refreshed from the same real run, including the
  new row (~1,417 ops/sec).
- The CLI demo (`npm run demo`) gains a per-label candidate keys
  segment: a dual-label request carries a merchant ed25519 signature
  and a gateway hmac-sha256 signature, verified with
  `candidateKeysByLabel: { merchant: [merchant key], gateway:
  [old secret, new secret] }` — the gateway label verifies via the
  second candidate when signed with the new secret and via the first
  when signed with the old secret, and swapping the merchant list
  for an unrelated key fails only the merchant label with
  `SIGNATURE_MISMATCH` while the gateway label still verifies,
  proving each label tries only its own candidate list. The segment
  asserts every outcome, label, keyid, alg, code and reason against
  hand-pinned expectations, so a broken fixture fails the demo with
  a non-zero exit.
- The CLI demo (`npm run demo`) gains a per-label nonce
  requirement segment: a dual-label request carries a merchant
  signature that must carry a nonce and a gateway signature that
  historically carries none, verified with
  `requireNonceByLabel: { merchant: true }` and the global
  `requireNonce` unset — the nonce-less merchant label is
  rejected with `MISSING_NONCE`, the unmapped gateway label
  falls back to the unset global and verifies, and the same
  merchant signature re-signed with a nonce verifies alongside
  it. The segment asserts every outcome, label, code, reason and
  reported nonce against hand-pinned expectations, so a broken
  fixture fails the demo with a non-zero exit.
- The CLI demo (`npm run demo`) gains a JWKS requireHttps segment:
  a real loopback `http` server serves the scripted key's JWKS
  document, and a `JwksKeyStore` built over that plaintext endpoint
  with `requireHttps: true` is rejected at construction with the
  pinned configuration error before any fetch is attempted (the
  loopback server records zero requests). A store over an `https:`
  endpoint URL with the same option constructs cleanly — the
  construction check passes for `https:`, and no fetch is attempted
  at construction, so no local TLS fixture is faked. A store over
  the same loopback endpoint with the option off refreshes, resolves
  the scripted keyid, and records exactly one fetch. The segment
  asserts every outcome against hand-pinned expectations, so a
  broken fixture fails the demo with a non-zero exit.
- The CLI demo (`npm run demo`) gains a required-tag segment: the
  same request signed with no tag is rejected with `MISSING_TAG`
  under `requireTag: true` and verifies with the option unset, and
  the same request signed with a tag verifies under the option —
  the presence counterpart to the application-tag segment's
  `expectedTag` value pin, with `requireTagByLabel` as the
  per-label form. The segment asserts every outcome, code,
  reason and reported tag against hand-pinned expectations, so a
  broken fixture fails the demo with a non-zero exit.
- `verifyAllLabels` accepts a `requireTagByLabel` map: a label in the
  map is checked against its own `requireTag` boolean, any other label
  falls back to the global `requireTag` (unset means no existence
  check for it). A missing tag reuses the global `MISSING_TAG` code —
  no new code is introduced — and the check position is the same as
  the global one (after the cryptographic check, before the window
  checks), so forgeries still report `SIGNATURE_MISMATCH`. A
  non-boolean map value is a caller configuration error (throw), and
  the map never joins the key-selection mutual-exclusion rules. It is
  orthogonal to `requireNonceByLabel`: each map drives only its own
  existence check, so a merchant signature that must carry a tag and
  a gateway signature that historically carries none can be verified
  in one call with independent per-label verdicts.
- The benchmark (`npm run bench`) now also measures
  `fromNodeResponse` + `verifyRequest` over a loopback-signed
  gateway settlement response: a real `http` server on loopback
  (no external network) signs a 200 response covering `@status`,
  the bound request's `@method` (`;req`), and a settlement
  trailer (`;tr`), and the measured op adapts that live response
  and verifies it with `@status` required, re-pinning the
  adapted status (200), the carried-over trailer, and a
  successful verification on every pass. The timed loop
  re-measures only the client-side adapt + verify work over the
  one captured response — re-measuring the network per
  iteration would time TCP loopback, not the adapter. Outside
  timing, a missing `statusCode` fails fast with the adapter's
  pinned message and transplanting the response onto a request
  with a different method breaks the `;req` binding with a pinned
  `SIGNATURE_MISMATCH`. On this run the new row measured
  ~3,590 ops/sec (278.58 µs/op). The README Benchmarks table
  was refreshed in full from this run (73 rows, 2026-10-25).

- `verifyAllLabels` accepts a per-label nonce-existence map
  `requireNonceByLabel`: a label in the map is checked against its
  own boolean, any other label falls back to the global `requireNonce`
  (unset means no existence check for it), and a mapped value overrides
  the global flag in both directions. A missing nonce reuses the global
  error code (`MISSING_NONCE`); no new code, and the check position
  matches the global one (after the cryptographic check, before the
  replay cache), so forgeries still report `SIGNATURE_MISMATCH` and a
  nonce-less label never reaches the cache. A non-boolean map value is
  a caller configuration error naming the label, and like the freshness
  requirements an existence requirement never joins the key-selection
  mutual-exclusion rules. The map only overrides the existence
  requirement: the replay cache stays shared across labels (one nonce
  per label). 12 new tests in `test/requireNonceByLabel.test.ts`.

- `SignedHttpRequest` echoes `coveredComponents`: exactly the list
  `signRequest` wrote into `signature-input` (the explicit option, or
  the default set when omitted), in signature order, as a detached
  copy — the sign-side mirror of `VerifyResult.coveredComponents`, so
  the two sides compare item for item without a second header parse.
  `addSignature` echoes the appended signature's own list, not a merge
  with the first signature's. 11 new tests in
  `test/signedCoveredComponents.test.ts`.

- The CLI demo gains a JWKS fetch retries segment: a `JwksKeyStore`
  with `fetchRetries: 2` over a counting fake fetch scripted 500, 500,
  200 succeeds on the third attempt with two recorded sleeps and a
  one-key snapshot, while a second store with the same retry budget
  pointed at a 404 endpoint fails with the pinned HTTP 404 message
  after exactly one fetch and zero sleeps — a 4xx response is
  terminal, never retried. 2 new tests in `test/demo.test.ts`.

- `verifyAllLabels` accepts per-label freshness-existence maps
  `requireCreatedByLabel` and `requireExpiresByLabel`: a label in a map
  is checked against its own boolean, any other label falls back to
  the global `requireCreated` / `requireExpires` (unset means no
  existence check for it), and a mapped value overrides the global
  flag in both directions. Missing parameters reuse the global error
  codes (`MISSING_CREATED` / `MISSING_EXPIRES`); no new codes, and the
  check position matches the global one (after the cryptographic
  check, before the window checks), so forgeries still report
  `SIGNATURE_MISMATCH`. A non-boolean map value is a caller
  configuration error naming the label, and like the freshness window
  an existence requirement never joins the key-selection
  mutual-exclusion rules. 12 new tests in
  `test/requireFreshnessByLabel.test.ts`.

- `VerifyOptions.requireTag` (default `false`, backwards compatible):
  a signature carrying no `tag` — or an empty-string one, treated as
  missing since `signRequest` refuses to mint one — fails with the new
  error code `MISSING_TAG`. Checked alongside
  `requireCreated`/`requireExpires`, after the cryptographic check and
  before the window checks, so forgeries still report
  `SIGNATURE_MISMATCH`; in `verifyAllLabels` it applies independently
  per label, and a signature that also fails a pinned `expectedTag`
  still reports `TAG_MISMATCH`. 10 new tests in
  `test/requireTag.test.ts`.

- `VerifyResult` now carries `coveredComponents`: the covered component
  identifiers parsed from `signature-input`, in signature-input order,
  as seen on the wire — reported on every `verifyRequest` /
  `verifyWithKey` return point that already carries the wire fields
  (success and failure alike), so a webhook receiver can audit exactly
  which components a signature claimed to cover without re-parsing the
  header. Absent (`undefined`) only when the component list could not
  be parsed at all (missing or malformed `signature-input`); never
  fabricated, and always a detached copy. `verifyRequestOrThrow`
  returns the same field on success; `verifyAllLabels` reports each
  label's own list. 11 new tests in
  `test/verifyResultCoveredComponents.test.ts` (plus the updated
  `demo.test.ts` shape assertion for the throwing-verification
  segment).

- `JwksKeyStore` accepts opt-in fetch retries: `fetchRetries`
  (default `0`, single attempt as before), `fetchBackoffMs` (default
  `1000`, fixed delay between attempts), and `sleepImpl` (default
  `setTimeout`-based, injectable so tests can record delays without
  waiting). Only transient failures are retried — network errors and
  HTTP 5xx; a 4xx response, a malformed JWKS document, and a
  `fetchTimeoutMs` abort are terminal, and on exhaustion `refresh()`
  throws the last attempt's error unchanged. The previous snapshot
  and `lastRefreshedAt` stay untouched until an attempt fully
  succeeds, and `stats()` counts one `refresh()` call once however
  many attempts it made. 9 new tests in
  `test/jwksFetchRetry.test.ts`.

- `verifyAllLabels` accepts a per-label freshness-window map
  `maxSignatureAgeSecByLabel`: a label in the map is checked against
  its own window, any other label falls back to the global
  `maxSignatureAgeSec` (unset means no age check for it) — so a
  merchant signature with a short window and a gateway signature with
  a long one can share one request. Each value is validated per label
  with the global window's rules (non-negative finite number, else a
  configuration error naming the label); a window is not key
  selection, so it never joins the `keys`/`keyResolver`/`candidateKeys`
  mutual-exclusion rules. 9 new tests in
  `test/maxSignatureAgeSecByLabel.test.ts`.

- `VerifyResult` now carries the wire timestamps `created` / `expires`
  (Unix seconds, `undefined` when the signer omitted them), in the same
  "as seen on the wire" spirit as `nonce` / `tag`: every `verifyRequest`
  and `verifyWithKey` return point (success and failure alike) reports
  the parsed values, so a webhook receiver can log the claimed signing
  instant or run a custom age window without re-parsing
  `signature-input`. A tampered timestamp is reported as tampered
  (`SIGNATURE_MISMATCH` with the tampered value), because the failure is
  about authenticity, not about what was sent. `verifyRequestOrThrow`
  returns the same two fields on success and carries them on the thrown
  `VerifyError`; `verifyAllLabels` reports each label's own pair.
  12 new tests in `test/verifyResultTimestamps.test.ts` (plus the
  updated `demo.test.ts` shape assertion for the throwing-verification
  segment).

- `JwksKeyStore` accepts an opt-in `requireHttps: true`: a plaintext `http:`
  endpoint URL is then rejected at construction with
  `JwksKeyStore: \`requireHttps\` requires https: for the JWKS endpoint,
  got "http:"` — before any fetch is attempted (proved by a counting
  `fetchImpl` that sees zero calls). Whatever the endpoint serves becomes
  a verification key, and over plaintext a path attacker could substitute
  the entire key set, so this is the production posture when the endpoint
  is on the public internet. Non-boolean values throw a configuration
  error; `http:` stays allowed by default (loopback development, tests),
  and the check is construction-time only — it does not intercept a fetch
  that is later redirected from https to http (documented honestly on the
  option, in the README JWKS section and in SECURITY.md). Check order is
  URL validity → protocol whitelist → https enforcement. 8 new tests in
  `test/jwksHttps.test.ts`.

- CLI demo closes with a signed-response segment: a real loopback `http`
  server plays the payment gateway, signing its settlement response's
  `@status` with a gateway ed25519 key, and the client's `http.get`
  callback buffers the body, normalizes the response with
  `fromNodeResponse(res, body, { request })` and verifies with
  `requiredComponents: ["@status"]` — the client-side mirror of the
  inbound `fromNodeRequest` demo. A second pass flips the adapted status
  200 -> 500 (the way a downgraded settlement would look on the wire)
  and is rejected with `SIGNATURE_MISMATCH`. All outcomes are asserted
  outside the printed lines against hand-pinned constants; only the
  loopback port (never printed) and the key pair are fresh per run, so
  the segment's printed lines are byte-identical between runs.

- `JwksKeyStore` accepts an opt-in `fetchTimeoutMs` (positive integer,
  milliseconds): the default fetch is performed as
  `globalThis.fetch(url, { signal })` with an `AbortController` that
  aborts at the deadline, so a hung JWKS endpoint can no longer leave
  `refresh()` unsettled forever (and stall every waiter merged by the
  single-flight mechanism — key rotation is the path that must keep
  working during an outage). On expiry `refresh()` throws
  `JwksKeyStore: JWKS fetch timed out after Nms`; the previous snapshot
  and `lastRefreshedAt` are untouched (fail-closed) and the failure is
  counted in `stats().refreshFailures`. Non-integer/zero/negative/NaN
  values throw at construction. The timeout applies to the default
  fetch only — a custom `fetchImpl` never receives an abort signal and
  must implement its own timeout if it needs one (documented honestly
  on the option and in the README JWKS section). Unset by default, so
  no configuration change is zero behavior change.

- `JwksKeyStore` now imports NIST P-384 and P-521 JWKs: the EC branch of
  JWKS/snapshot import dispatches by `crv` (`P-256` / `P-384` / `P-521`,
  via the pre-existing `importPublicKeyJwkP384` / `importPublicKeyJwkP521`
  helpers), so a gateway publishing `ecdsa-p384-sha384` /
  `ecdsa-p521-sha512` keys no longer makes `refresh()` throw. Unsupported
  or missing `crv` values fail `refresh()` with an explicit
  `unsupported EC crv ...` error and leave the previous snapshot
  untouched. `exportSnapshot()` likewise dispatches EC keys by their
  node:crypto named curve (`prime256v1` / `secp384r1` / `secp521r1`), so
  fetched P-384/P-521 keys survive a snapshot round-trip (previously
  export of a store holding them threw); snapshots carrying them restore
  back onto the right importers. The class JSDoc and README JWKS
  sections now document the five supported JWK shapes.

- `verifyAllLabels` now accepts a per-label `candidateKeysByLabel` map
  (label→`KeyObject[]`) for multi-party key rotation: the merchant and
  the payment gateway rotate their webhook HMAC secrets on independent
  schedules, so each label gets its own ordered rotation list, tried in
  order with the same first-full-pass semantics as the global
  `candidateKeys`. A label missing from the map falls back to the global
  `candidateKeys`; a per-label list is never tried against another
  label, so a merchant candidate cannot widen the gateway's rotation
  surface. Each list is validated per label with the same rules as the
  global option (non-empty array of KeyObjects; a malformed map or list
  throws a configuration error naming the label), and it is mutually
  exclusive with that label's `key`/`keys` and
  `keyResolver`/`keyResolvers` — combining them throws. The README
  multi-label and key-rotation sections document the pattern with a
  merchant-fixed-key + gateway-mid-rollover example.

- The benchmark (`npm run bench`) now also measures
  `verifyRequest` with `requiredComponents` — the
  component-coverage policy form a receiver runs to refuse a
  cryptographically valid signature that covers none of the
  components it needs (a payment-gateway verifier typically
  wants `content-digest` and `@path` covered), which the
  existing verify rows never timed (they pass no requirement,
  so the pre-cryptographic coverage check was never a
  measured cost). One measured op verifies a pinned ed25519
  fixture (signed outside timing with `coveredComponents`
  `@method`, `@path`, `content-digest`) with exactly those
  three components required and re-pins that the result is
  ok — the measured steady state is the accepting path.
  Outside timing the rejecting and boundary halves are
  asserted once: one missing required component returns
  exactly the pinned `MISSING_REQUIRED_COMPONENT` code with
  the pinned singular-form reason, two missing give the
  pinned plural-form reason, case-mismatched requirement
  names (`Content-Digest`, `@PATH`) still match, the same
  fixture verifies with the option unset (the check is
  opt-in and the default is unchanged), and an empty-string
  entry throws the pinned configuration error. The README
  Benchmarks table was refreshed wholesale from one real
  run and now carries the `verifyRequest requiredComponents`
  row (~4,321 ops/sec on this run).

- The benchmark (`npm run bench`) now also measures
  `verifyRequest` with `replayCache` — the replay-defense
  verify form a receiver uses to refuse an already-seen
  request (nonce replay protection), which the existing
  verify rows never timed (they pass no cache, so the
  post-cryptographic cache consultation was never a
  measured cost). One measured op verifies a pinned
  ed25519 fixture (signed outside timing with `created`
  and `nonce` pinned) twice against a fresh
  `ReplayCache` sharing the verifier's injected clock:
  the first verify records the nonce and is ok, the
  second is rejected with exactly the pinned
  `NONCE_REPLAY` code and reason — the measured steady
  state is the replay-rejecting path. Outside timing
  the bypassing and non-polluting halves are asserted:
  the same fixture verifies twice without a cache, a
  nonce-less signature verifies twice under a cache
  (nonce-less signatures bypass the cache entirely),
  and a forged signature (tampered bytes) returns
  `SIGNATURE_MISMATCH` without polluting the cache —
  the cryptographic check runs before the cache
  consultation. The README Benchmarks table was
  refreshed wholesale from one real run and now carries
  the `verifyRequest replayCache` row.
- The benchmark (`npm run bench`) now also measures
  `verifyRequest` with `requireCreated` — the
  created-presence verify form a receiver uses to refuse
  signatures with no bounded age, which the existing
  verify rows never timed (they set no requirement, so
  the post-cryptographic `created === undefined`
  presence check was never a measured cost). The fixture
  is a hand-built no-`created` ed25519 signature minted
  outside timing with `buildSignatureBase` +
  `signatureInputValue` + a raw ed25519 sign (the shape
  `test/requireFreshness.test.ts` uses, because
  `signRequest` always emits `created`); every measured
  pass re-pins that the result is exactly
  `MISSING_CREATED` with the pinned reason — the
  measured steady state is the rejecting path. The
  same signature's acceptance without the option, a
  dated fixture's acceptance under the requirement,
  and a forged (tampered signature bytes) no-`created`
  signature's `SIGNATURE_MISMATCH` result (the
  cryptographic check runs before the presence check)
  are asserted outside timing. The README Benchmarks
  table was refreshed wholesale from one real run and
  now carries the `verifyRequest requireCreated` row.
- The benchmark (`npm run bench`) now also measures
  `verifyRequest` with `expectedTag` — the
  application-tag-pinning verify form a receiver uses
  for cross-protocol replay protection (RFC 9421
  §2.3), which the existing verify rows never timed
  (they set no expectation, so the post-cryptographic
  `tag === expectedTag` comparison was never a
  measured cost). The fixture is one ed25519 signature
  minted outside timing with `created` pinned and
  `tag` pinned to `"payment-webhook-v1"`, verified
  with the matching `expectedTag` at an injected
  `now` equal to `created`; every measured pass
  re-pins that the result is ok and the returned
  `tag` equals the pinned value. The same signature
  under a different `expectedTag`, a fixture signed
  with no `tag` at all (`got no tag` reason shape),
  and the unchanged default behaviour without the
  option are asserted outside timing with pinned
  `TAG_MISMATCH` codes and reasons. The README
  Benchmarks table was refreshed wholesale from one
  real run and now carries the `verifyRequest
  expectedTag` row.
- The CLI demo (`npm run demo`) now closes with a
  per-label key resolver segment: two fresh ed25519
  key pairs mint a dual-label fixture (`merchant` via
  `signRequest`, `gateway` appended via
  `addSignature`), showing `verifyAllLabels`'
  `keyResolvers` option — both labels verify through
  their own keystore resolvers, the gateway label
  alone is rejected with `KEY_RESOLUTION_FAILED` and
  its pinned reason when its resolver returns
  `undefined` (its key id rotated out of the gateway
  keystore) while the merchant label still verifies,
  a label missing from the map falls back to the
  global `keyResolver`, and a non-function map value
  throws the pinned configuration error before any
  verification runs. `DemoResult` gains the segment's
  dual-signed request, three per-label result arrays
  and the thrown configuration error, and the demo
  tests gain two cases pinning the segment
  end-to-end (750 tests in total). Every fixture is
  fixed — injected clock, no network, no randomness
  in the printed lines.
- The CLI demo (`npm run demo`) now closes with a
  per-label keyid pinning segment: two fresh ed25519
  key pairs mint a dual-label fixture (`merchant` via
  `signRequest`, `gateway` appended via
  `addSignature`), showing `verifyAllLabels`'
  `expectedKeyIds` option — both labels verify under
  a fully matching map, the gateway label alone is
  rejected with `KEYID_MISMATCH` and its pinned
  reason under a wrong per-label pin while the
  merchant label still verifies, a label missing
  from the map falls back to the global
  `expectedKeyId` (the matching fallback verifying
  both labels, the empty-map fallback failing the
  gateway label against the merchant global pin),
  and an empty-string map value throws the pinned
  configuration error before any verification runs.
  `DemoResult` gains the segment's dual-signed
  request, four per-label result arrays and the
  thrown configuration error, and the demo tests
  gain two cases pinning the segment end-to-end
  (748 tests in total). Every fixture is fixed —
  injected clock, no network, no randomness in the
  printed lines.
- The benchmark (`npm run bench`) now also measures
  `verifyRequest` with `algFallback: "infer"` — the
  algorithm-inference verify form a receiver uses for
  foreign signers that omit the optional `alg`
  parameter, which the existing verify rows never
  timed (their fixtures always carry `alg` on the
  wire). The fixture is the RFC 9421 Appendix B.2.5
  wire value verbatim (no `alg` parameter) verified
  against its pinned shared secret at an injected
  `now` equal to the vector's `created` instant.
  Every measured pass re-pins that the result is ok
  and that the inferred `alg` and the returned
  `keyId` equal their pinned values. The same wire's
  `VERIFICATION_ERROR` result without the opt-in, a
  wire `alg` contradicting the key's shape throwing
  the pinned configuration error, and a secp256k1 key
  shape with no supported mapping throwing the
  pinned cannot-infer configuration error are
  asserted outside timing. The README Benchmarks
  table was refreshed wholesale from one real run
  and now carries the `verifyRequest algFallback
  (infer)` row.
- The benchmark (`npm run bench`) now also measures
  `verifyRequest` with `expiredToleranceSec` — the
  expiry-grace verify form a receiver uses to accept a
  signature that expired moments ago, which the
  existing verify rows never timed (they rely on the
  default zero grace against fixtures that have not
  expired). The fixture is an ed25519 request signed
  outside timing with `created` pinned one hour before
  and `expires` pinned 30 seconds before the
  verifier's injected `now`, verified under a
  120-second grace. Every measured pass re-pins that
  the result is ok. The narrow-grace `EXPIRED` result
  (pinned code and reason), the acceptance exactly at
  the grace boundary, the rejection under the default
  zero grace and a hand-built born-expired signature's
  `INVALID_TIME_WINDOW` result inside a wide grace are
  asserted outside timing. The README Benchmarks table
  was refreshed wholesale from one real run and now
  carries the `verifyRequest expiredToleranceSec
  (120s grace)` row.
- The benchmark (`npm run bench`) now also measures
  `verifyAllLabels` with `keyResolvers` — the
  per-label key-resolution verify form a multi-party
  receiver uses when each signer's keyids live in a
  separate keystore (the merchant's and the gateway's
  own resolvers), which the existing multi-label
  verify row never timed (it passes static keys, so
  the per-label resolver lookups were never a
  measured cost). The fixture is a dual-label
  ed25519 request signed outside timing with
  `created` pinned under two pinned keyids, each
  belonging to its own resolver, verified with a
  fully resolving `keyResolvers` map. Every measured
  pass re-pins that both results are ok, in wire
  order, and that each returned `keyId` equals its
  label's pinned value. The one-label unresolved
  result (exactly `KEY_RESOLUTION_FAILED` with the
  pinned reason, the other label still verifying),
  the global-`keyResolver` fallback for a label
  missing from the map, the non-function map value's
  pinned configuration error and the
  `keyResolvers`-with-`keys` mutual-exclusion
  configuration error are asserted outside timing.
  The README Benchmarks table was refreshed
  wholesale from one real run and now carries the
  `verifyAllLabels keyResolvers (2 labels)` row.
- The benchmark (`npm run bench`) now also measures
  `verifyAllLabels` with `expectedKeyIds` — the
  per-label key-id binding verify form a multi-party
  receiver uses to pin each signer's key
  independently (key-confusion defense), which the
  existing multi-label verify row never timed (it
  passes no pins, so the per-label pin resolution
  and keyid comparisons were never a measured
  cost). The fixture is a dual-label ed25519
  request signed outside timing with `created`
  pinned under two pinned keyids, verified with a
  fully matching `expectedKeyIds` map. Every
  measured pass re-pins that both results are ok,
  in wire order, and that each returned `keyId`
  equals its label's pinned value. The one-label
  mismatched-pin result (exactly `KEYID_MISMATCH`
  with the pinned reason, the other label still
  verifying), the global-`expectedKeyId` fallback
  for a label missing from the map (both the
  matching and the mismatching halves) and the
  empty-string map value's pinned configuration
  error are asserted outside timing. The README
  Benchmarks table was refreshed wholesale from
  one real run and now carries the
  `verifyAllLabels expectedKeyIds (2 labels)` row.
- The CLI demo (`npm run demo`) now closes with a
  required-nonce segment: one key pair mints a
  nonce-carrying signature via `signRequest` and two
  hand-built signatures via the public signature-base
  primitives (no nonce at all, and an empty-string
  nonce — the wire shapes a foreign signer sends),
  showing `verifyRequest`'s `requireNonce` option —
  the nonce-carrying signature verifies, both
  hand-built ones are rejected after the
  cryptographic check with `MISSING_NONCE` and its
  pinned reason (an empty-string nonce counts as
  missing), and the same nonce-less signature
  verified with no option set shows the default (no
  check is made, so the replay-cache bypass the
  option closes stays visible). `DemoResult` gains
  the segment's three signed requests and four
  verification results, and the demo tests gain two
  cases pinning the segment end-to-end (746 tests
  in total). Every fixture is fixed — no network,
  no wall clock.
- The benchmark (`npm run bench`) now also measures
  `verifyRequest` with `expectedKeyId` — the key-id
  binding verify form a receiver uses to pin the
  expected signer key (key-confusion defense), which
  the existing verify rows never timed (they pass no
  pin, so the post-cryptographic keyid comparison was
  never a measured cost). The fixture is one ed25519
  request signed outside timing with `created` pinned
  under a pinned keyid, verified with a matching
  `expectedKeyId`. Every measured pass re-pins that
  the result is ok and its returned `keyId` equals
  the pinned value. The mismatched-pin result
  (exactly `KEYID_MISMATCH` with the pinned reason),
  the hand-built no-`keyid` result (the same code
  with the `got no keyid` reason shape) and that same
  signature's acceptance without the option are
  asserted outside timing. The README Benchmarks
  table was refreshed wholesale from one real run and
  now carries the `verifyRequest expectedKeyId` row.
- The benchmark (`npm run bench`) now also measures
  `verifyRequest` with `clockSkewToleranceSec` — the
  clock-skew verify form a receiver uses to tolerate a
  signer whose clock runs ahead, which the existing
  verify rows never timed (they rely on the 60-second
  default against fixtures that are not dated in the
  future, so a caller-pinned future-`created` window
  was never a measured cost). The fixture is one
  ed25519 request signed outside timing with `created`
  pinned 30 seconds ahead of the verifier's injected
  `now`, verified under a 120-second tolerance. Every
  measured pass re-pins that the result is ok. The
  narrow-tolerance result (exactly
  `CREATED_IN_FUTURE` with the pinned reason), the
  exact-boundary acceptance (the comparison is a
  strict `>`) and the no-option acceptance (the
  60-second default covers the 30-second skew) are
  asserted outside timing. The README Benchmarks
  table was refreshed wholesale from one real run and
  now carries the
  `verifyRequest clockSkewToleranceSec (120s)` row.
- The CLI demo (`npm run demo`) now closes with a
  required-components segment: one key pair signs the
  same fixed payment request fully covered
  (`@method`, `@path`, `content-digest`) and covering
  only `@method`, showing `verifyRequest`'s
  `requiredComponents` coverage policy — the fully
  covered signature verifies, the narrow one is
  rejected before any cryptographic work with
  `MISSING_REQUIRED_COMPONENT` and its pinned reason,
  differently-cased required names still pass, a
  malformed list containing an empty string throws
  the pinned configuration error verbatim, and the
  narrow signature verified with no option set shows
  the default (no check is made). `DemoResult` gains
  the segment's two signed requests, four verification
  results and the thrown message, and the demo tests
  gain two cases pinning the segment end-to-end (744
  tests in total). Every fixture is fixed — no
  network, no wall clock.
- The CLI demo (`npm run demo`) now closes with an
  alg-fallback segment: the RFC 9421 Appendix B.2.5
  hmac-sha256 wire value — whose signature-input carries
  no `alg` parameter — is verified against its pinned
  shared secret with `algFallback: "infer"` (the
  algorithm is inferred from the secret key's shape and
  reported as `hmac-sha256`) and without the opt-in
  (the legacy `ed25519` default fails with
  `VERIFICATION_ERROR`), and the two caller
  configuration errors print verbatim: a wire
  `alg="ed25519"` paired with a secret key, and the
  no-`alg` wire paired with a secp256k1 key whose shape
  has no supported mapping. `DemoResult` gains the
  segment's wire request, two verification results and
  the two thrown messages, and the demo tests gain two
  cases pinning the segment end-to-end (742 tests in
  total). Every fixture is fixed — no network, no wall
  clock.
- The benchmark (`npm run bench`) now also measures
  `verifyRequest` with `requireExpires` — the
  expiry-presence verify form a receiver uses to
  refuse a signature that carries no `expires` and so
  has no bounded lifetime, which the existing verify
  rows never timed (they pass no requirement, so the
  post-cryptographic presence check was never a
  measured cost). The fixture is one ed25519 request
  signed outside timing with `created` and `expires`
  both pinned, verified at an injected `now` equal to
  `created`. Every measured pass re-pins that the
  result is ok. The hand-built no-`expires` result
  (exactly `MISSING_EXPIRES` with the pinned reason)
  and that same signature's acceptance without the
  option are asserted outside timing. The README
  Benchmarks table was refreshed wholesale from one
  real run and now carries the
  `verifyRequest requireExpires` row.
- The CLI demo (`npm run demo`) now closes with an
  application-tag segment: one key pair signs the same
  fixed request with the pinned tag
  (`payment-webhook-v1`), with another protocol's tag
  (`admin-api-v1`) and with no tag, showing
  `verifyRequest`'s `expectedTag` pin — the matching
  tag verifies, the other tag and the missing tag are
  each rejected with `TAG_MISMATCH` and its pinned
  reason, and the same tagged signature verified with
  no `expectedTag` pinned shows the default (no check
  is made). `DemoResult` gains the segment's three
  signed requests and four verification results, and
  the demo tests gain two cases pinning the segment
  end-to-end (740 tests in total). Every fixture is
  fixed — no network, no wall clock.
- The CLI demo (`npm run demo`) now closes with a Node
  trailers segment: three fixed mock
  `IncomingMessage`-shaped objects show
  `fromNodeRequest`'s trailer normalization — a parsed
  `trailers` object normalized to lowercase keys with
  multi-value fields trimmed and joined, a non-empty
  `rawTrailers` winning over a stale parsed object
  (duplicate raw names merged), and a message with no
  trailers gaining no `trailers` field at all — and a
  request whose `x-checksum` trailer is bound via a
  `;tr` covered component completes a sign ->
  `fromNodeRequest` -> verify round-trip.
  `DemoResult` gains the segment's three normalized
  requests, its signed request and its verification
  result, and the demo tests gain two cases pinning
  the segment end-to-end (738 tests in total). Every
  fixture is fixed — no network, no wall clock.
- The benchmark (`npm run bench`) now also measures
  `verifyRequest` with `maxSignatureAgeSec` — the
  age-capped verify form a receiver uses to bound how
  long a signed message stays replayable when it
  carries `created` but no `expires`, which the
  existing verify rows never timed (they pass no cap,
  so the age computation and its strict `>` boundary
  check were never a measured cost). The fixture is
  one ed25519 request signed outside timing with
  `created` pinned, verified at an injected `now`
  60 seconds later under a 300-second cap. Every
  measured pass re-pins that the result is ok. The
  past-cap result (exactly `SIGNATURE_TOO_OLD` with
  the pinned reason) and the no-`created` bypass (a
  hand-built undated signature still verifies at the
  past-cap instant) are asserted outside timing. The
  README Benchmarks table was refreshed wholesale
  from one real run and now carries the
  `verifyRequest maxSignatureAgeSec (300s cap)` row.
  The bench performs zero network I/O and no
  wall-clock assertions.
- The benchmark (`npm run bench`) now also measures
  `verifyRequest` through a `keyResolver` — the
  keyid→key resolution verify form a gateway runs while
  its keys rotate by keyid, which the existing verify rows
  never timed (they all pass a static `key`, and the
  `memoizeKeyResolver` rows time the resolver cache itself
  rather than a full verification through a resolver). The
  fixture is a plain Map keystore holding two pinned
  ed25519 public keys (generated once outside timing)
  under two pinned kids, with one signed fixture request
  per kid signed outside timing with `created` pinned and
  the verifier's `now` injected at the same instant.
  Every measured pass verifies both fixtures through the
  resolver and re-pins that each result is ok and each
  returned `keyId` equals its pinned kid. The
  unknown-keyid result (exactly `KEY_RESOLUTION_FAILED`
  carrying the unknown kid and the pinned reason) and the
  `key` + `keyResolver` mutual-exclusion configuration
  error are asserted outside timing. The README
  Benchmarks table was refreshed wholesale from one real
  run and now carries the `verifyRequest keyResolver
  (2 keyids)` row. The bench performs zero network I/O
  and no wall-clock assertions.
- The benchmark (`npm run bench`) now also measures
  `JwksKeyStore.restoreSnapshot` — the snapshot-restore
  path a gateway runs at cold start to rebuild its key
  store from the persisted envelope in an existing store
  object, which the existing `exportSnapshot` row never
  timed (it measures only the serialize direction, and
  the static `restore` construction behind the `resolve`
  rows was never itself a measured op). The fixture
  envelope is a pinned three-key set (ed25519 / P-256 /
  RSA, generated once outside timing) exported outside
  timing from a source store refreshed once through a
  counting fake fetch at a pinned fetch time under a
  120-second TTL; the target store is primed through its
  own counting fake fetch with a different single key at
  the instant exactly one TTL later. Every measured pass
  restores the envelope and re-pins that the pinned kid
  resolves, that `stats()` is identical before and after
  the restore (restoring resets no counters), and that
  `isStale()` counts from the envelope's original fetch
  time — so the just-restored store is already stale at
  the boundary instant. The corrupt-envelope rejections
  (an unsupported version and an empty kid, each with its
  pinned full message) and the fail-closed
  unchanged-store assertions are asserted outside timing.
  The README Benchmarks table was refreshed wholesale
  from one real run and now carries the `restore` row.
  The bench performs zero network I/O and no wall-clock
  assertions.
- The CLI demo (`npm run demo`) now closes with a clock
  tolerance segment: a signature created 120 seconds in
  the future verifies under a wide
  `clockSkewToleranceSec` (180 seconds) and is rejected
  with `CREATED_IN_FUTURE` under a narrow one (90), while
  the no-option defaults are pinned by a 30-second-future
  signature verifying and the 120-second-future one
  failing (default skew 60); a signature 30 seconds past
  its `expires` verifies under a wide
  `expiredToleranceSec` grace (60 seconds) and is
  rejected with `EXPIRED` under a narrow grace (20),
  while a signature just 1 second past `expires` fails
  with no option passed (default grace 0 — strict).
  `DemoResult` gains the segment's three signed requests
  and seven verification results, the demo tests gain two
  cases pinning the segment end-to-end (736 tests in
  total), and every clock in the segment is injected —
  no network, no wall clock, no randomness in the
  printed lines.
- The CLI demo (`npm run demo`) now closes with a maximum
  signature age segment: one ed25519 signature pinned at
  the demo's fixed `created` instant with no `expires` is
  verified under the opt-in `maxSignatureAgeSec` cap
  (300 seconds) at three injected instants — inside the
  cap (verifies), exactly at the cap (verifies: the age
  check is a strict `>`), and one second past it
  (rejected with `SIGNATURE_TOO_OLD`) — and a hand-built
  signature carrying no `created` at all (only `expires`,
  `keyid` and `alg`) still verifies at the past-cap
  instant, because a signature with no `created` bypasses
  the age check entirely (orthogonal to
  `requireCreated`). `DemoResult` gains the segment's
  signed requests and four verification results, the demo
  tests gain two cases pinning the segment end-to-end
  (734 tests in total), and every clock in the segment is
  injected — no network, no wall clock, no randomness in
  the printed lines.
- The benchmark (`npm run bench`) now also measures
  `ReplayCache.fromSnapshot` — the snapshot-restore path a
  single-process verifier runs at startup to rebuild its
  replay cache from the persisted snapshot, which the
  existing `exportSnapshot` row never timed (it measures
  only the serialize direction). The fixture is a pinned
  envelope exported outside timing from a fixed-clock
  source cache holding four live nonces under a
  3,600-second TTL. Every measured pass restores the
  envelope, re-pins the rebuilt cache's `size` and zeroed
  `stats()` counters, and re-checks every restored nonce —
  each must still report a replay. The expired-at-restore
  drop (a clock advanced past the oldest entry's TTL drops
  exactly that entry) and the corrupt-envelope rejections
  (unsupported version, malformed entry) are asserted
  outside timing. The README Benchmarks table was
  refreshed wholesale from one real run and now carries
  the `restore` row. The bench performs zero network I/O
  and no wall-clock assertions.
- The benchmark (`npm run bench`) now also measures
  `JwksKeyStore.refresh` single-flight merging — the
  concurrent refresh path a gateway hits at cold start /
  rotation time, which the existing serial
  `refreshIfStale` row never timed. The fixture is a
  one-key store (ed25519, generated once outside timing)
  primed once and made stale by advancing its injected
  clock exactly to the 120-second TTL boundary; a counting
  fake fetch serves one pinned JWKS document and resolves
  on a microtask tick. Every measured batch launches
  eight concurrent `refresh()` calls and re-pins that the
  fetch count and `stats().refreshes` each advanced by
  exactly one and that the pinned kid resolves; a
  shared-failure batch (all eight waiters receiving the
  same rejection from exactly one fetch) and the
  failure-not-cached retry are asserted outside timing.
  The README Benchmarks table was refreshed wholesale
  from one real run and now carries the second `refresh`
  row. The bench performs zero network I/O and no
  wall-clock assertions.
- The benchmark (`npm run bench`) now also measures
  `resolveComponent` — the per-component resolution every
  sign and verify pays once per covered component — which
  the existing `buildSignatureBase` row only ever timed
  bundled with the `@signature-params` serialization.
  The fixture is a fixed eighteen-case corpus over one
  pinned request (query string, status, trailers and an
  associated request attached): ten derived components,
  two plain header fields and six parameterized forms
  (`;bs`, `;sf`, `;key="…"`, `;tr`, and `;req` on both a
  derived component and a header field). Every measured
  pass re-pins each case's resolved value against the
  hand-written expectation, and the unsupported-parameter
  rejection is asserted outside timing. The README
  Benchmarks table was refreshed wholesale from one real
  run and now carries the `resolve` row. The bench
  performs zero network I/O and no wall-clock assertions.
- The benchmark (`npm run bench`) now also measures
  `ReplayCache.stats()` — the observability snapshot a
  verifier's monitoring polls on every tick (live entries
  counted against the injected clock, plus the detached
  hits / misses / evictions counters) — which the existing
  `check` and `exportSnapshot` rows never timed (the check
  row reads `stats()` only once, as a post-run self-check).
  The fixture is a fixed-clock cache (capacity 6, TTL 100
  seconds) whose construction is pinned end to end: one
  entry LRU-evicted during construction and one entry
  exactly at its TTL boundary at the stats instant
  (expired but still in the map), with five live entries.
  Every measured pass re-pins the snapshot against the
  hand-written expectation `{ size: 5, hits: 1, misses: 7,
  evictions: 1 }`, where `size` counts only the live
  entries; the detached-copy semantics and the empty-cache
  all-zero reading are asserted outside timing. The README
  Benchmarks table was refreshed wholesale from one real
  run and now carries the `stats` row. The bench performs
  zero network I/O and no wall-clock assertions.
- The benchmark (`npm run bench`) now also measures the
  ed25519 JWK round trip — the generic `exportPublicKeyJwk` →
  JSON stringify/parse → `importPublicKeyJwk` path for the
  library's default algorithm, in the OKP JWK shape a JWKS
  document actually distributes for ed25519 — which the
  existing per-curve JWK rows (P-256 / P-384 / P-521 /
  RSA-2048) and the ed25519 PEM row never timed. The row
  reuses the shared JWK round-trip helper (extended with an
  optional per-export shape check): every measured pass
  re-pins the exported JWK item by item (`kty` OKP, `crv`
  Ed25519, a non-empty `x`, and no private `d` field), and
  outside timing the re-imported public key must verify a
  signature made with the original private key. The README
  Benchmarks table was refreshed wholesale from one real
  run and now carries the `roundtrip` row. The bench
  performs zero network I/O and no wall-clock assertions.
- The benchmark (`npm run bench`) now also measures
  `JwksKeyStore.refreshIfStale` on a stale snapshot — the
  refresh direction a gateway pays when its key snapshot
  ages out (stale check against the injected clock, one
  fetch, JWK import and kid-index rebuild), which the
  existing `resolve` and `exportSnapshot` rows never
  timed. The store's injected clock is advanced by
  exactly its 120-second TTL before every measured call
  (stale under the `>=` rule), a counting fake fetch
  serves one pinned JWKS document (zero network), and
  every measured pass self-checks that the call reported
  a refresh, that the fetch count advanced by exactly
  one, and that the pinned kid resolves afterwards; the
  not-stale case (returns false, fetch count unmoved) is
  asserted outside timing. An async measurement helper
  (`measureAsync`) was added for promise-returning paths.
  The README Benchmarks table was refreshed wholesale
  from one real run and now carries the `refresh` row.
- The CLI demo (`npm run demo`) now closes with a
  ReplayCache clear segment: a fresh `ReplayCache` under
  the demo's fixed clock records one pinned nonce (a
  miss) and reports its repeat as a replay (a hit), then
  `clear()` is called and the emptied state is printed —
  `size` 0 and `stats()` all zero — after which the same
  nonce checks in as fresh again and the counters
  re-accumulate from zero. Earlier replay demo segments
  showed the cache recording, snapshotting and reporting
  its counters, but never the explicit reset a gateway
  runs at key rotation or for test isolation instead of
  waiting for TTL expiry. `DemoResult` carries the three
  check outcomes, the pre-clear stats, the post-clear
  size and stats, and the post-recheck stats, and the
  demo tests pin the fields and the printed lines. The
  clock is injected; the segment performs zero network
  I/O.
- The benchmark (`npm run bench`) now also measures
  `ReplayCache.exportSnapshot` — the snapshot export a
  single-process verifier runs to persist its tracked
  nonces before a restart (live entries filtered against
  the injected clock and assembled into the detached
  `{ v: 1, entries }` envelope) — over a fixed-clock cache
  whose map holds four recorded nonces: one already
  expired under the TTL and three live nonces at pinned
  `seenAt` values. Every measured pass re-pins the whole
  exported snapshot: version 1, exactly the live-entry
  count, every entry item by item (nonce and `seenAt`,
  first and last included), and the expired nonce absent;
  the detached-copy semantics and the empty-cache export
  (`{ v: 1, entries: [] }`) are asserted outside timing.
  The README Benchmarks table was refreshed wholesale
  from one real run and now carries the `export` row.
  The bench performs zero network I/O and no wall-clock
  assertions.
- The CLI demo (`npm run demo`) now closes with a
  ReplayCache observability segment: a small
  `ReplayCache` (capacity 3, 100-second TTL) under an
  injected clock is driven through a pinned script — two
  fresh nonces (misses), a repeat of the first (a hit),
  a third fresh nonce filling the cache, a fourth whose
  insertion evicts the least recently seen entry, and,
  after the clock advances past the TTL, a fifth whose
  insertion reclaims one expired entry — and `stats()`
  (`{ size, hits, misses, evictions }`) is printed after
  every step with each reading hand-pinned. A returned
  snapshot overwritten with 999s is shown to leave the
  cache unchanged: `stats()` hands out a detached copy,
  never a view. Earlier replay demo segments used a
  cache without ever presenting its observability
  counters, the health view a gateway operator watches.
  `DemoResult` carries the six check outcomes, the
  per-step stats and the post-mutation stats, and the
  demo tests pin the fields and the printed lines.
  Every clock is injected; the segment performs zero
  network I/O.
- The CLI demo (`npm run demo`) now closes with a JWKS
  observability segment: a `JwksKeyStore` is driven
  through one `refresh()` over a counting fake fetch
  (zero network) under an injected clock, and its
  observability surface is printed at three pinned
  instants — before any refresh (`lastRefreshedAt`
  `null`, `isStale()` `true`), at the fetch instant
  (`lastRefreshedAt` pinned, `isStale()` `false` inside
  the 120-second TTL), and at exactly the TTL boundary
  (`isStale()` `true` under the `>=` rule). At the
  boundary a request signed under the pinned keyid
  still verifies through the stale snapshot, a direct
  resolve of the pinned keyid is a hit and a direct
  resolve of an unknown keyid is a miss, and the final
  `stats()` is printed with every field pinned
  (`{ refreshes: 1, refreshFailures: 0, hits: 2,
  misses: 1 }` — the boundary verification contributes
  the first hit). Earlier JWKS demo segments each read
  one slice of store state, so the combined health view
  an operator watches was invisible to demo readers.
  `DemoResult` carries the before/after/boundary reads,
  the fetch count, the signed request and its
  verification, both resolve outcomes and the final
  stats, and the demo tests pin the fields and the
  printed lines. Every clock is injected and no key
  material is printed.
- The benchmark (`npm run bench`) now also measures
  `JwksKeyStore.exportSnapshot` — the snapshot export a
  gateway runs to persist its key store before a restart
  (each key re-exported through the JWK exporter for its
  type and assembled into the `{ v: 1, fetchedAtSec, keys }`
  envelope) — over an offline-restored store holding the
  three supported key shapes (ed25519, P-256 and RSA, one
  freshly generated key pair per shape, generated once
  outside timing) under hand-pinned kids at a pinned
  `fetchedAtSec`. Every measured pass re-pins the whole
  exported envelope: version, fetch time, exactly the
  three pinned kids in restore order, the per-shape `kty`
  dispatch (the EC entry naming P-256), and public-only
  JWK material with no `"d"` member; a never-refreshed
  store's export refusal is asserted outside timing with
  the pinned full message. The README Benchmarks table
  was refreshed wholesale from one real run and now
  carries the `export` row. The bench performs zero
  network I/O and no wall-clock assertions.
- The CLI demo (`npm run demo`) now closes with a JWKS
  snapshot persistence segment: a `JwksKeyStore` is
  refreshed once through a counting fake fetch (zero
  network) under an injected clock, its snapshot is
  exported with `exportSnapshot()` (only the version,
  the original `fetchedAtSec` and the key count are
  printed — never JWK material), the snapshot crosses a
  JSON text round-trip, and `JwksKeyStore.restore()`
  cold-starts a new store from it with the fetch count
  unchanged, its freshness still counting from the
  original fetch. A detached copy of the snapshot with
  private `"d"` material mixed into its key is fed to
  the restored store's `restoreSnapshot()` and printed
  rejected with the full fail-closed message; a request
  signed under the snapshotted keyid is verified through
  the restored store only after that rejection, so the
  passing verification proves the failed restore left
  the good snapshot untouched. A never-refreshed store's
  `exportSnapshot()` is printed refused outright.
  Earlier JWKS demo segments restored a hand-built
  snapshot or fetched live, so the persisted cold-start
  path — and both of its refusal surfaces — was
  invisible to demo readers. `DemoResult` carries the
  exported snapshot, both fetch counts, the restored
  store's size and freshness timestamp, the signed
  request, its verification and both error messages,
  and the demo tests pin the fields and the printed
  lines. Every clock is injected and no key material is
  printed, so the segment's printed lines are identical
  between runs.
- The CLI demo (`npm run demo`) now closes with an RSA
  v1_5 signing segment: the same fixed payment request
  is signed under `rsa-v1_5-sha256` (RSASSA-PKCS1-v1_5,
  RFC 9421 §3.3.2 — the legacy-interop algorithm) with
  an RSA key pair from `generateRsaV15KeyPair`, generated
  once per process, and its `Signature-Input` is printed
  (algorithm and keyid, never key bytes). The same
  request is signed a second time with the same key and
  the two signatures are shown byte-identical — v1_5 is
  deterministic, unlike RSA-PSS — verification is
  printed passing with its label / keyid / alg / nonce
  identity, and the same request with its body tampered
  by one byte is printed rejected with
  `BODY_DIGEST_MISMATCH`. Every earlier RSA demo segment
  signed with RSA-PSS or only guarded RSA keys, so an
  actual v1_5 signing — and its determinism — was
  invisible to demo readers. Outside the printed lines
  the demo asserts the verified identity, the
  byte-identity of the two signatures and the tamper
  rejection code against hand-pinned expectations.
  `DemoResult` carries both signed requests, the
  determinism verdict and both verification results,
  and the demo tests pin the fields and the printed
  lines. Only the determinism verdict is printed, never
  the signature bytes, so the segment's printed lines
  are identical between runs.
- The CLI demo (`npm run demo`) now closes with a
  signature-input value construction segment: the main
  line's covered components and fixed parameters are run
  through `signatureInputValue` — the low-level builder
  `signRequest` uses for one label's `Signature-Input`
  member (`label=` plus the serialized inner list and
  parameters) — and the built value is printed and
  asserted, outside the printed lines, to equal both a
  hand-pinned expectation and the main signed request's
  actual `signature-input` header byte for byte. A second
  call under a different label, over a shorter covered
  set and with all six parameter slots set (expires,
  nonce and tag included), is printed as well, its
  parameters serializing in the fixed
  created/expires/keyid/alg/nonce/tag order. Every
  earlier demo segment consumed the finished header, so
  how one label's member is built was invisible to demo
  readers. `DemoResult` carries both built values, and
  the demo tests pin the fields and the printed lines.
  Every input is a fixed constant, so the segment's
  printed lines are identical between runs.
- The CLI demo (`npm run demo`) now closes with a
  normalized header lookup segment: a fixed header record
  — one field stored under a mixed-case key as a padded
  two-element array, one single string field — is read
  with `getHeader`, the normalized lookup the verifier
  itself uses (the lookup name's case need not match the
  stored key, a multi-value field comes back trimmed and
  joined with ", ", a single string value comes back
  exactly as stored, and a missing field comes back
  `undefined`), and the same record is read with
  `getHeaderRaw` so the two results print side by side:
  the raw read preserves every element's padding, which
  is exactly the difference that makes the two reads easy
  to confuse and exactly why only the raw read may feed a
  `;bs` component. Every earlier demo segment read
  headers only through a full sign/verify path (the
  parsing segments used `getHeaderRaw` alone), so the
  normalized lookup — and its contrast with the raw read
  — was invisible to demo readers. Outside the printed
  lines the demo asserts every lookup result equals the
  hand-pinned expectations. `DemoResult` carries the
  fixture record and all five lookup results, and the
  demo tests pin the fields and the printed lines. Every
  input is a fixed constant, so the segment's printed
  lines are identical between runs.
- The CLI demo (`npm run demo`) now closes with a JWKS
  refresh and rotation segment: a `JwksKeyStore` over a
  counting fake JWKS fetch (zero network) and an injected
  clock is driven through `refreshIfStale()` — the first
  call loads the pre-rotation key (fetch count 1) and a
  request signed under the old keyid verifies through the
  store; a second call 60 seconds into the 120-second TTL
  returns `false` and fetches nothing; past the TTL, with
  the fake endpoint serving only the rotated key, a third
  call returns `true` (fetch count 2), a request signed
  under the rotated keyid verifies, and the retired
  keyid's still-valid signature is rejected with
  `KEY_RESOLUTION_FAILED` because its keyid no longer
  resolves. Every earlier JWKS demo segment restored a
  snapshot and never fetched, so the stale-refresh /
  rotation pick-up — the moment a verifier starts
  trusting a new key and stops trusting the retired one —
  was invisible to demo readers. Outside the printed
  lines the demo asserts every return value, fetch count
  and verified identity equal the hand-pinned
  expectations. `DemoResult` carries the three
  return values, the fetch counts after each probe, both
  signed requests and all three verifications, and the
  demo tests pin the fields and the printed lines.
  Because `refreshIfStale()` is asynchronous, `runDemo()`
  is now `async` (returning `Promise<DemoResult>`) and
  the demo's entry point awaits it; every demo test
  awaits it in turn. Both segment key pairs are fresh
  ed25519 pairs and the clock is injected, so the
  segment's printed lines are identical between runs.
- The CLI demo (`npm run demo`) now closes with an RSA
  JWK key distribution segment: the RSA public key is
  exported with `exportPublicKeyJwkRsa` (only the JWK's
  `kty` and the `n`/`e` lengths are printed — never the
  full modulus), read back through a JSON wire
  round-trip with `importPublicKeyJwkRsa`, and
  completes an `rsa-pss-sha512` sign -> verify
  round-trip, printed passing. Every earlier JWK
  segment covered only the ed25519 (`kty: "OKP"`) and
  EC (`kty: "EC"`) forms, so the RSA form
  (`kty: "RSA"` + `n`/`e`) — the member shape JWKS
  documents carry most often — was invisible to demo
  readers on its own. The EC segment's P-256 JWK fed
  to the RSA importer is printed rejected with the
  importer's exact kty-mismatch error. Outside the
  printed lines the demo asserts the JWK's shape
  (kty, the 342-character `n` length of a 2048-bit
  modulus and the `AQAB` exponent) and the verified
  identity equal the hand-pinned expectations.
  `DemoResult` carries the exported JWK, the signed
  request, the verification and the mismatch message,
  and the demo tests pin the fields and the printed
  lines. The RSA key pair is generated once per
  process (like the RSA guard segment's keys); only
  the JWK shape and the round-trip semantics are
  asserted, so the segment's printed lines are
  identical between runs.
- The CLI demo (`npm run demo`) now closes with an EC
  JWK key distribution segment: one fresh key pair is
  generated per NIST curve (P-256, P-384, P-521), each
  public key is exported with its curve's
  `exportPublicKeyJwkP*` helper (only the JWK's
  `kty`/`crv` and `x` length are printed), read back
  through a JSON wire round-trip with the matching
  `importPublicKeyJwkP*` helper, and completes a
  sign -> verify round-trip under its curve's RFC 9421
  algorithm, printed passing. Every earlier JWK segment
  covered only the ed25519 (`kty: "OKP"`) form, so the
  EC form (`kty: "EC"` + `crv` + `x`/`y`) — the key
  shape gateways and webhook verifiers distribute most
  often — was invisible to demo readers. A P-256 JWK
  fed to the P-384 importer is printed rejected with
  the importer's exact crv-mismatch error. Outside the
  printed lines the demo asserts every JWK's shape
  (kty, crv and both coordinate lengths: 43 / 64 / 88
  base64url chars) and every verified identity equal
  the hand-pinned expectations. `DemoResult` carries
  the exported JWKs, the signed requests, the
  verifications and the mismatch message, and the demo
  tests pin the fields and the printed lines. The key
  pairs are fresh on every run; only the JWK shapes
  and the round-trip semantics are asserted, so the
  segment's printed lines are identical between runs.
- The CLI demo (`npm run demo`) now closes with a
  Signature field parsing segment: the main signed
  request's `signature` value is parsed with
  `parseSignatureField` for the main label, and the
  extracted bytes' length (64 bytes, the ed25519 length)
  and a short hexadecimal prefix are printed — never the
  full signature. The same field is then parsed for a
  hand-pinned unknown label, which is printed rejected
  with the parser's exact `not present in Signature
  field` error. Every earlier segment showed the
  Signature-Input parse layer or consumed the signature
  bytes only inside verification, so how a verifier gets
  the raw bytes it feeds to the cryptographic check was
  invisible to demo readers. Outside the printed lines
  the demo asserts the extracted bytes equal, byte for
  byte, the bytes the signer emitted (decoded
  independently from the header's base64 member), that
  their length equals the pinned ed25519 length, and
  that the unknown-label rejection equals the pinned
  message (the same message shape the parser suites pin
  for their own absent labels). `DemoResult` carries the
  extracted bytes, their hex prefix and the rejection
  message, and the demo tests pin the fields and the
  printed lines. The main key pair is fresh on every
  run, so the printed prefix differs between runs while
  its shape and the rejection line are identical; every
  other input is a fixed demo constant.
- The CLI demo (`npm run demo`) now closes with a
  multi-value header combination segment: a fixed request
  carrying one field twice (a padded two-element array) is
  combined with `joinHeaderValues` and the combination is
  printed — each element trimmed, the elements joined with
  ", " per RFC 9421 §2.5, which is also the wire value the
  signer emits for the field. A request signed over the
  repeated field is printed verifying, and the same request
  with the field replaced by the wrong combination (a bare
  comma join, the space after the comma dropped) is printed
  rejected with `SIGNATURE_MISMATCH`, because the verifier
  rebuilds a different signature base from the wrongly
  joined value. Every earlier segment consumed the
  combination only inside sign/verify or the Node adapter,
  so the combination rule itself — the multi-value
  interop pitfall — was invisible to demo readers. Outside
  the printed lines the demo asserts the combination
  character for character, the signer's emitted wire
  value, the verified identity and the rejection code
  equal the hand-pinned expectations (the same combination
  shape and code
  `test/multiValueHeaderWhitespace.test.ts` pins for its
  own padded fixture). `DemoResult` carries the
  combination, the signed request and both verification
  results, and the demo tests pin the fields and the
  printed lines. Every input is a fixed demo constant, so
  the segment is byte-identical between runs.
- The CLI demo (`npm run demo`) now closes with a
  component-resolution segment: each covered component of
  the main signed request is run through `resolveComponent`
  — the per-component resolver `buildSignatureBase` applies
  — and printed as component -> resolved value (`@method`
  uppercased and `@authority` lowercased from the request
  target, `@path` from the URL, and the `content-digest`
  field's normalized value), and a detached illegal
  component id (`content-digest` carrying the unsupported
  `;zz` parameter) is printed rejected with the resolver's
  exact unsupported-parameter error. Every earlier segment
  showed the finished signature base or consumed resolution
  only inside sign/verify, so how one covered component
  becomes one base line — quoted-field, `;sf` / `;bs` /
  `;tr` and the other parameter semantics included — was
  invisible to demo readers. Outside the printed lines the
  demo asserts every resolved value and the rejection
  message equal the hand-pinned expectations (the same
  values the signature-base segment's printed lines carry,
  and the same `;zz` rejection shape
  `test/reqComponent.test.ts` pins on the sign side).
  `DemoResult` carries the resolved pairs and the rejection
  message, and the demo tests pin the fields and the
  printed lines. To make the segment possible,
  `resolveComponent` is now also exported from the package
  entry point (it was previously reachable only inside
  `src/components.ts`). Every input is a fixed demo
  constant, so the segment is byte-identical between runs.
- The benchmark (`npm run bench`) now also measures
  `signRequest` end to end — one complete signing of the
  shared fixture (signature-base construction, the ed25519
  cryptography and the `signature-input` / `signature`
  header serialization) as a standalone
  `signRequest (ed25519, end-to-end)` row. The fixture is
  fixed (`created=1700000000`, `keyid="bench-key"`,
  `alg="ed25519"`, one ed25519 key pair generated once
  outside timing), and every measured pass re-pins the
  output shape — both signature headers present, the full
  `signature-input` value and the single label `sig1`
  equal to hand-written expectations, the `content-digest`
  header equal to the pinned fixture digest, and the
  signature a single member decoding to 64 bytes — while
  outside timing the signed request is asserted to verify
  with the pinned identity (label / keyid / alg) and the
  same request with its body tampered by one byte
  (amount 100 -> 101) is rejected with
  `BODY_DIGEST_MISMATCH`. The per-algorithm scenario rows
  also time `signRequest`, but they discard the output
  unchecked, so this is the first checked total for the
  sign side. The README Benchmarks table was refreshed
  wholesale from one real run and now carries the new
  `sign` row. The bench performs zero network I/O and no
  wall-clock assertions, and never prints key or
  signature bytes.
- The CLI demo (`npm run demo`) now closes with an ECDSA
  P-521 signing segment: the same fixed payment request is
  signed under `ecdsa-p521-sha512` with a P-521 key pair
  from `generateP521KeyPair` — the generator the library's
  ecdsa tests and bench corpus use — its `Signature-Input`
  is printed, verification passes, and the same request
  with its body tampered by one byte (amount 100 -> 101)
  is rejected with `BODY_DIGEST_MISMATCH`, because the
  covered `content-digest` no longer matches the body.
  The demo's earlier segments show the ed25519 main line,
  the hmac-sha256 gateway line and the P-256 / P-384
  curves, so the widest NIST curve — whose signatures are
  the 132-octet raw r‖s form of RFC 9421 §3.3.6 (66 octets
  per limb), completing the ladder against the P-256
  segment's 64-octet form and the P-384 segment's 96-octet
  form — was invisible to demo readers. Outside the
  printed lines the demo asserts the verified identity
  (label, keyid, alg, nonce) and the tamper rejection
  code equal the hand-pinned expectations (the same
  identity and code `test/ecdsaP521.test.ts` pins for its
  round-trip and tampered-body cases). `DemoResult`
  carries the signed request and both verifications, and
  the demo tests pin the fields, the 132-octet wire
  length and the printed lines. The P-521 key pair is
  fresh on every run, so the signature bytes differ
  between runs while every printed line is identical.

- The CLI demo (`npm run demo`) now closes with a
  Signature-Input parsing segment: the main signed
  request's `signature-input` value is read back raw with
  `getHeaderRaw` and printed truncated to a pinned
  72-character preview, then parsed with
  `parseSignatureInput` for the main label — the parsed
  label, keyid, alg, created and covered components are
  printed. Every earlier demo segment consumed the parsed
  parameters only inside `verifyRequest`, so the parse
  layer a receiver debugs first on an inbound request was
  invisible to demo readers. Outside the printed lines
  the demo asserts the raw value and every parsed field
  equal the hand-pinned expectations (the same parse
  shape the bench parser fixture pins for its own
  inputs), and a detached copy of the raw value with its
  closing parenthesis removed is asserted to throw the
  pinned `malformed Signature-Input: unterminated inner
  list` error — the fail-closed shape a receiver sees on
  a truncated header — whose rejection is printed.
  `DemoResult` carries the raw value, the parse result
  and the tamper error, and the demo tests pin the
  fields and the printed lines. The segment performs
  zero network I/O, and its printed lines are identical
  between runs.

- The CLI demo (`npm run demo`) now closes with an ECDSA
  P-384 signing segment: the same fixed payment request is
  signed under `ecdsa-p384-sha384` with a P-384 key pair
  from `generateP384KeyPair` — the generator the library's
  ecdsa tests and bench corpus use — its `Signature-Input`
  is printed, verification passes, and the same request
  with its body tampered by one byte (amount 100 -> 101)
  is rejected with `BODY_DIGEST_MISMATCH`, because the
  covered `content-digest` no longer matches the body.
  The demo's earlier segments show the ed25519 main line,
  the hmac-sha256 gateway line and the narrower P-256
  curve, so the wider NIST curve — whose signatures are
  the 96-octet raw r‖s form of RFC 9421 §3.3.5 (48 octets
  per limb), against the P-256 segment's 64-octet form —
  was invisible to demo readers. Outside the printed
  lines the demo asserts the verified identity (label,
  keyid, alg, nonce) and the tamper rejection code equal
  the hand-pinned expectations (the same identity and
  code `test/ecdsaP384.test.ts` pins for its round-trip
  and tampered-body cases). `DemoResult` carries the
  signed request and both verifications, and the demo
  tests pin the fields, the 96-octet wire length and the
  printed lines. No key bytes are printed, the segment
  performs zero network I/O, and its printed lines are
  identical between runs.

- The CLI demo (`npm run demo`) now closes with a
  ReplayCache snapshot persistence segment: a request
  signed with a fixed nonce verifies against a
  `ReplayCache` on the demo's fixed clock, the cache is
  exported with `exportSnapshot()`, and a new cache is
  rebuilt with `ReplayCache.restore()` — the restart.
  The same request verified against the restored cache
  is rejected with `NONCE_REPLAY`, and a fresh-nonce
  request verifies against the restored cache and is
  recorded only there. The demo's earlier replay segment
  shows the cache rejecting a second presentation inside
  one process, and its JWKS segment restores a *key*
  store from a snapshot, but the replay cache's own
  cross-restart persistence — the only way its seen
  nonces survive a restart — was invisible to demo
  readers. Outside the printed lines the demo asserts
  the exported snapshot equals the hand-pinned v1 entry
  (the segment nonce at the fixed verify instant), the
  restored rejection code equals the hand-pinned
  `NONCE_REPLAY` expectation (the same snapshot shape
  and code `test/replaySnapshot.test.ts` pins for its
  round-trip case), and the original cache still holds
  only the exported entry after the restored cache
  records the fresh nonce. `DemoResult` carries the
  signed request, both caches' verifications, the
  exported snapshot and both entry counts, and the demo
  tests pin the fields and the printed lines. Only the
  entry count, the fixed nonces and the first-seen
  instant are printed, the segment performs zero network
  I/O, and its printed lines are identical between runs.

- The CLI demo (`npm run demo`) now closes with a
  Content-Digest algorithm guard segment: fixed values are
  run through `assertContentDigestAlg` — the two emittable
  algorithms (`sha-512`, the default, and `sha-256`) pass,
  while a fixed rejected corpus (unknown algorithms
  `sha-1` / `md5`, the empty string, wrong-case spellings
  `SHA-512` / `Sha-256`, a trailing-space spelling
  `sha-512 `, and the non-string values `undefined` /
  `null`) is rejected. The demo's earlier segments emit
  sha-512 / sha-256 `Content-Digest` headers and identify
  their algorithms on the read side with
  `contentDigestAlgOf`, but never showed this write-side
  fail-closed guard, so an unsupported digest algorithm
  being blocked before any hashing was invisible to demo
  readers. Outside the printed lines the demo asserts the
  accepted group all passed and every rejection message
  equals the hand-pinned expectations (the same messages
  `src/digest.ts` builds and the bench corpus /
  contentDigestAlg suite pin). `DemoResult` carries the
  accepted cases and the rejections, and the demo tests
  pin the fields and the printed lines. Each rejected
  value is printed only as a fixed printable label, the
  segment performs zero network I/O, and its printed
  lines are identical between runs.

- The CLI demo (`npm run demo`) now closes with an ECDSA
  P-256 signing segment: the same fixed payment request is
  signed under `ecdsa-p256-sha256` with a P-256 key pair
  from `generateP256KeyPair` — the generator the library's
  ecdsa tests and bench corpus use — its `Signature-Input`
  is printed, verification passes, and the same request
  with its body tampered by one byte (amount 100 -> 101)
  is rejected with `BODY_DIGEST_MISMATCH`, because the
  covered `content-digest` no longer matches the body.
  The demo's earlier segments sign and verify with
  ed25519 and hmac-sha256 only, so the NIST-curve
  algorithm line — supported since the ecdsa-p256-sha256
  work and measured in the bench — was invisible to demo
  readers. Outside the printed lines the demo asserts
  the verified identity (label `sig1`, the segment's
  keyid, alg and nonce) and the tamper rejection code
  equal the hand-pinned expectations (the same identity
  and code `test/ecdsaP256.test.ts` pins for its
  round-trip and tampered-body cases). `DemoResult`
  carries the signed request and both verification
  results, and the demo tests pin the fields, the raw
  64-octet r||s wire form, and the printed lines. The
  segment prints only the `Signature-Input` (algorithm
  and keyid), never key or signature bytes, performs
  zero network I/O, and its printed lines are identical
  between runs even though the P-256 key pair itself is
  fresh per run.

- The CLI demo (`npm run demo`) now closes with an RSA
  modulus-length guard segment: fixed-shape keys are run
  through `assertRsaModulusLength` under a fixed caller
  context (`assertRsaModulusLength demo`) — an RSA public
  key exactly at the 2048-bit floor passes, while a
  1024-bit RSA public key (below the floor) and the main
  line's ed25519 public key (not an RSA key at all) are
  rejected. The demo's earlier segments sign and verify
  with RSA keys but never showed this setup-time guard, so
  a weak or wrong-type RSA key being blocked at the
  boundary was invisible to readers. Outside the printed
  lines the demo asserts the accepted case passed and
  both rejection messages equal the hand-pinned
  expectations (the same messages `src/keys.ts` builds
  from `MIN_RSA_MODULUS_BITS` and the bench corpus /
  rsaV15 suite pin). `DemoResult` carries the accepted
  case and the rejections, and the demo tests pin the
  fields and the printed lines. The RSA key pairs are
  generated once per process (only their types and
  modulus lengths matter), the segment prints only key
  types and modulus lengths, never key bytes, performs
  zero network I/O, and its printed lines are identical
  between runs.

- The CLI demo (`npm run demo`) now closes with an HMAC
  secret-length guard segment: fixed secrets built from a
  fixed fill byte (only their lengths matter) are run through
  `assertHmacSecretLength` — a 32-byte secret passes for
  `hmac-sha256` and a 64-byte secret passes for
  `hmac-sha512` (exactly each algorithm's RFC 2104 floor),
  while a secret one byte below each floor (31 bytes for
  sha256, 63 bytes for sha512) is rejected. The demo's
  earlier segments sign and verify with HMAC keys but never
  showed this setup-time guard, so a weak gateway secret
  being blocked at the boundary was invisible to readers.
  Outside the printed lines the demo asserts the accepted
  group all passed and both rejection messages equal the
  hand-pinned expectations (the same messages `src/keys.ts`
  builds from `MIN_HMAC_SECRET_BYTES` /
  `MIN_HMAC_SHA512_SECRET_BYTES` and the keyLength /
  hmacSha512 suites pin). `DemoResult` carries the accepted
  cases and the rejections, and the demo tests pin the
  fields and the printed lines. The segment prints only
  algorithm names and byte lengths, never key bytes,
  performs zero network I/O, and its printed lines are
  identical between runs.

- The CLI demo (`npm run demo`) now closes with a key-resolver
  memoization segment: a counting resolver over a fixed two-key
  store (the main demo key plus a fresh second keypair) is
  wrapped with `memoizeKeyResolver` — TTL at the library
  default of 300 seconds, the wrapper's injected clock pinned
  to the demo's fixed verify instant so no entry can expire
  mid-segment — and passed as `keyResolver` to
  `verifyRequest`. The main signed request verifies twice
  under the same keyid while the underlying resolver is
  called only once (the second verification is served from
  the cache), and a request signed under a second keyid then
  verifies and advances the underlying call count to two —
  the per-keyid cache shape a gateway in front of a remote
  keystore relies on, which the demo's earlier resolver
  segments (JWKS store, thumbprint pinning) never showed for
  a plain resolver. Outside the printed lines the demo
  asserts all three verifications passed and both call
  counts equal the hand-pinned expectations (1 after the
  repeat, 2 after the second keyid — the same counts
  `test/memoizeKeyResolver.test.ts` pins for its counting
  store). `DemoResult` carries the three verifications and
  both counts, and the demo tests pin the fields and the
  printed lines. The segment prints only keyids and counts,
  never key bytes, performs zero network I/O, and its
  printed lines are identical between runs.

- The CLI demo (`npm run demo`) now closes with a JWK
  public-key import segment: the main line's ed25519 public
  key is exported with `exportPublicKeyJwk`, carried through
  a JSON stringify/parse round-trip exactly as it would
  cross the wire to a gateway, and read back with
  `importPublicKeyJwk` — the inbound half of JWK key
  distribution, which the demo's thumbprint segment (export
  only) never showed and its PEM round-trip segment covers
  only for the PEM format. The main signed request verifies
  with the imported key, and a detached copy of the JWK
  whose `x` coordinate has its first character flipped —
  still a well-formed 32-byte value, so the import succeeds
  — is rejected at verification with `SIGNATURE_MISMATCH`.
  Outside the printed lines the demo asserts the
  imported-key verification, the tampered copy's rejection
  against the hand-pinned code (the rejection shape
  `test/jwk.test.ts` pins for an imported key), and that
  the tamper copy left the exported JWK untouched.
  `DemoResult` carries the exported JWK and both
  verifications, and the demo tests pin the fields and the
  printed lines. Only the exported JWK's shape is printed
  (never the key bytes), the segment performs zero network
  I/O, and no assertion depends on the fresh key's value.
- The CLI demo (`npm run demo`) now closes with a
  nonce-generation segment: `generateNonce()` (the default
  16-byte draw) and `generateNonce(32)` produce fresh
  replay-protection nonces, both printed with their shapes
  (22 / 43 base64url characters, decoding to 16 / 32 bytes),
  and the short nonce signs a fresh request whose verification
  prints the nonce parsed back out. Every earlier segment
  signs with a hand-written nonce constant; this segment
  shows the standard CSPRNG entry point a real signer uses
  instead, since a predictable nonce makes the replay cache
  meaningless. Outside the printed lines the demo asserts
  both shapes against hand-pinned expectations (character
  lengths, decoded byte lengths, base64url alphabet — the
  same shapes `test/generateNonce.test.ts` pins), that the
  two draws differ, and that the parsed-back nonce equals
  the signed one character for character. `DemoResult`
  carries the two nonces, the signed request and its
  verification, and the demo tests pin the fields and the
  printed lines. The segment performs zero network I/O; the
  nonce values are random per run (like the key pair), so
  no assertion depends on their values — only their shapes
  and the sign → verify round-trip are pinned.
- The benchmark (`npm run bench`) now also measures the
  PEM round trip — `exportPublicKeyPem` +
  `exportPrivateKeyPem` on one fixed ed25519 key pair (the
  same shape the CLI demo's PEM segment round-trips,
  generated once outside timing), re-imported with
  `importPublicKey` / `importPrivateKey` — the
  serialization-plus-reparse cost of handing keys over as
  PEM files (SPKI public / PKCS#8 private), the standard
  encoding for gateways, KMS tooling and peer verifiers,
  which the per-curve JWK round-trip rows do not cover.
  Every measured pass asserts both PEM first lines equal
  the hand-pinned type headers and that the re-imported
  public key's JWK thumbprint equals the original's;
  outside timing, the re-imported keys must additionally
  complete a sign → verify over the shared fixture. The
  README Benchmarks table was refreshed wholesale from
  one real run (on a heavily loaded shared host, so the
  absolute numbers are depressed versus earlier tables —
  they remain machine-local measurements, not
  guarantees) and now carries the `PEM round-trip
  ed25519` row. The bench performs zero network I/O and
  no wall-clock assertions; the key pair is random per
  run but no assertion depends on its value.
- The CLI demo (`npm run demo`) now identifies the digest
  algorithm of its already-emitted `Content-Digest` headers
  with `contentDigestAlgOf`, right after the sha-256 segment:
  the main line's header is identified as `sha-512` and the
  sha-256 peer line's as `sha-256`, while a pinned
  sha-1-shaped value (`sha-1=:abc=:`) comes back `undefined`
  — the fail-closed shape a caller must reject, since this
  library cannot emit sha-1. Outside the printed lines the
  demo asserts all three identifications equal the
  hand-pinned expectations. `DemoResult` carries the three
  identification results, and the demo tests pin the fields
  and the printed lines. The segment performs zero network
  I/O and its printed lines are identical between runs.
- The CLI demo (`npm run demo`) now enumerates the dual-signed
  request's signature labels right after the multi-party signing
  segment: `listSignatureLabels` is called over the merged
  `Signature-Input` value and the labels are printed in wire
  order (`sig1`, `gateway` — 2 labels), the enumerate-first
  entry point a receiver uses before verifying each label.
  Outside the printed lines the demo asserts the enumerated
  labels equal the hand-pinned expectation in set and order
  (the same two-label wire-order shape the benchmark pins as
  `PARSER_EXPECTED_LABELS`). `DemoResult` carries the
  enumerated labels, and the demo tests pin the field and the
  printed lines. The segment performs zero network I/O and
  its printed lines are identical between runs.
- The CLI demo (`npm run demo`) now closes with a
  throwing-verification segment: the main signed request is
  verified with `verifyRequestOrThrow`, which returns the
  verified identity (label `sig1`, the demo keyid, `ed25519`,
  the demo nonce) instead of a result object, and the same
  request with the body tampered by one byte (amount 100 ->
  101) is verified again — the call throws a `VerifyError`
  whose stable code is printed. Outside the printed lines the
  demo asserts the returned identity and the thrown code equal
  the hand-pinned expectations (`BODY_DIGEST_MISMATCH`, the
  same code the returning `verifyRequest` reports for that
  tamper) and that the caught error passes the `isVerifyError`
  guard. `DemoResult` carries the returned identity, the
  caught error and the guard result, and the demo tests pin
  all three. The segment performs zero network I/O and its
  printed lines are identical between runs.
- The CLI demo (`npm run demo`) now closes with a PEM key
  round-trip segment: the main line's ed25519 key pair is
  exported with `exportPublicKeyPem` / `exportPrivateKeyPem`,
  only the first line of each PEM (its type header — SPKI
  `-----BEGIN PUBLIC KEY-----` for the public key, PKCS#8
  `-----BEGIN PRIVATE KEY-----` for the private key, both
  hand-pinned) is printed, the PEM texts are imported back
  with `importPublicKey` / `importPrivateKey`, and the
  imported keys complete a fresh sign -> verify round-trip
  over the same fixed request. Outside the printed lines the
  demo asserts the round-trip verification passed and that
  both PEM headers equal the pinned expectations. The segment
  performs zero network I/O; its printed lines are identical
  between runs even though the key pair itself is fresh.
- The benchmark (`npm run bench`) now also measures
  `assertContentDigestAlg` — the content-digest algorithm
  guard every sign/verify that selects a digest algorithm
  pays before any hashing runs (only `sha-512` and
  `sha-256` can be emitted; anything else is a caller
  configuration error) — as one pass over a fixed ten-case
  corpus per measured call: the two emittable algorithms
  (both pass), unknown algorithms (`sha-1` and `md5`),
  the empty string, two wrong-case spellings, a
  trailing-space spelling, and the non-string values
  `undefined` and `null` (all eight illegal shapes throw
  the pinned full configuration-error message). Eight of
  the ten cases throw and are caught inside the measured
  pass — the fail-closed rejection is part of the steady
  state a caller pays. Every expected pass/throw outcome
  is hand-pinned in the bench from the guard's documented
  contract (matching the rejections the contentDigestAlg
  test suite pins independently), never derived from the
  implementation at bench time, self-checked exhaustively
  outside timing, and re-pinned on every measured pass.
  The README Benchmarks table was refreshed wholesale
  from one real run and now carries the third `guard`
  row. The bench performs zero network I/O, zero
  randomness, and no wall-clock assertions.
- The benchmark (`npm run bench`) now also measures
  `signatureInputValue` — the full `Signature-Input` field
  value a signer builds once per label (`label=` plus the
  serialized inner list and parameters) — as one pass over
  a fixed four-case corpus per measured call: a bare
  single-component value with an empty parameter set (the
  value renders as the bare inner list — the function
  builds a value, it does not look one up, so there is no
  missing-label / undefined outcome), the shared four
  components under the label `sig1` with created + keyid +
  alg, a second label, `merchant`, over the same four
  components with all six parameters set, and a `gateway`
  value with parameterized component ids and an escaped
  nonce. Every expected string is hand-pinned in the bench
  from the function's contract (matching values pinned
  independently in the golden, multi-label and nonce test
  suites), never derived from the implementation at bench
  time, self-checked exhaustively outside timing —
  including the dual-label join of the golden and merchant
  values (joined with ", ", the merge the multi-label
  tests build) against a hand-pinned full header literal —
  and re-pinned on every measured pass. The README
  Benchmarks table was refreshed wholesale from one real
  run and now carries the second `serialize` row. The
  bench performs zero network I/O, zero randomness, and
  no wall-clock assertions.
- The benchmark (`npm run bench`) now also measures
  `assertRsaModulusLength` — the RSA modulus-length guard
  every `rsa-v1_5-sha256` sign/verify pays before any RSA
  operation runs (the modulus must be at least
  `MIN_RSA_MODULUS_BITS` = 2048 bits, and the key must be
  an RSA key at all) — as one pass over a fixed seven-case
  corpus per measured call: a 2048-bit RSA public and
  private key at exactly the floor (both pass), a 1024-bit
  RSA public and private key below the floor (both throw
  the pinned modulus message the rsaV15 suite pins for the
  same weak pair on both sides), and three wrong-shape
  keys (an ed25519 public key, a P-256 public key and a
  symmetric secret, each throwing the pinned
  expected-an-RSA-key message for its shape). Five of the
  seven cases throw and are caught inside the measured
  pass — the fail-closed rejection is part of the steady
  state a caller pays. Every expected pass/throw
  outcome, including the exact full throw message under
  the bench's fixed caller context, is hand-pinned in
  the bench from the guard's documented contract, never
  derived from the implementation at bench time,
  self-checked exhaustively outside timing, and
  re-pinned on every measured pass. All keys are
  generated once at bench start; the timed region
  generates no keys. The README Benchmarks table was
  refreshed wholesale from one real run and now carries
  the second `guard` row. The bench performs zero
  network I/O, zero key generation inside timing, and
  no wall-clock assertions.
- The benchmark (`npm run bench`) now also measures
  `assertHmacSecretLength` — the per-algorithm HMAC
  secret-length guard every HMAC sign/verify pays before any
  MAC runs (RFC 2104: the key SHOULD be at least as long as
  the hash output, so hmac-sha256 requires at least 32 bytes
  and hmac-sha512 at least 64) — as one pass over a fixed
  ten-case corpus per measured call: for each algorithm an
  empty secret, one byte below its floor, exactly at its
  floor, and far above it, plus the cross-algorithm pair a
  63-byte secret that passes for hmac-sha256 and a 32-byte
  secret that passes for hmac-sha256 but is rejected for
  hmac-sha512. Six of the ten cases throw and are caught
  inside the measured pass — the fail-closed rejection is
  part of the steady state a caller pays. Every expected
  pass/throw outcome, including the exact floor and byte
  count in each throw message, is hand-pinned in the bench
  from the guard's documented contract (matching the
  messages the keyLength and hmacSha512 suites pin
  independently), never derived from the implementation at
  bench time, self-checked exhaustively outside timing, and
  re-pinned on every measured pass. The secrets are built
  once at bench start from a fixed fill — only their lengths
  matter. The README Benchmarks table was refreshed
  wholesale from one real run and now carries the `guard`
  row. The bench performs zero network I/O, zero randomness
  and no wall-clock assertions.
- The benchmark (`npm run bench`) now also measures
  `contentDigestAlgOf` — the digest-algorithm identification
  a signer appending a second signature pays to pin itself
  to the existing wire Content-Digest value — as one pass
  over a fixed ten-case corpus per measured call: both
  emittable algorithms alone (the pinned wire values of the
  shared fixture body), mixed two-algorithm values in both
  orders (the helper reads only the prefix before the first
  `=`, so a mixed value resolves to its first entry — the
  signer-side pinning contract, not the verifier's
  whole-value sha-512-preferring body check), unknown
  algorithms (sha-1, sha-384), and malformed shapes (an
  uppercase prefix, a leading space, a bare algorithm name
  with no `=`, and the empty string), whose expected result
  is `undefined` — the fail-closed shape a caller turns
  into an explicit rejection. Every expected result is
  hand-pinned in the bench from the helper's documented
  contract, never derived from the implementation at bench
  time, self-checked outside timing, and re-pinned on every
  measured pass. `contentDigestAlgOf` is now also exported
  from the package entry point (it was previously internal
  to the signing path). The README Benchmarks table was
  refreshed wholesale from one real run and now carries
  the `identify` row. The bench performs zero network I/O,
  zero randomness and no wall-clock assertions.
- The benchmark (`npm run bench`) now also measures
  `joinHeaderValues` — the multi-value header combination
  every canonical lookup, signer-side fold and Node-adapter
  fold pays for a repeated header field (RFC 9421 §2.5:
  trim each element, join with ", ") — as one pass over a
  fixed nine-case corpus per measured call: an empty array,
  a single padded value, plain and whitespace-padded
  multi-value arrays (spaces and tabs), and empty-element
  cases (a lone empty string, two whitespace-only elements,
  an empty element in the middle of real values, and an
  empty first element). Empty elements are not dropped —
  they still contribute their separator — and every
  expected combination is hand-pinned in the bench from
  the helper's documented contract (the non-empty pins
  match the multi-value-header test suite), never derived
  from the implementation at bench time, and re-pinned on
  every measured pass. The README Benchmarks table was
  refreshed wholesale from one real run and now carries
  the `join` row. The bench performs zero network I/O,
  zero randomness and no wall-clock assertions.
- The CLI demo (`npm run demo`) now closes with a
  signature-params serialization segment: five fixed (covered
  components, parameters) cases — an empty component list
  carrying the RFC 9421 §B.2.1 parameters, the shared four
  covered components with created + keyid + alg, the same four
  with all six parameters set, four parameterized component ids
  (`;req` / `;tr` / `;name=` / `;key=`), and a nonce whose quote
  and backslash characters must serialize escaped — are run
  through `serializeSignatureParams` and printed as name ->
  serialized pairs, showing how the inner list and the parameters
  in fixed order (created, expires, keyid, alg, nonce, tag)
  assemble into the `@signature-params` line a verifier rebuilds
  byte-for-byte. Every expectation is hand-pinned from the
  serializer's contract, matching the bench corpus and the
  values pinned in the Appendix B, golden,
  parameterized-component and nonce test suites; the segment
  performs zero network I/O and is byte-identical between runs.
- The benchmark (`npm run bench`) now also measures
  `getHeader` / `getHeaderRaw` — the case-insensitive header
  lookup every covered-component resolution pays on the
  signer and the verifier — as one pass over a fixed
  nine-name lookup set against one fixed multi-header
  fixture per measured call (9 names × both helpers = 18
  lookups): mixed-case single strings, a duplicated header
  name under two casings (the first match in insertion order
  must win), and multi-value fields with padded elements, on
  which the canonical form (trimmed, joined with ", ") and
  the raw form (joined untrimmed, the form a `;bs` component
  binds) must differ. Every expected value is hand-pinned in
  the bench from the two helpers' documented contracts and
  re-pinned on every measured pass; missing and
  undefined-valued headers returning `undefined` from both
  helpers are asserted outside timing. The README Benchmarks
  table was refreshed wholesale from one real run and now
  carries the `lookup` row. The bench performs zero network
  I/O, zero randomness and no wall-clock assertions.
- The benchmark (`npm run bench`) now also measures
  `generateNonce` — the nonce generation an anti-replay
  signer pays on every request — as one pass over the two
  fixed byte tiers per measured call: the default 16 bytes
  (128 bits, exercised through the no-argument default) and
  32 bytes (256 bits). The random source is the system
  CSPRNG (`node:crypto` `randomBytes`), so the numbers
  include entropy-source cost. Self-checks assert morphology
  only, on every measured call — exact length (22 base64url
  characters for 16 bytes, 43 for 32, the lengths pinned in
  the generateNonce test suite) and the base64url-only
  character set — and never a specific value. The README
  Benchmarks table was refreshed wholesale from one real
  run and now carries the `generate` row. The bench
  performs zero network I/O and makes no wall-clock
  assertions; the only randomness is the function under
  test itself.
- The CLI demo (`npm run demo`) now closes with a
  dictionary-member extraction segment: one fixed multi-member
  Dictionary value is run through
  `serializeDictionaryMemberValue` once per fixed key (an Integer
  member, a member with parameters, a Decimal member, a Byte
  Sequence member, an Inner List member and a bare key) and each
  extraction is printed as a key -> serialized-value pair, showing
  the member value without its Dictionary key (parameters still
  attached) that a `;key` covered component contributes to the
  signature base. A missing key's `not present` rejection is
  printed as one line. Every expectation is hand-pinned from the
  RFC 8941 §4.1.2 rules, matching the values pinned in the
  `;key` / `;sf` component tests and the bench corpus; the
  segment performs zero network I/O and is byte-identical
  between runs.
- The benchmark (`npm run bench`) now also measures
  `serializeSignatureParams` — the inner-list-plus-parameters
  serialization every sign and verify pays before any
  cryptography runs — as one pass over a fixed five-case corpus
  per measured call: an empty component list carrying the
  RFC 9421 §B.2.1 parameters, the shared four covered
  components with created + keyid + alg, the same four with all
  six parameters set, four parameterized component ids
  (`;req` / `;tr` / `;name=` / `;key=`), and a nonce whose quote
  and backslash characters must serialize escaped. Every
  expected string is hand-pinned in the bench from the
  serializer's contract, matching values pinned independently
  in the Appendix B, golden, parameterized-component and nonce
  test suites, and every measured pass re-pins every case's
  result. `serializeSignatureParams` is also now re-exported
  from the package entry point alongside `signatureInputValue`
  (it was previously only reachable through the components
  module). The README Benchmarks table was refreshed wholesale
  from one real run and now carries the `serialize` row. The
  bench performs zero network I/O and makes no wall-clock
  assertions.
- The CLI demo (`npm run demo`) now closes with a structured-field
  canonicalization segment: three fixed field values (a Dictionary
  with a Decimal member, an Integer Item with leading zeros, a
  Dictionary Byte Sequence member) are run through
  `canonicalizeStructuredFieldValue` and printed as raw ->
  canonical pairs, showing the form a verifier actually compares
  for a `;sf` covered component (Decimals gain three fractional
  digits, leading-zero Integers collapse, Byte Sequences are
  re-encoded). Every expectation is hand-pinned from the RFC 8941
  §4 rules, matching the values pinned in the `;sf` component
  tests and the bench corpus; the segment performs zero network
  I/O and is byte-identical between runs.
- The benchmark (`npm run bench`) now also measures
  `serializeDictionaryMemberValue` — the single-member extraction
  every `;key` covered component pays on the signer and the
  verifier — as one pass over a fixed six-key set against one
  fixed multi-member Dictionary value (an Integer member, a
  member with parameters, a Decimal member, a Byte Sequence
  member, an Inner List member and a bare key) per measured
  call. Every expected serialization is hand-pinned in the bench
  from the RFC 8941 §4.1.2 rules, a missing key's throw is
  asserted outside timing, and every measured pass re-pins
  every entry's result. The README Benchmarks table was
  refreshed wholesale from one real run and now carries the
  `extract` row. The bench performs zero network I/O and makes
  no wall-clock assertions.
- The CLI demo (`npm run demo`) now also prints a signature-base
  segment right after the main line's verification: the RFC 9421
  §2.5 signature base of the main `sig1` signature — the exact
  string that was signed — rebuilt with `buildSignatureBase` over
  the request's actual covered components (`@method`, `@authority`,
  `@path`, `content-digest`), followed by a line mapping each base
  line to its covered component. The base carries no key or
  signature bytes and every input is a fixed demo constant, so the
  segment is byte-identical between runs; it performs zero
  network I/O.
- The benchmark (`npm run bench`) now also measures
  `verifyRequestOrThrow` — the throwing verify wrapper a
  middleware-style caller uses — as two separate rows over a
  fixed ed25519 fixture: the success path (result unwrapping
  over one valid request) and the failure path over the same
  request with one signature byte flipped, where every measured
  call catches a `VerifyError` asserted via `isVerifyError` to
  carry the pinned `SIGNATURE_MISMATCH` code, so the exception-
  construction cost is priced separately. Self-checks run
  outside timing and on every measured call. The README
  Benchmarks table was refreshed wholesale from one real run
  and now carries the `verify` / `throw` rows. The bench
  performs zero network I/O and makes no wall-clock assertions.
- The CLI demo (`npm run demo`) now also closes with a JWK
  thumbprint segment: the demo public key is exported as a JWK, its
  RFC 7638 `jwkThumbprint` is printed, and a request signed with
  that thumbprint as its `keyid` verifies with `expectedKeyId`
  pinned to the same thumbprint, showing the fingerprint-as-keyid
  binding. The segment performs zero network I/O; the thumbprint
  is derived from the demo's fresh key, so it differs between runs
  like the signature itself.
- The benchmark (`npm run bench`) now also measures
  `canonicalizeStructuredFieldValue` — the parse-then-strictly-
  reserialize step every `;sf` covered component pays on the
  signer and the verifier — as one pass over a fixed six-value
  corpus (Dictionary / List / Item shapes, a Decimal member, a
  leading-zero Integer, and a Byte Sequence member) per measured
  call. Every expected serialization is hand-pinned in the bench
  from the RFC 8941 §4 rules and re-pinned on every measured
  pass. The README Benchmarks table was refreshed wholesale from
  one real run and now carries the `canon` row. The bench
  performs zero network I/O and makes no wall-clock assertions.
- The benchmark (`npm run bench`) now also measures the three
  standalone signature parsers a gateway pre-screen calls
  directly — `listSignatureLabels`, `parseSignatureInput` and
  `parseSignatureField` — each as its own row over a fixed
  hand-written dual-label fixture (`merchant` / `gateway`
  members, written out literally in the bench, not produced by
  `signRequest`). Self-checks outside timing pin both members'
  label list, component lists, every parameter and both decoded
  byte strings, plus a hand-pinned malformed set that must all
  throw; every measured call re-pins the core of its result.
  The README Benchmarks table was refreshed wholesale from one
  real run and now carries the three `parse` rows. The bench
  performs zero network I/O and makes no wall-clock assertions.
- The CLI demo (`npm run demo`) now also shows an inbound
  normalization segment: a request signed against a host-with-port
  URL (with `@scheme` and a multi-value `x-trace-hops` header
  covered) is rebuilt from a mock Node `IncomingMessage`-shaped
  object — mixed-case header names, the multi-value header still an
  array, an encrypted socket — through `fromNodeRequest`, the
  normalized method/URL/headers are printed, and the result
  verifies; rebuilding the same wire request with the wrong scheme
  (`http`) is rejected with `SIGNATURE_MISMATCH`. The segment starts
  no server and performs zero network I/O.
- The CLI demo (`npm run demo`) now also shows a sha-256
  Content-Digest segment: the same fixed demo request is re-signed
  with `contentDigestAlg: "sha-256"` for a peer that only accepts
  sha-256 digests, the main line's sha-512 and the peer line's
  sha-256 `Content-Digest` headers are printed side by side on the
  same body, the sha-256 signature verifies, and the same one-byte
  body tamper as the main line is rejected with
  `BODY_DIGEST_MISMATCH`. The segment performs zero network I/O and
  uses the demo's fixed key id, `created` and nonce.
- The benchmark (`npm run bench`) now also measures the per-curve
  JWK export/import round trip: for each of P-256, P-384, P-521 and
  RSA (2048-bit, the library default; its JWK is shared by both RSA
  algorithms), one freshly generated public key (generated outside
  timing) is exported with `exportPublicKeyJwk*`, pushed through a
  JSON stringify/parse round trip, and re-imported with
  `importPublicKeyJwk*` on every measured call. Self-checks outside
  timing require the re-imported key's SPKI DER — produced by
  node:crypto directly, independently of the JWK helpers — to equal
  the original's byte-for-byte. The bench performs zero network I/O.
  The README Benchmarks table was refreshed wholesale from one real
  run and now carries the four `roundtrip` rows.
- The CLI demo (`npm run demo`) now closes with a JWKS key-resolution
  segment: a `JwksKeyStore` is restored offline from a v1 snapshot
  carrying only the demo key's public JWK (`fetchedAtSec` and the
  store clock are pinned to the demo's fixed instants, and the
  configured `fetchImpl` throws if it is ever called, so the segment
  performs zero network I/O), the demo's signed request verifies
  through `keyResolver: (kid) => store.resolve(kid)`, and a request
  signed under an unknown `keyid` is rejected with
  `KEY_RESOLUTION_FAILED`, showing the production gateway
  key-discovery path the earlier segments bypassed by passing a key
  directly.

- The benchmark (`npm run bench`) now also measures the
  `fromNodeRequest` inbound-normalization path: a fixed mock
  `IncomingRequestLike` (seven header entries including a multi-value
  header and an `undefined` entry, trailers in both Node forms, the
  shared 31-byte body) is normalized on every measured call, with
  self-checks outside timing pinning the result field by field
  against a hand-written expected `RequestLike`, the
  parsed-trailers-object form, `rawTrailers` precedence, and the
  no-trailers shape. No real server is started; the bench performs
  zero network I/O. The README Benchmarks table was refreshed
  wholesale from one real run and now carries the `normalize` row.
- The CLI demo (`npm run demo`) now closes with a replay-protection
  segment: the demo's signed request is verified twice against an
  opt-in `ReplayCache` (fixed injected clock, capacity 100, TTL
  3600s) — the first presentation passes, the identical second
  presentation is rejected with `NONCE_REPLAY` — and a request
  signed with a different nonce still verifies, showing that the
  cache rejects repeats, not new nonces.
- The benchmark (`npm run bench`) now also measures the
  `ecdsa-p521-sha512` sign/verify path: the algorithm loop gains the
  P-521 member with the same fixture caliber as the existing
  P-256 / P-384 paths (one fresh `generateP521KeyPair()` pair per
  scenario, outside the timed loops; signatures are the raw r‖s
  form, 132 bytes total), closing the drift left when the algorithm
  itself landed. The README Benchmarks table was refreshed
  wholesale from one real run and now carries the two P-521 rows.
- The benchmark (`npm run bench`) now also measures the
  `ecdsa-p384-sha384` sign/verify path: the algorithm loop gains the
  P-384 member with the same fixture caliber as the existing P-256
  path (one fresh `generateP384KeyPair()` pair per scenario, outside
  the timed loops), closing the drift between the implemented
  algorithm list and the benchmark loop. The README Benchmarks table
  was refreshed wholesale from one real run and now carries the two
  P-384 rows.
- `ecdsa-p521-sha512` signature algorithm (RFC 9421 §3.3.6): NIST
  P-521 with SHA-512, signatures in the raw r‖s form with each integer
  padded to 66 octets (132 octets total) — the highest-strength tier of
  the existing ECDSA support, with the three EC limb widths (32 / 48 /
  66 octets) pinned separately on both sides so a signature from one
  curve never verifies as another's. Includes `generateP521KeyPair()`,
  the `exportPublicKeyJwkP521` / `importPublicKeyJwkP521` JWK helpers
  (`crv: "P-521"`, private material refused, P-256 / P-384 JWKs
  refused), and a `secp521r1` → `ecdsa-p521-sha512` mapping under
  `algFallback: "infer"`. With this, every signature algorithm RFC 9421
  registers is implemented; the unsupported-algorithm tests now pin
  `ed448` (not registered in RFC 9421) instead.
- The benchmark (`npm run bench`) now also measures the
  `jwkThumbprint` key-derivation path: one measured call derives the
  RFC 7638 thumbprint of each of the three exported public JWK shapes
  (ed25519 / P-256 / RSA) over a fixed fixture whose keys come from
  RFC 8032 §7.1, the P-256 generator point, and the RFC 7638 §3.1
  example. Self-checks outside timing pin every shape to an
  independently computed expected thumbprint — the RSA one is the
  value published in RFC 7638 §3.1.
- The CLI demo (`npm run demo`) now also shows the multi-party
  payments flow: after the single-signature script, a payment gateway
  appends a second signature with `addSignature` (label `gateway`,
  hmac-sha256 under a labelled demo-only secret, additionally covering
  `content-type`), the merged `Signature-Input` / `Signature` headers
  are printed, and `verifyAllLabels` verifies both labels. Tampering
  `content-type` then fails only the gateway label
  (`SIGNATURE_MISMATCH`) while the merchant `sig1` label still
  verifies.
- `ecdsa-p384-sha384` signature algorithm (RFC 9421 §3.3.5): NIST
  P-384 with SHA-384, signatures in the raw r‖s form with each integer
  padded to 48 octets (96 octets total) — the P-384 twin of the
  existing `ecdsa-p256-sha256` support, with the two limb widths pinned
  separately on both sides so a signature from one curve never verifies
  as the other. Includes `generateP384KeyPair()`, the
  `exportPublicKeyJwkP384` / `importPublicKeyJwkP384` JWK helpers
  (`crv: "P-384"`, private material refused, P-256 JWKs refused), and a
  `secp384r1` → `ecdsa-p384-sha384` mapping under
  `algFallback: "infer"`.
- `jwkThumbprint(jwk)`: the RFC 7638 JWK Thumbprint (SHA-256 over the
  lexicographic canonical JSON of the required members only, base64url)
  for the three public JWK shapes this library exports (OKP, EC, RSA),
  so both sides of a JWKS distribution derive the same stable `keyid`
  for the same key. Extra members (`kid`/`alg`/`use`) are ignored;
  private JWKs (`"d"` present), missing/empty required members, and
  unsupported `kty` values throw. Verified against the RFC 7638 §3.1
  official example, whose published thumbprint is reproduced exactly.
- RFC 9421 Appendix B.2.2 official test vector (rsa-pss-sha512,
  selective coverage): the published signature base — covering only
  `@authority`, `content-digest`, and `@query-param;name="Pet"`,
  with `created`/`keyid`/`tag` parameters — matches byte-for-byte,
  the published 256-octet signature verifies with node:crypto alone
  under RSASSA-PSS (SHA-512, MGF1-SHA-512, 64-byte salt), and it
  verifies end-to-end through `verifyRequest` (via
  `algFallback: "infer"`, since the vector carries no `alg`
  parameter), returning the tag. The selective-coverage boundary is
  pinned: tampering a covered component fails, changing uncovered
  components still verifies.
- RFC 9421 Appendix B.2.1 official test vector (rsa-pss-sha512,
  minimal coverage): the published signature base — a single
  `@signature-params` line over an empty covered-components list with
  `created`/`keyid`/`nonce` — matches byte-for-byte, the published
  256-octet signature verifies with node:crypto alone under
  RSASSA-PSS (SHA-512, MGF1-SHA-512, 64-byte salt), and it verifies
  end-to-end through `verifyRequest` (via `algFallback: "infer"`,
  since the vector carries no `alg` parameter), returning the nonce.
- RFC 9421 Appendix B.2.3 official test vector (rsa-pss-sha512, full
  coverage): the published signature base matches byte-for-byte, the
  published 256-octet signature verifies with node:crypto alone under
  RSASSA-PSS (SHA-512, MGF1-SHA-512, 64-byte salt), and it verifies
  end-to-end through `verifyRequest` (via `algFallback: "infer"`,
  since the vector carries no `alg` parameter).
- `JwksKeyStore.stats()` observability: detached `{ refreshes,
  refreshFailures, hits, misses }` counters for the store's lifetime —
  refreshes counted once per actual fetch (single-flight merges count
  once), every `resolve()` counted as one hit or miss, and snapshot
  export/restore does not reset the counts.
- The benchmark now also measures the key-resolution hot path:
  `JwksKeyStore.resolve` hits on an offline-restored store (zero
  network), and `memoizeKeyResolver` cache hits and misses (unknown
  keyids, which are never cached), with self-checks on the underlying
  resolver call counts.
- The benchmark now also measures the malformed-input rejection path:
  `verifyRequest` rotating over a 566-case corpus of malformed
  `signature-input` / `signature` values, generated deterministically
  with the parser fuzz test's fixed-seed approach and self-checked to
  always return `{ ok: false, code }` and never throw.
- `fromNodeRequest` now populates `RequestLike.trailers` from a Node
  `IncomingMessage` (`rawTrailers` when present, else `trailers`;
  names lowercased, multi-values joined like headers), so RFC 9421
  `;tr` covered components verify on a real server. Messages without
  trailers produce no `trailers` field, as before.
- The `@request-target` derived component (RFC 9421 §2.2.5): the
  request target in origin form — the path plus, when present, `?`
  and the query — reconstructed from `RequestLike.url` as
  `pathname + search`, so it never contains the scheme or authority
  and a URL fragment never participates. Because `RequestLike` only
  carries an absolute URL, the absolute-form, authority-form, and
  asterisk-form request targets of §2.2.5 cannot be represented and
  are not produced.
- A `package.json` `exports` map for the package root, pointing at
  the built `dist/src` entry with `types`, `import`, and `default`
  conditions (alongside the existing `main` field).
- The benchmark now also measures the replay-detection hot path:
  `ReplayCache.check` hits against a cache prefilled with 1,000
  nonces under a deterministic fake clock (zero network), rotating
  over the whole prefilled set so the LRU recency refresh is
  exercised across entries, with self-checks on the stats counters.
- The benchmark now also measures the `verifyRequest` × `allowedAlgs`
  whitelist path (backlog #860): the same RSA-PSS fixture shape in
  two rows — a hitting whitelist (`["rsa-pss-sha512"]`, full RSA-PSS
  verification, ~15,602 ops/sec / 64.10 µs/op in this run) and a
  missing whitelist (`["ed25519"]`, pre-cryptographic
  `ALG_NOT_ALLOWED` rejection, ~195,686 ops/sec / 5.11 µs/op, about
  12.5× the hit throughput) — each row self-checking every measured
  pass and pinning the opposite half outside timing, with the README
  Benchmarks table refreshed from the same run (Node v24.22.1 /
  AMD EPYC 9D25 shared host).

### Changed

- **Breaking:** `ecdsa-p256-sha256` now uses the signature encoding
  RFC 9421 §3.3.4 actually defines — the raw concatenation of r and s,
  each padded to 32 octets (64 octets total, via node:crypto's
  `dsaEncoding: "ieee-p1363"`) — instead of DER. Signatures this
  library mints are now interoperable with spec-conformant peers, and
  the official Appendix B.2.4 vector verifies end-to-end. DER-encoded
  ECDSA signatures minted by earlier versions of this library are no
  longer accepted, and there is deliberately no DER fallback: this is
  a demo, and silently accepting two encodings would hide exactly the
  interop bug this fix removes.
- `JwksKeyStore` refreshes are now single-flight: concurrent
  `refresh()` / stale `refreshIfStale()` calls share one in-flight
  fetch and its atomic snapshot replacement instead of each fetching;
  a settled refresh is never reused and a failure is never cached.
- `tsconfig.json` now enables `exactOptionalPropertyTypes` (backlog
  #1021, pilot in this repo only): optional properties no longer
  accept an explicit `undefined` assignment, so "field omitted" and
  "field set to `undefined`" are distinct at the type level. This is a
  small type-level breaking change for callers that pass an explicit
  `undefined` for a config option (`SignOptions.tag` / `nonce` /
  `created` / `expires` / `keyId` / `label` / `coveredComponents` /
  `contentDigestAlg` / `structuredFieldTypes`,
  `VerifyOptions.expectedKeyId` / `replayCache` / `key` and the rest):
  omit the field instead. Runtime behavior is unchanged — the library
  already treated an explicit `undefined` exactly like an omitted
  field everywhere. Message and result shapes (`RequestLike`,
  `SignedHttpRequest`, `HttpResponseLike`, `VerifyResult`,
  `VerifyErrorOptions`, the Node `http` adapter `Like` types) genuinely
  carry `undefined` at runtime, so their optional fields are annotated
  `| undefined` and still accept it. The new
  `test/exactOptionalPropertyTypes.test.ts` pins both sides with
  `@ts-expect-error` cases (a regressed type makes the suite go red)
  and one runtime case.

### Tests

- Independent RFC 9421 Appendix vectors added: B.2.6 (ed25519) and
  B.2.4 (ecdsa-p256-sha256) both verify end-to-end (B.2.4 after the
  §3.3.4 encoding fix below; its signature base also reproduces
  byte-for-byte).
- The sha-256 `Content-Digest` path is cross-checked against values
  produced outside this library: hardcoded vectors derived with
  OpenSSL (`openssl dgst -sha256`) plus the published RFC 9530
  Appendix D value for `{"hello": "world"}`. A live OpenSSL
  re-check runs when an `openssl` binary is available and is
  explicitly skipped — never silently passed — when it is not.
- A test executes the README Quickstart's first TypeScript block
  against the built entry point, so a renamed export, a changed
  sign/verify signature, or a stale import path in the first code a
  new reader runs fails the suite. The later Quickstart fragments
  are illustrative snippets and are not executed.
- The parser fuzz timing assertions are de-flaked: the per-call
  50ms wall-clock budget (which failed once at 52.2ms under a
  parallel full-suite run for sub-millisecond work) is now asserted
  on the corpus median against the same 50ms budget, plus a 1000ms
  catastrophic single-case bound, so a systematic slowdown still
  fails while scheduler/GC pauses no longer do.
- The Appendix B.2.5 (hmac-sha256) vector is now verified end-to-end
  through `verifyRequest` — the last Appendix B vector without a
  published-signature end-to-end case. The test assembles the
  published request, `signature-input`, and signature wire values
  and verifies them with `algFallback: "infer"` (B.2.5 is the only
  Appendix B vector whose signature-input omits `alg`, which is the
  case that opt-in exists for), asserting `ok` and the inferred
  `hmac-sha256` algorithm; a tampered `@authority` fails with
  `SIGNATURE_MISMATCH`; and the same vector without the opt-in
  fails with `VERIFICATION_ERROR` (the historical ed25519 default),
  pinning why the fallback stays opt-in.

### Documentation

- `CONTRIBUTING.md`: setup, the honesty hard rules contributions
  are held to, and the pre-submit checks.
- Corrected the `SECURITY.md` content-digest signing claim: body
  binding signs with `sha-512` by default, or `sha-256` when
  `SignOptions.contentDigestAlg` is set to `"sha-256"` (the earlier
  text said signing emitted `sha-512` only).
- Corrected the `package.json` description and keywords to match
  the supported algorithms: the description now lists all six
  (`ed25519`, `hmac-sha256`, `hmac-sha512`, `ecdsa-p256-sha256`,
  `rsa-pss-sha512`, `rsa-v1_5-sha256`) instead of only the first
  two.
- A README "FAQ (honest)" section collecting the positioning
  answers previously scattered across Limitations,
  Interoperability, and SECURITY.md: production use, subset scope,
  third-party interop status, Content-Digest algorithm preference,
  JWKS network behavior, replay limits, and key management. It
  restates existing documented facts only and adds no new claims.

### Fixed

- The default `JwksKeyStore` fetch now forwards the conditional-request init (backlog #1184): the no-timeout default used to be `(u) => globalThis.fetch(u)`, which dropped the second argument carrying `If-None-Match` — so a remembered `ETag` never reached the endpoint on the default path, the endpoint always re-served the document, and `notModified` stayed 0 while `conditionalRefreshes` still counted 1 (the timeout path already forwarded the header, so the bug only showed without `fetchTimeoutMs`). The default is now `(u, init) => globalThis.fetch(u, init)`, and a new loopback regression test in `test/jwksConditionalRefresh.test.ts` proves the default fetch sends `If-None-Match` on the second refresh, is answered 304, and keeps the snapshot with `stats()` `{ refreshes: 2, refreshFailures: 0, hits: 2, misses: 0, conditionalRefreshes: 1, notModified: 1 }` — the test fails against the old one-argument default. No behavior change for stores without a remembered `ETag` (no init is passed at all) or for custom `fetchImpl` implementations.
- `addSignature` / `addResponseSignature` now name themselves in the
  malformed-label error (backlog #1084): both append entry points
  check the label shape with `assertLabelShape(label, caller)` right
  after the empty check, so `"bad label"` / `"a,b"` throw
  `addSignature: "label" must be an RFC 9421 token …` (resp.
  `addResponseSignature: …`) instead of falling through to the
  delegated `signRequest` and reporting `signRequest: …`. The
  rejection itself is unchanged (still before any crypto, still
  before the no-signature-headers and duplicate checks); only the
  attribution is fixed. `assertLabelShape` is exported with an
  optional caller parameter (default `"signRequest"`, so `signRequest`
  / `signResponse` behavior is unchanged) and re-exported from the
  package entry point. `test/appendLabelShape.test.ts` gains 12 tests
  (both malformed labels at both entry points with the caller named
  and `signRequest` absent, legal-label appends still verify on both
  sides, duplicate legal labels still hit the duplicate check first,
  empty-label wording unchanged, shape check before the
  no-signature-headers check); the `labelShape.test.ts` append case
  now pins the new attribution. A mutation run with the caller
  argument dropped turns 7 of the new tests red.

- Response `status` is now validated against the registered HTTP
  status-code range 100-599 (backlog #1080): `assertStatus`
  (`signResponse` / `verifyResponse` / `verifyAllResponseLabels`)
  and both response adapters (`fromNodeResponse`,
  `fromFetchResponse`) reject a non-integer or out-of-range status
  with the range named in the error (e.g. `… got 999 (expected
  100-599)`). Previously only the integer check ran, so 0, 99, 600
  and 999 could be signed and verified and `@status` bound a
  meaningless value; 600-999 are undefined codes (RFC 9110 §15).
  The existing error wording is kept verbatim with the range
  appended, so existing message assertions still match.
  `test/responseStatusRange.test.ts` gains 7 tests (rejection at all
  four entry points for 0/99/600/999, 100/599 sign→verify round-trips
  including `verifyAllResponseLabels`, and 100/599 pass-through in
  both adapters); a mutation run with the range check removed turns
  the new tests red.

- `parseSignatureInput` now finds the inner list's closing
  parenthesis with a quote-aware scan (backlog #1071): the first
  `)` outside a quoted string, with backslash escapes skipped, instead
  of a naive `indexOf(")")`. Previously a `)` inside a quoted value —
  e.g. a header field named `x-a)b` or a `;name="a)b"` parameter —
  truncated the component list, so the verifier rejected its own
  signer's output (or a foreign header) as
  `MALFORMED_SIGNATURE_INPUT`, while `listSignatureLabels` parsed
  the same value correctly. A `)` in a `;name` value still cannot be
  minted by this signer for `@query-param` (a literal `)` is not a
  percent-encoded name, so the resolve step refuses it with
  `SIGNATURE_BASE_BUILD_FAILED`); the parse fix means such a header
  is now rejected semantically instead of mis-parsed. 11 new tests in
  `test/parseSignatureInputQuotedParen.test.ts` (three `;name` paren
  shapes, escaped quote / backslash, an `x-a)b` sign/verify
  round-trip plus tamper to `SIGNATURE_MISMATCH`, semantic-vs-malformed
  rejection, unterminated-list regression, multi-label agreement with
  `listSignatureLabels`, a `)` inside a quoted `;tag`). A
  short-circuit mutation (restoring the naive scan) was verified to
  turn 8 of the 11 new tests red.

- `signRequest` now rejects over-long signing parameters (backlog
  #1066): a `tag` / `nonce` / `keyid` longer than 256 characters
  (`MAX_TAG_LENGTH` / `MAX_NONCE_LENGTH` / `MAX_KEY_ID_LENGTH`,
  exported from the package entry point) and a covered-components
  list longer than 64 (`MAX_COVERED_COMPONENTS`, the same bound the
  verify-side parser already applied) are configuration errors,
  thrown before the signature base is built or any crypto runs, with
  the input request left untouched. Previously the signer would mint
  signatures its own verifier refuses (a 65-component list fails at
  parse time with `MALFORMED_SIGNATURE_INPUT`) or bloated with a
  caller bug pasted into a label field. The 256-character caps are
  deliberately sign-side only: RFC 9421 sets no per-field length
  limit, so a validly signed longer tag, nonce, or keyid from another
  implementation still verifies — the 64 KiB `signature-input` cap
  bounds total header size on the verify side instead. `addSignature`
  / `signResponse` inherit the guards through `signRequest`. 13 new
  tests in `test/signParamLimits.test.ts` (over-long tag/nonce/keyId
  rejections with input untouched, at-the-limit 256-character
  round-trips, 65-component rejection with the parser's wording,
  64-component round-trip, known-alg/wrong-key wording unchanged,
  `addSignature` inheritance, and hand-minted 300-character
  tag/nonce/keyId signatures that verify — pinning the deliberate
  verify-side asymmetry).

- `signRequest` now rejects an unknown `alg` as `unsupported alg`
  (backlog #1058): it previously fell through to the key-shape
  predicate, so the classic downgrade value `"none"` (and any other
  unknown name, e.g. `"ed448"`) was misreported as `alg "…" is
  incompatible with the key` — and the `unsupported alg` branch at
  the end of the crypto dispatch could never be reached by an unknown
  value. An explicit `isSupportedAlg` guard now runs before the shape
  check, so unknown names fail in their own words before the signature
  base is built or any crypto runs, the input request is left
  untouched, and `addSignature` / `signResponse` inherit the guard
  through `signRequest`. The dispatch's final `else` stays as the
  exhaustiveness guard (unreachable today; it exists so a future
  algorithm added to `SignAlg` without a branch fails loudly and so
  TypeScript accepts the signature as definitely assigned), and the
  stale `algMatchesKeyShape` comment that claimed unknown values
  "still fail with `unsupported alg` in the dispatch below" now states
  the real flow. Algorithm names are matched exactly on both sides —
  a miscased `"ED25519"` is unsupported, not ed25519 — and the verify
  side keeps returning `UNSUPPORTED_ALG` for unknown wire values. 10
  new tests in `test/signUnknownAlg.test.ts` (sign-side `"none"` /
  `"ed448"` / `""` / `"ED25519"` rejections with input untouched,
  `"none"` with an HMAC key, known-alg/key-mismatch wording
  unchanged, `addSignature` inheritance, ed25519 round-trip control,
  verify-side `"none"` / `"ED25519"` → `UNSUPPORTED_ALG`); the
  `createVerifiedHandler` unknown-alg case in
  `test/nodeHttpVerifiedHandlerSignResponse.test.ts` now expects the
  corrected message.
- The verifier now rejects a repeated covered component (backlog
  #1001): `parseComponentIds` in `src/components.ts` previously only
  pushed identifiers, so `("@method" "@method" "@path")` was accepted
  and the signature base carried the same line twice — the signer
  already refused to mint that shape (`signRequest`'s
  `assertNoDuplicateCoveredComponents`), but a foreign or hand-built
  signature could still verify. The parse layer now throws on the
  duplicate and on a list longer than the new exported cap
  `MAX_COVERED_COMPONENTS` (64), and `verifyRequest` converges both
  to `MALFORMED_SIGNATURE_INPUT` before any crypto runs (per label in
  `verifyAllLabels`, and through `verifyResponse`'s delegation). The
  duplicate rule mirrors the sign side's `coveredComponentKey`
  (base lowercased, parameter names lowercased in listed order,
  values verbatim), so `"@method"` + `"@method";req` is still not a
  duplicate (`;req` reroutes the binding) and parameter order
  variants are distinct entries on both sides. The README's
  sign-side guards sentence (which claimed the verifier would
  rebuild and accept the duplicated base), Limitations, the
  interop-hazards list, and the `MALFORMED_SIGNATURE_INPUT` error
  table row now state the rejection. 14 new tests in
  `test/duplicateCoveredComponents.test.ts`.
- `fromNodeResponse` now rejects a non-integer `res.statusCode` at the
  adapter boundary (backlog #931): it previously checked only for a
  missing status, so a string `"200"` slipped through and verified as
  status 200 (`@status` resolution stringifies whatever it is given)
  while `signResponse` / `verifyResponse` reject non-integer statuses
  outright. A non-integer status now throws a descriptive
  configuration `Error` (`res.statusCode must be an integer HTTP
  status code, got …`); floats, `NaN`, booleans and `null` are refused
  the same way instead of surfacing as an opaque
  `SIGNATURE_MISMATCH`. New `test/nodeHttpResponse.test.ts` cases (6)
  pin the five rejections and an integer-404 end-to-end verification.
- RSA JWK import now enforces the 2048-bit modulus floor (backlog
  #917): `importPublicKeyJwkRsa` in `src/keys.ts` calls
  `assertRsaModulusLength` after node:crypto accepts the JWK, so a
  1024-bit or degenerate (e.g. all-zero) RSA modulus is refused at
  import with an `invalid JWK: RSA modulus must be at least 2048
  bits, got N bits` error instead of being parked until a verify
  happens to use it. `JwksKeyStore.refresh()` inherits the check, so
  a JWKS document containing a sub-floor RSA entry fails the whole
  refresh atomically and the previous snapshot stays untouched. New
  `test/rsaJwk.test.ts` cases (verbatim 1024-bit rejection, JSON-wire
  variant, all-zero and tiny moduli, 2048/3072-bit import-and-verify)
  and `test/jwks.test.ts` cases (1024-bit entry refresh failure with
  old snapshot intact, mixed-document atomicity plus recovery,
  all-zero-modulus entry refresh failure) pin the behavior; the
  `RsaPublicJwk` caveat and the README JWK section now state the
  floor is enforced at import (modulus primality remains unchecked).
- The README Limitations section no longer says `;sf` covers "the
  RFC 8941 core types only" (backlog #988): the parser has supported
  the RFC 9651 Date and Display String types since backlog #926, and
  the `;sf` section and the FAQ already said so — only Limitations
  lagged behind. It now reads "covers the RFC 9651 types (including
  Date and Display String)". The `;sf` + Date / Display String
  sign→verify round-trips were verified to already exist in
  `test/structuredFieldDateDisplayString.test.ts`; the one gap was a
  tamper case for Display String, so one new test pins a tampered
  Display String value failing with `SIGNATURE_MISMATCH`.

### Fixed

- `verifyRequest` now validates the global clock options (backlog
  #1074): `now` must be a non-negative integer number of Unix
  seconds (the same integer discipline the signing side enforces on
  `created`/`expires`), `clockSkewToleranceSec` must be a positive
  finite number, and `expiredToleranceSec` must be a non-negative
  finite number — the same rules the per-label maps already
  enforced. Previously a NaN `now` (e.g. derived from a failed
  `Date.parse` in a webhook receiver) silently disabled every
  freshness check, since all comparisons against NaN are false, and
  a NaN tolerance disabled its own check the same way; a negative
  skew or tolerance silently rejected legal signatures. Bogus
  values now throw a configuration `Error` before any header is
  read and before any crypto runs. `verifyResponse` and
  `verifyAllResponseLabels` inherit the check through delegation,
  and `verifyAllLabels` through its per-label `verifyRequest`
  calls; the per-label maps are still validated independently. 22
  new tests in `test/verifyClockOptions.test.ts`. A short-circuit
  mutation (disabling the new assertion) was verified to turn 19
  of the 22 new tests red.

## [0.1.0]

The only version declared in `package.json`. Entries cover the commit
history from the initial commit (2026-10-02) through 2026-10-11.

### Added

- RFC 9421 HTTP message signing and verification demo (ed25519 and
  hmac-sha256), with RFC 9530 `Content-Digest` body binding.
- Typed verification errors with stable failure codes, a configurable
  expiry grace period (`expiredToleranceSec`), and `requireCreated` /
  `requireExpires` / `maxSignatureAgeSec` verification options.
- Replay protection: `nonce` signature parameter support, a secure
  `generateNonce()` helper, `VerifyOptions.requireNonce`, a pluggable
  `NonceStore` interface with an in-memory `ReplayCache` implementation
  (including observability counters and snapshot export/restore for
  restart persistence).
- Multi-signature support: `addSignature` for appending a second party's
  signature, and `verifyAllLabels` batch verification returning per-label
  results (with per-label key resolvers and per-label keyid pinning) so
  one bad label does not block the others.
- Key handling: `expectedKeyId` keyid pinning, a keyid-to-key resolver,
  `memoizeKeyResolver` with TTL caching and an LRU `maxEntries` bound,
  JWK public-key import/export (ed25519, P-256, and RSA per RFC 7518
  §6.3), and a `JwksKeyStore` for JWKS network key discovery with
  `refreshIfStale()` and snapshot export/restore.
- Additional signature algorithms: ecdsa-p256-sha256, rsa-pss-sha512,
  hmac-sha512, and rsa-v1_5-sha256, plus an opt-in `algFallback: "infer"`
  mode for a missing `alg` parameter, and enforcement of a minimum
  32-byte HMAC secret length.
- RFC 9421 component coverage: `@query`, `@status`, and `@query-param`
  (with `;name`) derived components, and the `;req`, `;sf`, `;bs`,
  `;key`, and `;tr` component parameters; `requiredComponents`
  enforcement of covered components; the `tag` signature parameter with
  `expectedTag` pinning; optional `keyId` in `signRequest`.
- Content-Digest options: `SignOptions.contentDigestAlg` emitting a
  sha-256 digest, and accepting sha-256 as a fallback when no sha-512
  digest is present.
- A Node `http` request adapter for webhook receivers, a benchmark
  script (`npm run bench`) measuring real sign/verify throughput, and
  a CLI demo (`npm run demo`) showing a sign/verify round-trip with
  tamper rejection.

### Fixed

- Reject signatures whose `expires` precedes `created`, duplicate
  signature-input parameters, empty-string nonces, and signature labels
  that are not valid RFC 9421 tokens.
- Unify multi-value header whitespace normalization, and preserve the
  response status through `addSignature`.
- Fail fast on invalid `signRequest` configuration instead of producing
  an unverifiable signature.
- Correct the package entry points and README quickstart imports, which
  pointed at a nonexistent `dist/index.js`.

### Tests

- Negative verification cases (clock skew, missing covered header, wrong
  HMAC key, unsupported algorithm, sha-512 body binding) and
  content-digest edge cases (multiple digest algorithms, tampered
  digest header, digest/body mismatch).
- An independent RFC 9421 Appendix B.2.5 interop golden vector, and a
  parser fuzz suite for the signature-input/signature parsers.

### Documentation

- An honest interoperability status section and `SECURITY.md` describing
  the demo scope and which assumptions do not carry to production.
- Corrections to stale README and `SECURITY.md` claims (algorithm
  coverage, `verifyAllLabels`, key resolver, parser fuzz, test counts,
  and the `MISSING_CONTENT_DIGEST` error description).

### CI and packaging

- GitHub Actions workflows running the test suite on push and pull
  requests (Node 20/22), and publishing to GitHub Packages as
  `@toniadreal/rfc9421-signing-demo` on Node 22.
- An MIT `LICENSE` file.
