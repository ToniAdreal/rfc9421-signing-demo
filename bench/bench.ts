/**
 * Local micro-benchmark for the RFC 9421 signing demo.
 *
 * Measures real, locally-observed sign/verify throughput for each
 * algorithm in the benchmark loop below (ed25519, hmac-sha256,
 * hmac-sha512, ecdsa-p256-sha256, ecdsa-p384-sha384,
 * ecdsa-p521-sha512, rsa-pss-sha512,
 * rsa-v1_5-sha256) on the machine that
 * runs it, plus a multi-party scenario (merchant ed25519 + gateway
 * hmac-sha256 dual labels via verifyAllLabels) and its throwing twin
 * (`verifyAllLabelsOrThrow` over the same dual-signed shape — merchant
 * `sig1` ed25519 with a pinned nonce, gateway hmac-sha256, `created`
 * pinned, see THROW_ALL_* below — self-checked on every measured pass
 * with both results ok in wire order, each with its pinned label /
 * keyid / alg and the merchant nonce, and the one-byte-tampered-body
 * call throwing the first label's `VerifyError`
 * (`BODY_DIGEST_MISMATCH` for `sig1`) with the non-throwing contrast
 * showing both labels failing with that code, asserted outside
 * timing) and the key-resolution
 * hot path a gateway verifier hits on every request: `JwksKeyStore.resolve`
 * (Map hit on an offline-restored snapshot, zero network), plus the
 * cutoff-refusal path the same gateway pays when its JWKS refresh has
 * gone quiet: `JwksKeyStore.resolve` under the opt-in `maxStaleSec`
 * cutoff (a known kid against an over-age three-shape snapshot restored
 * offline, self-checked on every measured pass with the `undefined` pin
 * and the `staleResolutions` counter stepping by exactly warmup + timed
 * iterations, with the in-window, exact-boundary, refresh-recovery and
 * restored-old-snapshot halves asserted outside timing), and
 * `memoizeKeyResolver` cache hits / misses, and its async twin
 * `memoizeAsyncKeyResolver` cache hits / misses over a counting
 * async resolver on a fixed clock (self-checked on every measured
 * pass with `stats().hits` / `stats().misses` stepping by exactly
 * one, the hit returning the pinned key, the miss penetrating to
 * the underlying resolver every time, and the never-cached halves —
 * unknown keyid and rejecting resolver — asserted outside timing),
 * plus the endpoint-rule
 * path a gateway runs when it hardens its JWKS endpoint against
 * plaintext downgrade: `JwksKeyStore` with `requireHttps: true` over
 * an https endpoint restored offline (the http-endpoint construction
 * rejection with its pinned error and zero fetches, and the
 * https-endpoint construction performing no fetch, both asserted
 * outside timing), self-checked on every measured pass (the pinned
 * kid resolves), plus the snapshot-export
 * path a gateway runs to persist its key store for a cold start:
 * `JwksKeyStore.exportSnapshot` over an offline-restored store holding
 * the three supported key shapes (ed25519 / P-256 / RSA, pinned kids
 * and a pinned `fetchedAtSec` — see JWKS_EXPORT_* below), self-checked
 * on every measured pass against the hand-pinned envelope (version,
 * fetch time, kid order, per-shape `kty`, public-only JWK fields with
 * no `"d"`), with a never-refreshed store's export refusal asserted
 * outside timing, plus the JWKS-document-build path a signer runs on
 * every key rotation: `buildJwksDocument` over a fixed three-shape
 * entry list (ed25519 / P-256 / RSA, pinned kids — see
 * JWKS_DOCUMENT_* below), self-checked on every measured pass
 * against the hand-pinned document (kid order, per-shape `kty`,
 * public-only JWK fields with no `"d"`), with the assembled
 * document restored offline into a `JwksKeyStore` and all three kids
 * resolving, and the duplicate-kid refusal, asserted outside timing,
 * plus the snapshot-restore path a gateway runs at
 * cold start: `JwksKeyStore.restoreSnapshot` restoring a pinned
 * three-shape envelope (exported outside timing from a source store
 * refreshed once through a counting fake fetch) into an existing
 * target store primed through its own counting fake fetch,
 * self-checked on every measured pass (the pinned kid resolves
 * after the restore, `stats()` is identical before and after it —
 * restoring resets no counters — and `isStale()` counts from the
 * envelope's original fetch time, so an envelope exactly at its
 * TTL boundary in the target's clock restores stale), with the
 * corrupt-envelope rejections (unsupported version, malformed
 * kid) and the fail-closed unchanged-store assertions outside
 * timing, plus the signed-snapshot path a gateway runs across a
 * restart during a JWKS outage: `JwksKeyStore.exportSignedSnapshot`
 * over a three-shape store and `JwksKeyStore.restoreSignedSnapshot`
 * over its JSON round-trip (the canonical-JSON sort plus HMAC
 * cost a restart pays), self-checked on every measured pass
 * (envelope version, fetch time, kid order, per-shape `kty`,
 * public-only JWK fields, 64-hex MAC, restored size, fetch time
 * and pinned-kid resolution), with the full `verifyRequest`
 * round-trip over all three restored keys and the tampered-envelope
 * / wrong-secret rejections (old store untouched, re-exported
 * envelope identical) asserted outside timing, plus the key-resolution verify path a gateway runs
 * on every request whose keys rotate by keyid: `verifyRequest`
 * with a `keyResolver` over a pinned two-keyid Map keystore
 * (two ed25519 fixtures signed outside timing with `created`
 * pinned, the verifier's `now` injected at the same instant),
 * self-checked on every measured pass (both results ok and
 * each returned `keyId` equal to its pinned value), with the
 * unknown-keyid `KEY_RESOLUTION_FAILED` result and the
 * `key` + `keyResolver` mutual-exclusion configuration error
 * asserted outside timing, plus the maximum-signature-age
 * verify path a receiver runs to bound replayability of
 * long-lived signed messages: `verifyRequest` with
 * `maxSignatureAgeSec` over one ed25519 fixture signed
 * outside timing with `created` pinned (the verifier's
 * `now` injected 60 seconds later, inside the 300-second
 * cap — see MAX_AGE_* below), self-checked on every
 * measured pass (the result is ok), with the past-cap
 * `SIGNATURE_TOO_OLD` result (pinned code and reason) and
 * the no-`created` bypass (a hand-built undated signature
 * still verifies at the past-cap instant) asserted
 * outside timing, plus the expiry-presence verify path a
 * receiver runs to refuse signatures with no bounded
 * lifetime: `verifyRequest` with `requireExpires` over one
 * ed25519 fixture signed outside timing with `created` and
 * `expires` both pinned (the verifier's `now` injected at
 * the `created` instant — see REQUIRE_EXPIRES_* below),
 * self-checked on every measured pass (the result is ok),
 * with the hand-built no-`expires` signature's pinned
 * `MISSING_EXPIRES` result (code and reason) and that same
 * signature's acceptance without the option asserted
 * outside timing, plus the created-presence verify path a
 * receiver runs to refuse undated signatures:
 * `verifyRequest` with `requireCreated` over a hand-built
 * no-`created` signature (built with `buildSignatureBase`
 * + `signatureInputValue` + a raw ed25519 sign, the shape
 * `test/requireFreshness.test.ts` uses, because
 * `signRequest` always emits `created` — see
 * REQUIRE_CREATED_* below), self-checked on every
 * measured pass (the result is exactly the pinned
 * `MISSING_CREATED` code and reason), with that same
 * signature's acceptance without the option, a dated
 * fixture's acceptance under the requirement, and a
 * forged no-`created` signature's pinned
 * `SIGNATURE_MISMATCH` result (the crypto check runs
 * first) asserted outside timing, plus the
 * application-tag-pinning verify
 * path a receiver runs for cross-protocol replay
 * protection: `verifyRequest` with `expectedTag` over one
 * ed25519 fixture signed outside timing with `created`
 * pinned and `tag` pinned to one application protocol
 * (the verifier's `now` injected at the `created` instant —
 * see EXPECTED_TAG_* below), self-checked on every
 * measured pass (the result is ok and the returned `tag`
 * equals the pinned value), with the same signature's
 * pinned `TAG_MISMATCH` result (code and reason) under a
 * different expectation, the no-`tag` signature's pinned
 * `TAG_MISMATCH` (`got no tag`) result, and that same
 * signature's acceptance without the option asserted
 * outside timing, plus the replay-defense verify
 * path a receiver runs to refuse already-seen
 * requests: `verifyRequest` with `replayCache` over
 * one ed25519 fixture signed outside timing with
 * `created` pinned and a pinned `nonce` (the
 * verifier's `now` injected at the `created`
 * instant, and the cache shares that injected
 * instant — see REPLAY_CACHE_* below), self-checked
 * on every measured pass (each measured op verifies
 * the fixture once against a fresh cache — the
 * nonce is recorded and the result is ok — then
 * verifies again and re-pins exactly the pinned
 * `NONCE_REPLAY` code and reason), with that same
 * fixture's double acceptance without a cache, a
 * nonce-less signature's double acceptance under a
 * cache, and a forged signature's non-polluting
 * `SIGNATURE_MISMATCH` result asserted outside
 * timing, plus the custom-store verify path a
 * gateway runs when it brings its own nonce store:
 * `verifyRequest` with a caller-supplied `Map`-backed
 * `NonceStore` over two ed25519 fixtures sharing one
 * pinned `nonce` string but signed under different
 * keyids (the verifier's `now` injected at the
 * `created` instant — see CUSTOM_NONCE_STORE_* below),
 * self-checked on every measured pass (each measured
 * op verifies both fixtures against a fresh store —
 * both results ok, and the store holds exactly one
 * entry per keyid scope), with the same-keyid second
 * presentation's pinned `NONCE_REPLAY` code and
 * reason, the keyid-less signature's `""`-scope
 * isolation, and a forged signature's non-polluting
 * `SIGNATURE_MISMATCH` result asserted outside
 * timing, plus the nonce-presence verify path a
 * receiver runs to refuse nonce-less signatures before
 * they ever reach the replay store: `verifyRequest` with
 * `requireNonce` over one ed25519 fixture signed outside
 * timing with `created` pinned and `nonce` pinned (the
 * verifier's `now` injected at the `created` instant —
 * see REQUIRE_NONCE_* below), self-checked on every
 * measured pass (the result is ok and the returned
 * `nonce` equals the pinned value), with a nonce-less
 * signature's pinned `MISSING_NONCE` result (code and
 * reason) and that same signature's acceptance without
 * the option asserted outside timing, plus the
 * key-rotation verify path a receiver runs while a
 * signer rolls keys during a rotation window:
 * `verifyRequest` with `candidateKeys` over one ed25519
 * fixture signed outside timing with `created` pinned
 * under the new key (the verifier's `now` injected at
 * the `created` instant — see CANDIDATE_KEYS_* below),
 * self-checked on every measured pass (the result is ok,
 * and the same fixture fails with only the old key in
 * the list, proving the walk reaches the second
 * candidate), with the old-key fixture's acceptance
 * inside the window, a retired-key fixture's pinned
 * `SIGNATURE_MISMATCH`, and the `candidateKeys` + `key`
 * mutual-exclusion configuration error asserted outside
 * timing, plus the content-digest-presence verify path a receiver runs
 * to refuse bodies that carry no digest before any
 * crypto runs: `verifyRequest` with
 * `requireContentDigest` over one ed25519 fixture
 * signed outside timing with `created` pinned and the
 * body pinned (the verifier's `now` injected at the
 * `created` instant — see REQUIRE_CONTENT_DIGEST_*
 * below), self-checked on every measured pass (the
 * result is ok and the covered components include
 * `content-digest`), with a digest-less signature's
 * pinned `MISSING_CONTENT_DIGEST` result (code and
 * reason) and that same signature's acceptance without
 * the option asserted outside timing, plus the clock-skew
 * verify path a
 * receiver runs to tolerate a signer clock running ahead:
 * `verifyRequest` with `clockSkewToleranceSec` over one
 * ed25519 fixture signed outside timing with `created`
 * pinned 30 seconds ahead of the verifier's injected
 * `now` (see CLOCK_SKEW_* below), self-checked on every
 * measured pass (the result is ok under a 120-second
 * tolerance), with the same fixture's pinned
 * `CREATED_IN_FUTURE` result (code and reason) under a
 * 10-second tolerance, its acceptance exactly at the
 * tolerance boundary (the comparison is strict `>`), and
 * its acceptance with no option passed (the 60-second
 * default covers the 30-second skew) asserted outside
 * timing, plus the expired-grace verify path a receiver
 * runs to accept a just-expired signature inside a
 * caller-pinned grace window: `verifyRequest` with
 * `expiredToleranceSec` over one ed25519 fixture signed
 * outside timing with `expires` pinned 30 seconds before
 * the verifier's injected `now` (see
 * EXPIRED_TOLERANCE_* below), self-checked on every
 * measured pass (the result is ok under a 120-second
 * grace), with the same fixture's pinned `EXPIRED`
 * result (code and reason) under a 10-second grace, its
 * acceptance exactly at the grace boundary (the
 * comparison is strict `>`), its rejection under the
 * default zero grace, and a hand-built born-expired
 * signature's pinned `INVALID_TIME_WINDOW` result
 * inside a wide grace asserted outside timing, plus the key-id binding verify path a
 * receiver runs to pin the expected signer key:
 * `verifyRequest` with `expectedKeyId` over one
 * ed25519 fixture signed outside timing with `created`
 * pinned under a pinned keyid (see EXPECTED_KEY_ID_*
 * below), self-checked on every measured pass (the
 * result is ok and its returned `keyId` equals the
 * pinned value), with the mismatched pin's pinned
 * `KEYID_MISMATCH` result (code and reason), the
 * hand-built no-keyid signature's `KEYID_MISMATCH`
 * result with the `got no keyid` reason shape, and
 * that signature's acceptance with no option passed
 * asserted outside timing, plus the per-label key-id
 * binding verify path a multi-party receiver runs to
 * pin each signer's key independently:
 * `verifyAllLabels` with `expectedKeyIds` over a dual
 * ed25519 fixture signed outside timing with `created`
 * pinned under two pinned keyids (see
 * EXPECTED_KEY_IDS_* below), self-checked on every
 * measured pass (both results are ok, in wire order,
 * and each returned `keyId` equals its label's pinned
 * value), with one label's mismatched pin returning
 * the pinned `KEYID_MISMATCH` result (code and
 * reason) while the other label still verifies, a
 * label missing from the map falling back to the
 * global `expectedKeyId` (both the matching and the
 * mismatching fallback halves), and an empty-string
 * map value throwing the pinned configuration error
 * asserted outside timing, plus the per-label key-resolution
 * verify path a multi-party receiver runs when each
 * signer's keyids live in a separate keystore:
 * `verifyAllLabels` with `keyResolvers` over a dual
 * ed25519 fixture signed outside timing with `created`
 * pinned under two pinned keyids, each belonging to
 * its own resolver (see KEY_RESOLVERS_ALL_* below),
 * self-checked on every measured pass (both results
 * are ok, in wire order, and each returned `keyId`
 * equals its label's pinned value), with one label's
 * resolver returning `undefined` giving that label
 * the pinned `KEY_RESOLUTION_FAILED` result while
 * the other label still verifies, a label missing
 * from the map falling back to the global
 * `keyResolver`, a non-function map value throwing
 * the pinned configuration error, and `keyResolvers`
 * combined with `keys` throwing the pinned
 * mutual-exclusion configuration error asserted
 * outside timing, plus the per-label nonce-presence
 * verify path a multi-party receiver runs when only
 * one signer must carry a nonce: `verifyAllLabels`
 * with `requireNonceByLabel` over a dual ed25519
 * fixture signed outside timing with `created`
 * pinned (merchant with a pinned nonce, gateway
 * without one — see REQUIRE_NONCE_BY_LABEL_* below),
 * self-checked on every measured pass (one measured
 * op verifies both the nonce-carrying dual, both
 * labels ok with the merchant nonce returned, and
 * the nonce-less-merchant dual, merchant exactly
 * `MISSING_NONCE` with the pinned reason while the
 * unmapped gateway label still verifies by falling
 * back to the unset global), with that same
 * nonce-less dual's acceptance with no option
 * passed asserted outside timing, plus the per-label candidate-keys verify
 * path a multi-party receiver runs when each signer rotates keys on its
 * own schedule: `verifyAllLabels` with `candidateKeysByLabel` over a dual
 * fixture signed outside timing with `created` pinned (merchant ed25519
 * fixed key, gateway hmac-sha256 rotation window — see
 * CANDIDATE_KEYS_BY_LABEL_* below), self-checked on every measured pass
 * (one measured op verifies three duals: the new-secret dual, both
 * labels ok with the gateway found at the second candidate; the
 * old-secret dual, both labels ok inside the rotation window; and the
 * swapped-merchant-list dual, merchant exactly `SIGNATURE_MISMATCH`
 * while the gateway label still verifies, proving each label tries only
 * its own candidate list), with the unmapped gateway label falling back
 * to the global `candidateKeys` and the `candidateKeysByLabel` + `keys`
 * mutual-exclusion configuration error asserted outside timing, plus
 * the per-label tag-presence verify path a multi-party receiver runs
 * when only one signer must carry a tag: `verifyAllLabels` with
 * `requireTagByLabel` over a dual ed25519 fixture signed outside timing
 * with `created` pinned (merchant with a pinned tag, gateway without
 * one — see REQUIRE_TAG_BY_LABEL_* below), self-checked on every
 * measured pass (one measured op verifies both the tag-carrying dual,
 * both labels ok with the merchant tag returned, and the
 * tag-less-merchant dual, merchant exactly `MISSING_TAG` with the
 * pinned reason while the unmapped gateway label still verifies by
 * falling back to the unset global), with that same tag-less dual's
 * acceptance with no option passed, an explicit `merchant: false`
 * map entry letting it through, and a differently-tagged merchant
 * fixture still verifying asserted outside timing, plus
 * the per-label tag-pinning verify path a multi-party
 * receiver runs when each signer must bind its signature
 * to its own application protocol: `verifyAllLabels` with
 * `expectedTags` over a dual ed25519 fixture signed
 * outside timing with `created` pinned (merchant tag
 * pinned to one protocol, gateway tag pinned to another
 * — see EXPECTED_TAGS_* below), self-checked on every
 * measured pass (one measured op verifies both the
 * fully pinned dual, both labels ok with each tag
 * echoed at its pinned value, and the
 * differently-tagged-gateway dual, merchant still ok
 * while the gateway label is exactly `TAG_MISMATCH`
 * with the pinned reason, proving the failure is the
 * tag value and not a signature error), with a label
 * missing from the map falling back to the global
 * `expectedTag` (both the matching and the mismatching
 * fallback halves) and the same dual's acceptance with
 * no option passed asserted outside timing, plus
 * the per-label freshness-window verify path a multi-party
 * receiver runs when each signer must bound its own signature
 * differently: `verifyAllLabels` with
 * `maxSignatureAgeSecByLabel` over a dual ed25519 fixture
 * signed outside timing with `created` pinned 120s before
 * the injected `now` (merchant window 60s, gateway window
 * 3600s — see MAX_AGE_BY_LABEL_* below), self-checked on
 * every measured pass (one measured op verifies the split
 * dual, merchant exactly `SIGNATURE_TOO_OLD` with the
 * pinned reason while the gateway label still verifies),
 * with a label missing from the map falling back to the
 * global `maxSignatureAgeSec` (both the matching and the
 * mismatching fallback halves) and the same dual's
 * acceptance with no option passed asserted outside
 * timing, plus the per-label nonce-presence plus
 * freshness-window verify path a multi-party receiver
 * runs when one signer must both carry a nonce and stay
 * fresh: `verifyAllLabels` with `requireNonceByLabel`
 * and `maxSignatureAgeSecByLabel` over dual ed25519
 * fixtures signed outside timing with `created` pinned
 * (merchant window 60s, gateway window 3600s — see
 * REQUIRE_NONCE_MAX_AGE_BY_LABEL_* below), self-checked
 * on every measured pass (one measured op verifies four
 * duals: the fresh nonce-carrying dual, both labels ok
 * with the merchant nonce returned; the fresh
 * nonce-less-merchant dual, merchant exactly
 * `MISSING_NONCE` with the pinned reason while the
 * gateway still verifies; the old nonce-carrying dual,
 * merchant exactly `SIGNATURE_TOO_OLD` with the pinned
 * reason while the gateway still verifies; and the old
 * nonce-less-merchant dual, merchant exactly
 * `SIGNATURE_TOO_OLD`, pinning that the age check
 * precedes the nonce-presence check), with the same old
 * nonce-less dual's acceptance with no option passed and
 * an explicit `merchant: false` map entry letting the
 * fresh nonce-less merchant through asserted outside
 * timing, plus the per-label candidate-keys plus
 * tag-presence verify path a multi-party receiver
 * runs when one signer rotates keys while the other
 * stays static and the tag requirement is global with
 * a per-label opt-out: `verifyAllLabels` with
 * `candidateKeysByLabel` and `requireTag` /
 * `requireTagByLabel` over dual ed25519 fixtures
 * signed outside timing with `created` pinned (see
 * CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_* below),
 * self-checked on every measured pass (one measured
 * op verifies four duals: the new-key tagged dual,
 * both labels ok with the merchant tag returned and
 * the new key found at the second candidate; the
 * old-key tagged dual, both labels ok inside the
 * rotation window; the new-key tag-less-merchant
 * dual, merchant exactly `MISSING_TAG` with the
 * pinned reason while the gateway still verifies;
 * and the retired-key tagged dual, merchant exactly
 * `SIGNATURE_MISMATCH` while the gateway still
 * verifies, pinning that list membership, not key
 * age, decides the crypto walk), with the same
 * tag-less dual's acceptance with no tag option
 * passed, an explicit `merchant: false` map entry
 * letting the tag-less merchant through, and the
 * global flag rejecting the tag-less gateway when
 * the opt-out is dropped asserted outside timing,
 * plus
 * the per-label clock-skew verify path a multi-party
 * receiver runs when each signer clock may run ahead by
 * a different amount: `verifyAllLabels` with
 * `clockSkewToleranceSecByLabel` over a dual ed25519
 * fixture signed outside timing with `created` pinned
 * 120s ahead of the injected `now` (merchant tolerance
 * 5s, gateway tolerance 300s — see
 * CLOCK_SKEW_BY_LABEL_* below), self-checked on every
 * measured pass (one measured op verifies the split
 * dual, merchant exactly `CREATED_IN_FUTURE` with the
 * pinned reason while the gateway label still verifies),
 * with a label missing from the map falling back to the
 * global `clockSkewToleranceSec` (both directions: the
 * merchant-only map with a wide global, and the
 * gateway-only map with a narrow global) and the same
 * dual's rejection under no option passed (the 60s
 * default covers neither 120s-ahead label) asserted
 * outside timing, plus
 * the per-label expiry-grace verify path a multi-party
 * receiver runs when each signer must tolerate a different
 * grace window past `expires`: `verifyAllLabels` with
 * `expiredToleranceSecByLabel` over a dual ed25519
 * fixture signed outside timing with `created` pinned
 * 3600s before the injected `now` and `expires` pinned
 * 60s before it (merchant tolerance 0s, gateway
 * tolerance 120s — see EXPIRED_TOLERANCE_BY_LABEL_*
 * below), self-checked on every measured pass (one
 * measured op verifies the split dual, merchant
 * exactly `EXPIRED` with the pinned reason while the
 * gateway label still verifies), with the exact-tolerance
 * boundary (both labels at 60s pass, since the check
 * is strict-greater), a label missing from the map
 * falling back to the global `expiredToleranceSec`
 * (both directions: the merchant-only map with a wide
 * global, and the gateway-only map with a narrow
 * global) and the same dual's rejection under no option
 * passed (the 0s default covers neither 60s-expired
 * label) asserted outside timing, plus
 * the per-label required-freshness verify path a multi-party
 * receiver runs when each signer must bound its own signature
 * differently: `verifyAllLabels` with `requireCreatedByLabel`
 * / `requireExpiresByLabel` over hand-built dual fixtures
 * signed outside timing with `created` / `expires` pinned
 * (merchant mapped created-required, gateway mapped
 * expires-required, globals unset — see
 * REQUIRE_FRESHNESS_BY_LABEL_* below), self-checked on every
 * measured pass (one measured op verifies three duals: the
 * fully dated dual, both labels ok; the no-created-merchant
 * dual, merchant exactly `MISSING_CREATED` with the pinned
 * reason while the gateway label still verifies; and the
 * no-expires-gateway dual, gateway exactly `MISSING_EXPIRES`
 * with the pinned reason while the merchant label still
 * verifies), with both undated duals' acceptance with no
 * option passed and explicit `false` map entries letting them
 * through asserted outside timing, plus
 * the per-label dual-required freshness-existence verify path a multi-party
 * receiver runs when one signer must carry both timestamps while the other
 * carries neither: `verifyAllLabels` with `requireCreatedByLabel` /
 * `requireExpiresByLabel` both mapped `true` on the merchant label and the
 * gateway label mapped on neither, globals unset (see
 * REQUIRE_CREATED_EXPIRES_BY_LABEL_* below), self-checked on every
 * measured pass (one measured op verifies four duals: the fully dated dual,
 * both labels ok; the no-created-merchant dual, merchant exactly
 * `MISSING_CREATED` with the pinned reason while the fully dated gateway
 * label still verifies; the no-expires-merchant dual, merchant exactly
 * `MISSING_EXPIRES` with the pinned reason while the fully dated gateway
 * label still verifies; and the undated-gateway dual, both labels ok,
 * proving the gateway's unmapped state leaks in neither direction), with
 * the both-missing merchant dual reporting `MISSING_CREATED` first, all
 * undated duals' acceptance with no option passed, and explicit `false`
 * map entries letting them through asserted outside timing, plus
 * the per-label key-id binding plus nonce-presence verify path a multi-party
 * receiver runs when one signer must both pin its key and carry a nonce:
 * `verifyAllLabels` with `expectedKeyIds` and `requireNonceByLabel` over dual
 * ed25519 fixtures signed outside timing with `created` pinned (see
 * EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_* below), self-checked on every
 * measured pass (one measured op verifies three duals: the pinned
 * nonce-carrying dual, both labels ok with the merchant nonce returned and
 * both keyids echoed; the pinned nonce-less-merchant dual, merchant exactly
 * `MISSING_NONCE` with the pinned reason while the gateway label still
 * verifies; and the wrong-keyid nonce-carrying dual, merchant exactly
 * `KEYID_MISMATCH` with the pinned reason while the gateway label still
 * verifies), with the unmapped-label fallback to the global `expectedKeyId`
 * with no nonce requirement, the wrong-global-pin fallback half, the same
 * nonce-less dual's acceptance with no option passed, and an explicit
 * `merchant: false` map entry letting it through asserted outside timing, plus
 * the per-label structured-field-types verify path a multi-party receiver
 * runs when two signers disagree about one header's Structured Field
 * type: `verifyAllLabels` with `structuredFieldTypesByLabel` over a dual
 * ed25519 fixture signed outside timing with `created` pinned, the merchant
 * label covering a list-shaped `x-quota` header under a `"list"` registry
 * while the gateway label covers the same header under the default
 * Dictionary → List → Item trial order (see SF_TYPES_BY_LABEL_* below),
 * self-checked on every measured pass (both results are ok, in wire order,
 * each returned `keyId` equals its label's pinned value, and both labels'
 * covered lists include `"x-quota;sf"`), with the wrong-type registry
 * halves pinned outside timing (a `"dictionary"` pin on the merchant fails
 * exactly that label with `SIGNATURE_BASE_BUILD_FAILED` while the gateway
 * still verifies, and the same pin on the gateway fails exactly the gateway
 * while the merchant still verifies, so a map entry binds only its own
 * label) and a tampered header value failing both labels exactly
 * `SIGNATURE_MISMATCH` with the pinned reason asserted outside timing, plus
 * the algorithm-inference verify path a
 * receiver runs for foreign signers that omit the optional
 * `alg` parameter: `verifyRequest` with
 * `algFallback: "infer"` over the RFC 9421 Appendix B.2.5
 * no-`alg` wire value verbatim against its pinned shared
 * secret (see ALG_FALLBACK_* below), self-checked on every
 * measured pass (the result is ok and the inferred `alg`
 * and returned `keyId` equal their pinned values), with
 * the same wire's pinned `VERIFICATION_ERROR` result
 * without the opt-in (the legacy `ed25519` default is
 * tried against the secret key), a wire `alg` that
 * contradicts the key's shape throwing the pinned
 * configuration error, and a secp256k1 key shape with no
 * supported mapping throwing the pinned cannot-infer
 * configuration error asserted outside timing, plus the refresh path a gateway runs when its
 * snapshot ages out: `JwksKeyStore.refreshIfStale` over a store
 * whose injected clock is advanced exactly to its TTL boundary
 * before every measured call (a counting fake fetch serves one
 * pinned JWKS document — zero network), self-checked on every
 * measured pass (the call must report a refresh, the fetch count
 * must advance by exactly one, and the pinned kid must resolve
 * afterwards), with the not-stale no-fetch case asserted outside
 * timing, plus the concurrent refresh path a gateway hits at cold
 * start / rotation time: `JwksKeyStore.refresh` single-flight
 * merging over eight concurrent calls on a stale store (a counting
 * fake fetch serves one pinned JWKS document, resolving on a
 * microtask tick — zero network), self-checked on every measured
 * batch (the fetch count and `stats().refreshes` must each advance
 * by exactly one per batch of eight, and the pinned kid must
 * resolve afterwards), with a shared-failure batch (all eight
 * waiters receive the same rejection from exactly one fetch) and
 * the failure-not-cached retry asserted outside timing, plus the
 * fetch-retry refresh path a gateway runs when its JWKS endpoint is
 * briefly sick: `JwksKeyStore.refresh` with `fetchRetries: 2` over a
 * counting fake fetch scripted 500, 500, 200 (a stub sleep records
 * the two fixed backoffs without waiting — zero network, zero wall
 * clock), self-checked on every measured pass (each refresh makes
 * exactly three fetches, records exactly two sleeps of the pinned
 * backoff, counts exactly one `stats().refreshes`, and the pinned
 * kid resolves afterwards), with the terminal-4xx case (one fetch,
 * zero sleeps, pinned HTTP 404 error) and the exhausted-retries
 * case (three fetches, two sleeps, pinned HTTP 500 error, exactly
 * one `stats().refreshFailures`) asserted outside timing, plus the
 * rate-limited refresh path a gateway runs when its JWKS endpoint
 * answers 429 with `Retry-After: 2`: `JwksKeyStore.refresh` with
 * `fetchRetries: 1` over a real loopback `http` server that
 * rate-limits the first fetch of every refresh cycle and serves the
 * pinned JWKS document on the retry (a stub sleep records the
 * honoured 2000 ms wait without waiting — zero wall clock),
 * self-checked on every measured pass (each refresh makes exactly
 * two fetches, records exactly one sleep of 2000 ms, counts exactly
 * one `stats().refreshes`, and the pinned kid resolves afterwards),
 * with the `Retry-After: 3600` cap (the recorded wait is exactly the
 * default `fetchMaxRetryDelayMs` of 60,000 ms) asserted outside
 * timing, plus the serial refresh path a gateway runs at cold start /
 * rotation time: `JwksKeyStore.refresh` over a real loopback `http`
 * server serving a fixed three-shape JWKS document (ed25519 / P-256
 * / RSA) through the store's default fetch — a fresh store is built
 * on every measured pass and must fetch once and resolve all three
 * kids afterwards — with the served document's kid set pinned
 * outside timing, plus the Cache-Control path a gateway runs when
 * its JWKS publisher declares a short `max-age`:
 * `JwksKeyStore.refresh` over a real loopback `http` server
 * stamping its 200 with `Cache-Control: max-age=60`, against a
 * store configured with `ttlSec: 300` and an injected clock — a
 * fresh store is built on every measured pass and must refresh once
 * with an effective TTL of 60, fresh at +59s and stale at +61s —
 * with the `max-age=3600` never-lengthens half (effective TTL stays
 * 300) asserted outside timing, plus the body-limit rejection path a
 * gateway pays when its JWKS endpoint serves an over-limit body:
 * `JwksKeyStore.refresh` with `maxBodyBytes: 128` over a real
 * loopback `http` server that serves a small pinned document on the
 * first request only (the priming refresh) and an oversized
 * three-shape JWKS document on every later request, both with an
 * honest Content-Length, so every measured refresh trips the
 * Content-Length precheck and never reads the body (a recording stub
 * sleep is injected and must stay at zero waits — the rejection is
 * terminal for retries, so no wall clock is ever spent waiting),
 * self-checked on every measured pass (each refresh throws the exact
 * Content-Length rejection carrying the endpoint URL, makes exactly
 * one fetch, counts exactly one `stats().refreshFailures` and no
 * more `stats().refreshes`, and leaves the primed snapshot and
 * `lastRefreshedAt` untouched), with a lying Content-Length
 * (advertised 10 bytes, actually over the cap) still intercepted by
 * the post-read byte check asserted outside timing, plus the
 * key-retirement path a gateway runs when a
 * key is distrusted or rotated out: `JwksKeyStore.clear` + `keyIds`
 * over a store holding three cached kids fetched from a real
 * loopback `http` server — every measured op lists the kids, clears
 * the store, and lists again, self-checking the 3-to-0 flip on every
 * pass (a fresh primed store per op, since `clear()` is destructive
 * and a cleared store would time an empty path), with the served
 * document's kid set, the pre-clear kid list / size / counters, and
 * the post-clear re-fetch of the same kids asserted outside timing,
 * plus the fresh-check path a gateway pays on every
 * request while its snapshot is still valid: `JwksKeyStore.refreshIfStale` on a fresh store (a counting fake fetch
 * serves one pinned JWKS document — zero network), self-checked on
 * every measured pass (the call must report no refresh, the fetch
 * count must not move, and the pinned kid must still resolve), with
 * the priming refresh asserted outside timing, plus the key-management
 * derivation a JWKS publisher runs for every key at publish/rotation
 * time: `jwkThumbprint` (RFC 7638) over a fixed three-shape fixture
 * (ed25519 / P-256 / RSA public JWKs, one derivation per shape per
 * measured call, self-checked outside timing against independently
 * pinned thumbprints — the RSA one is the RFC 7638 §3.1 published
 * value), plus the replay-detection
 * hot path a verifier with `requireNonce` hits on every request:
 * `ReplayCache.check` hits against a cache prefilled with 1,000 nonces
 * under a deterministic fake clock (zero network, zero wall clock for
 * the cache itself), plus the snapshot-export path a single-process
 * verifier runs to carry its tracked nonces across a restart:
 * `ReplayCache.exportSnapshot` over a fixed-clock cache holding three
 * live nonces and one already-expired nonce (see REPLAY_EXPORT_*
 * below), self-checked on every measured pass against the hand-pinned
 * live entries (version, live-entry count, first/last entries item by
 * item, expired nonce absent), with the detached-copy and empty-cache
 * exports asserted outside timing, plus the observability snapshot
 * path a verifier's monitoring polls on every tick:
 * `ReplayCache.stats()` over a fixed-clock cache whose map holds
 * six recorded nonces — one LRU-evicted during construction, one
 * exactly at its TTL boundary at the stats instant (expired but
 * still in the map) and five live (see REPLAY_STATS_* below) —
 * self-checked on every measured pass against the hand-pinned
 * `{ size, hits, misses, evictions }` snapshot (size counts only
 * the live entries), with the detached-copy and empty-cache
 * readings asserted outside timing, plus the JWKS observability
 * snapshot path a gateway's monitoring polls on every tick:
 * `JwksKeyStore.stats()` over a fixed store primed by a counting
 * fake fetch (see JWKS_STATS_* below) — two 200s under remembered
 * ETags, one failed refresh and one 304, three pinned kids
 * resolving and two unknown kids missing — self-checked on every
 * measured pass against the hand-pinned six-counter snapshot, with
 * the detached-copy, empty-store and cleared-store readings
 * asserted outside timing, plus the memoized-resolver
 * observability snapshot path a verifier's monitoring polls on
 * every tick: `memoizeKeyResolver(...).stats()` over a fixed-clock
 * resolver with a pinned four-key set and a three-entry capacity
 * (see MEMOIZE_STATS_* below) — three hits, six misses and one
 * LRU eviction accumulated during construction, the unknown keyid
 * looked up twice and never cached — self-checked on every
 * measured pass against the hand-pinned `{ size, hits, misses,
 * evictions }` snapshot, with the detached-copy, empty-resolver
 * and cleared-resolver readings asserted outside timing, plus the
 * async twin of that observability path:
 * `memoizeAsyncKeyResolver(...).stats()` over the same fixed-clock
 * fixture and the same hand-pinned snapshot (the construction
 * script is identical, only the counting resolver is async) —
 * self-checked on every measured pass the same way, with the same
 * detached-copy, empty-resolver and cleared-resolver readings
 * asserted outside timing, plus the snapshot-restore
 * path a single-process verifier runs at startup to rebuild its
 * replay cache from the persisted snapshot:
 * `ReplayCache.fromSnapshot` over a pinned envelope exported from
 * a fixed-clock source cache holding four live nonces (see
 * REPLAY_RESTORE_* below), self-checked on every measured pass
 * against the hand-pinned expectations (the restored cache's
 * `size` and zeroed `stats()` counters, and every restored nonce
 * still reporting a replay on `check`), with the expired-at-
 * restore drop and the corrupt-envelope rejections (wrong
 * version, malformed entry) asserted outside timing, plus the
 * sealed multi-label snapshot path a multi-signature deployment
 * runs to persist every label's replay cache at once:
 * `exportSignedSnapshotsByLabel` over two fixed-clock caches
 * holding eight live nonces each (see REPLAY_SIGNED_BY_LABEL_*
 * below), each measured op sealing both envelopes under one
 * secret, JSON round-tripping them, restoring both labels and
 * re-checking every nonce, with the tampered-label and
 * wrong-secret rejections asserted outside timing, plus the malformed-input rejection path:
 * `verifyRequest` over a fixed-seed corpus of malformed
 * signature-input / signature values (the parser rejection traffic a
 * verification gateway faces), self-checked to always return
 * `{ ok: false, code }` and never throw, plus the oversized
 * signature-input rejection path: `verifyRequest` over the same
 * signed fixture with its `signature-input` header bloated past the
 * default 65,536-byte gate (rejected before any parsing runs),
 * self-checked on every measured pass to return exactly
 * `SIGNATURE_INPUT_TOO_LARGE` with the pinned reason, with the
 * same request at legal length verified whole as the side-by-side
 * control row and the per-label limit map pinned outside timing,
 * plus the standalone body-hash
 * primitive every signed/verified request pays for: `contentDigest`
 * over the shared 31-byte fixture body, measured separately for
 * sha-512 and sha-256 and self-checked outside timing against
 * independently pinned digest values (see DIGEST_EXPECTED below), so
 * the cost of hashing a body is visible apart from the asymmetric
 * signing it is normally bundled into, plus the inbound
 * normalization every gateway request pays before verification even
 * starts: `fromNodeRequest` over a fixed mock `IncomingRequestLike`
 * (no real server, zero network on this path), self-checked outside timing
 * against a hand-pinned expected `RequestLike` (see NODE_FIXTURE
 * below), plus the response-side normalization and verification a
 * client pays on every gateway-signed settlement callback:
 * `fromNodeResponse` over one real loopback `http` response signed
 * by a live server (loopback only, no external network; see RESP_*
 * below), self-checked on every measured pass (adapted `@status`
 * pinned 200, settlement trailer pinned, verification ok), with the
 * missing-status fail-fast and the transplanted-request
 * `SIGNATURE_MISMATCH` asserted outside timing, plus the fetch-API
 * twin of that row: `fromFetchResponse` over the same live-signed
 * loopback response fetched with `fetch()` (loopback only, no
 * external network; see FETCH_RESP_* below), self-checked on every
 * measured pass (adapted `@status` pinned 200, verification ok),
 * with the missing-status fail-fast and the tampered-status
 * `SIGNATURE_MISMATCH` asserted outside timing, plus the
 * key-distribution round trip a JWKS publisher /
 * verifier pays for every key: `exportPublicKeyJwk*` →
 * JSON stringify/parse → `importPublicKeyJwk*` for each of P-256,
 * P-384, P-521 and RSA (one freshly generated key pair per shape,
 * generated outside timing; the RSA pair is the library's 2048-bit
 * default and its JWK is shared by both RSA algorithms),
 * self-checked outside timing by comparing the re-imported public
 * key's SPKI DER byte-for-byte against the original's — an
 * independent node:crypto encoding, not the JWK helpers' own
 * output, plus the same round trip for the library's default
 * algorithm: `exportPublicKeyJwk` → JSON stringify/parse →
 * `importPublicKeyJwk` over one fixed ed25519 key pair (generated
 * once outside timing), self-checked on every measured pass
 * against the hand-pinned OKP JWK shape (`kty` OKP, `crv`
 * Ed25519, a non-empty `x` and no private `d` field — the shape
 * a JWKS document actually distributes for ed25519), with a full
 * sign → verify over the re-imported public key asserted
 * outside timing (see the ed25519 JWK round-trip section below),
 * plus the same round trip for the symmetric half of JWK key
 * distribution: `exportSymmetricKeyJwk` → JSON stringify/parse →
 * `importSymmetricKeyJwk` over two fixed HMAC secrets (32 bytes
 * for HS256, 64 bytes for HS512 — the per-use floors the
 * exporters enforce), self-checked on every measured pass
 * against the hand-pinned `oct` JWK shape (`kty` oct, a
 * non-empty base64url `k`, the pinned `kid` and `alg`) with the
 * re-imported key's `k` compared byte-for-byte against the
 * exported one, with a full sign → verify over the re-imported
 * HS256 key asserted outside timing (see the symmetric JWK
 * round-trip section below), so the JSON key-distribution cost
 * of the HMAC gateway path is visible apart from the asymmetric
 * rows above,
 * plus the PEM (SPKI / PKCS#8) round trip a signer /
 * verifier pays when keys are handed over as PEM files — the
 * standard encoding for gateways, KMS tooling and peer verifiers:
 * `exportPublicKeyPem` + `exportPrivateKeyPem` on one fixed
 * ed25519 key pair (the same shape the CLI demo's PEM segment
 * uses, generated once outside timing), re-imported with
 * `importPublicKey` / `importPrivateKey`, self-checked on every
 * measured pass — both PEM first lines must equal the hand-pinned
 * type headers and the re-imported public key's JWK thumbprint
 * must equal the original's — with a full sign → verify over the
 * re-imported keys asserted outside timing (see PEM_* below), so
 * the serialization-plus-reparse cost of the PEM form is visible
 * apart from the JWK round-trip rows above that cover the JSON
 * form, plus the private-key side of JWK key loading a gateway pays
 * before it can verify with a rotated key: `importPrivateKeyJwk` over
 * two fixed private JWKs (ed25519 via `exportPrivateKeyJwk`, P-256 via
 * `exportPrivateKeyJwkP256`, each pushed through the JSON wire form),
 * self-checked on every measured pass (both re-imported keys are
 * private keys of the pinned type and curve) with the full PKCS#8 DER
 * round-trip equality and the wrong-curve export/import rejections
 * asserted outside timing (see the private JWK import section below),
 * plus the private JWK export a signer pays when handing a P-256
 * signing key over as JSON: `exportPrivateKeyJwkP256` over one fixed
 * P-256 private key, self-checked on every measured pass against the
 * pinned exported JWK (the export is deterministic), with the
 * wrong-curve export rejections asserted outside timing, plus the
 * key-shape self-description helpers a gateway calls when it names a
 * key in a configuration error or picks an algorithm from a key's
 * shape: `describeKey`, `inferAlgFromKeyShape` and
 * `algMatchesKeyShape` over one fixed key of each of the six supported
 * shapes (ed25519, P-256, P-384, P-521, RSA-2048, a 32-byte HMAC
 * secret), self-checked on every measured pass against hand-pinned
 * descriptions, algorithms and a true/false match matrix, with the
 * unmappable-shape inference rejection and the unknown-algorithm
 * non-match asserted outside timing (see the key-shape
 * self-description section below), plus the pure string-building step every sign/verify pays
 * before any cryptography runs: `buildSignatureBase` over the
 * shared fixture request with the fixed covered set
 * `@method @authority @path content-digest`, self-checked outside
 * timing against a hand-written expected base text (see
 * BASE_EXPECTED below), so the cost of resolving covered
 * components and serializing the signature base is visible apart
 * from the algorithm costs it is normally bundled into, plus the
 * end-to-end signing step a signer actually calls: `signRequest`
 * over the shared fixture with one fixed ed25519 key pair
 * (generated once outside timing, `created` pinned — see
 * SIGNREQ_* below), self-checked on every measured pass (both
 * signature headers present, the label and the full
 * `signature-input` value hand-pinned, the signature a 64-byte
 * ed25519 value) with a full `verifyRequest` pass and a
 * tampered-body rejection asserted outside timing, so the total
 * sign cost (base building + cryptography + header
 * serialization) has one checked row of its own apart from the
 * per-algorithm scenario rows, whose sign calls discard their
 * output unchecked, plus the
 * three standalone parsers a gateway pre-screen calls directly —
 * `listSignatureLabels`, `parseSignatureInput` and
 * `parseSignatureField` — over a fixed hand-written dual-label
 * fixture (see PARSER_* below), self-checked outside timing
 * against hand-pinned parse shapes and a hand-pinned malformed
 * set that must all throw, so the pure parsing cost before any
 * cryptography is visible apart from the end-to-end verify paths
 * that bundle it, plus the strict Structured Field canonicalization
 * every `;sf` covered component pays on both sides:
 * `canonicalizeStructuredFieldValue` over a fixed six-value corpus
 * (Dictionary / List / Item shapes, decimal and leading-zero integer
 * boundaries, and a Byte Sequence member — see SF_FIXTURE below),
 * self-checked on every measured pass against hand-pinned expected
 * serializations, so the parse-then-reserialize cost of the `;sf`
 * path is visible apart from the end-to-end `;sf` verify total that
 * bundles it, plus the per-field `;sf` type-registry twin of that
 * cost: the same eight-value corpus (each value carrying the
 * registered type a gateway would pin for that field, see
 * SF_REGISTRY_FIXTURE below) measured once under the default
 * trial order and once under the direct registry parse, so the
 * failed-trial attempts the registry skips are visible as the gap
 * between the two rows, plus the throwing verify wrapper a middleware-style
 * caller actually uses: `verifyRequestOrThrow`, measured as two
 * separate rows — the success path (result unwrapping) over one
 * fixed valid ed25519 request and the failure path (VerifyError
 * construction carrying the pinned `SIGNATURE_MISMATCH` code) over
 * the same request with one signature byte flipped, each
 * self-checked on every measured call (see ORTHROW_* below), so the
 * cost difference between the result-object and throwing APIs —
 * including exception construction on failure — is visible, plus
 * the asynchronous twins of the two single-label verify paths:
 * `verifyRequestAsync` over the same fixed ed25519 request as the
 * OrThrow fixture and `verifyResponseAsync` over the same ed25519
 * @status response fixture, each resolving its pinned keyid through
 * an async resolver that yields one `setImmediate` tick before
 * returning the key, so each row prices the sync verify cost plus
 * one await and one resolver tick — the overhead a gateway pays
 * when its keys live behind an async store — self-checked on every
 * measured pass (valid input verifies with the pinned label /
 * keyid / alg; the one-byte-flipped signature and the 200 -> 500
 * status tamper are rejected with `SIGNATURE_MISMATCH`, asserted
 * outside timing), plus the asynchronous twins of the two
 * multi-label verify paths: `verifyAllLabelsAsync` over the same
 * dual-signed fixture as the `verifyAllLabelsOrThrow` row and
 * `verifyAllResponseLabelsAsync` over the same dual-signed response
 * fixture as the `verifyAllResponseLabels` row, each label resolved
 * through its own async resolver that yields one `setImmediate`
 * tick, so each row prices the sync multi-label verify cost plus
 * two awaits and two resolver ticks — the overhead a gateway pays
 * when merchant and gateway keys live behind separate async
 * stores — self-checked on every measured pass (both labels ok
 * with pinned label / keyid / alg and the merchant nonce, each
 * resolver called exactly once per measured op; the one-byte-flipped
 * body and the flipped gateway-signature byte are rejected outside
 * timing), plus the single-member extraction every `;key` covered component
 * pays: `serializeDictionaryMemberValue` over one fixed
 * multi-member Dictionary value and a fixed six-key set (see
 * DICT_MEMBER_* below), self-checked on every measured pass
 * against hand-pinned expected serializations with the
 * missing-key throw asserted outside timing, so the
 * parse-whole-dictionary-then-extract-one-member cost is visible
 * apart from the whole-value canonicalization above, plus the
 * signature-parameter serialization every sign/verify pays before
 * any cryptography runs: `serializeSignatureParams` over a fixed
 * five-case corpus (see SIG_PARAMS_* below) spanning zero to four
 * covered components, plain and parameterized component ids, and
 * parameter sets from three members up to all six, self-checked
 * on every measured pass against hand-pinned expected strings, so
 * the inner-list-plus-parameters cost is visible apart from the
 * `buildSignatureBase` row that bundles it with component
 * resolution, plus the nonce generation an anti-replay signer
 * pays on every request: `generateNonce` at the two fixed byte
 * tiers (the default 16 bytes and 32 bytes, one generation per
 * tier per measured call, see NONCE_* below), self-checked on
 * every measured call only for the shape the generateNonce test
 * pins — exact length (22 / 43 base64url characters) and
 * base64url-only characters, never a specific value — so the
 * CSPRNG-plus-encoding cost is visible as the fixed per-request
 * overhead it is (the random source is the system CSPRNG via
 * node:crypto, so the numbers include entropy-source cost), plus
 * the HMAC secret generation a webhook issuer pays when it
 * provisions or rotates a signing secret: `generateHmacSecret`
 * at the two default tiers (hmac-sha256 32 bytes, hmac-sha512
 * 64 bytes, one generation per tier per measured call, see
 * HMAC_SECRET_* below), self-checked on every measured call only
 * for the shape the generateHmacSecret test pins — a Buffer of
 * exactly the pinned length — never a specific value, so the
 * CSPRNG-plus-floor-check cost is visible as the fixed
 * per-provisioning overhead it is (same system CSPRNG source),
 * with an explicit-length probe and a below-floor throw probe
 * outside timing, plus the key-pair generation a signer pays
 * when it provisions or rotates a signing key:
 * `generateEd25519KeyPair` and `generateP256KeyPair` (one
 * generation per tier per measured call, see KEY_PAIR_* below),
 * self-checked on every measured call only for the shape the
 * JWK tests pin — the public-key JWK `kty` / `crv` verbatim
 * (`OKP` / `Ed25519`, `EC` / `P-256`) — and for freshness
 * (each generation differs from the previous one in public
 * coordinates), never a specific value, so the key-generation
 * cost is visible as the fixed per-provisioning overhead it
 * is (the random source is the system CSPRNG via node:crypto,
 * so the numbers include entropy-source cost), with P-384 /
 * P-521 shape-and-freshness probes outside timing; the two
 * RSA generators are deliberately excluded from timing, since
 * a single RSA-2048 generation costs on the order of a few
 * hundred milliseconds and 3000 timed iterations would take
 * on the order of ten minutes per generator, plus
 * the case-insensitive header lookup every covered-component
 * resolution pays on the signer and the verifier: `getHeader`
 * (canonical form — multi-value elements trimmed and joined
 * with ", ") and `getHeaderRaw` (raw form — elements joined
 * untrimmed, the form a `;bs` component binds) over a fixed
 * multi-header fixture (see HEADER_* below), self-checked on
 * every measured pass against hand-pinned expected values for
 * both forms, with missing and undefined-valued headers
 * asserted outside timing, so the per-component scan-and-fold
 * cost is visible apart from the end-to-end sign/verify paths
 * that bundle it, plus the multi-value header combination every
 * canonical lookup and signer-side fold pays: `joinHeaderValues`
 * over a fixed multi-value corpus (see JOIN_* below) spanning
 * empty, single-value, multi-value, whitespace-padded and
 * empty-element cases, self-checked on every measured pass
 * against hand-pinned expected combinations — the trim-each-
 * element-then-join-with-", " step (RFC 9421 §2.5) that turns a
 * repeated header on a proxy chain into the one canonical
 * string both sides sign, visible apart from the lookup rows
 * above that bundle it with the case-insensitive scan, plus the
 * digest-algorithm identification a signer appending a second
 * signature pays before it can pin itself to the wire value:
 * `contentDigestAlgOf` over a fixed ten-case corpus (see
 * DIGEST_ALG_* below) spanning both emittable algorithms, both
 * orders of a mixed two-algorithm value, unknown algorithms,
 * and malformed shapes, self-checked on every measured pass
 * against hand-pinned expected results — including the
 * `undefined` fail-closed outcome for every value whose first
 * `=`-prefix is not exactly `sha-512` or `sha-256` — so the
 * prefix-scan cost is visible apart from the digest hashing
 * and the end-to-end paths that bundle it, plus the HMAC
 * secret-length guard every HMAC sign/verify pays before any
 * MAC runs: `assertHmacSecretLength` over a fixed ten-case
 * corpus (see HMAC_GUARD_* below) spanning, for each algorithm,
 * an empty secret, one byte below the floor, exactly at the
 * floor, and far above it — plus the 32-byte secret that passes
 * for hmac-sha256 but fails for hmac-sha512 — self-checked on
 * every measured pass against hand-pinned pass/throw outcomes
 * (including the exact floor and byte count in each throw
 * message), so the fail-closed key-length check is visible
 * apart from the HMAC sign/verify rows that bundle it, plus
 * the RSA modulus-length guard every rsa-v1_5-sha256
 * sign/verify pays before any RSA operation runs:
 * `assertRsaModulusLength` over a fixed seven-case corpus
 * (see RSA_GUARD_* below) spanning a 2048-bit RSA pair at
 * exactly the floor (public and private, both pass), a
 * 1024-bit RSA pair below the floor (public and private,
 * both throw the pinned modulus message), and three
 * wrong-shape keys (ed25519, P-256 and a symmetric secret,
 * each throwing the pinned expected-an-RSA-key message) —
 * all keys generated once at bench start, never inside the
 * timed region — self-checked on every measured pass
 * against hand-pinned pass/throw outcomes, so the
 * fail-closed modulus check is visible apart from the RSA
 * sign/verify rows that bundle it, plus the full
 * `Signature-Input` field-value building every signer pays
 * once per label: `signatureInputValue` over a fixed
 * four-case corpus (see SIG_INPUT_* below) spanning a bare
 * single-component value with no parameters, the golden
 * four-component value, a second label carrying all six
 * parameters, and parameterized component ids with an
 * escaped nonce — self-checked on every measured pass
 * against hand-pinned expected strings, with the
 * dual-label header join (the two single-label values
 * joined with ", ", the merge the multi-label tests pin)
 * asserted outside timing. Note the function builds the
 * field value (`label=` plus the serialized parameters);
 * it does not look a label up in a request, so there is
 * no missing-label / undefined outcome to pin — an empty
 * parameter set renders as the bare inner list, plus the
 * content-digest algorithm guard every sign/verify that
 * selects a digest algorithm pays before any hashing runs:
 * `assertContentDigestAlg` over a fixed ten-case corpus
 * (see DIGEST_GUARD_* below) spanning the two emittable
 * algorithms (sha-512 and sha-256, both pass) and eight
 * illegal shapes (sha-1, md5, the empty string, two
 * wrong-case spellings, a trailing-space spelling, and the
 * non-string values undefined and null, each throwing the
 * pinned full configuration-error message) — self-checked
 * on every measured pass against hand-pinned pass/throw
 * outcomes, so the fail-fast configuration check is visible
 * apart from the digest hashing and sign/verify rows that
 * bundle it, plus the per-component resolution every sign
 * and verify pays once per covered component:
 * `resolveComponent` over a fixed eighteen-case corpus
 * (see RESOLVE_* below) spanning derived components
 * (`@method` / `@scheme` / `@authority` / `@path` /
 * `@query` / `@request-target` / `@target-uri` /
 * `@query-param;name="…"` / `@created` / `@status`), plain
 * header fields, and the parameterized forms (`;bs` /
 * `;sf` / `;key="…"` / `;tr` / `;req` on both a derived
 * component and a header field), self-checked on every
 * measured pass against hand-pinned expected values, with
 * the unsupported-parameter rejection asserted outside
 * timing, so the cost of turning one covered component
 * into its signature-base value is visible apart from the
 * `buildSignatureBase` row that bundles it with the
 * `@signature-params` serialization, plus the
 * component-coverage policy check a receiver runs before
 * any cryptography: `verifyRequest` with
 * `requiredComponents` over one ed25519 fixture signed
 * outside timing covering exactly `@method`, `@path`
 * and `content-digest`, self-checked on every measured
 * pass (the result is ok with all three required —
 * see REQUIRED_COMPONENTS_* below), with the
 * one-missing-component rejection's pinned
 * `MISSING_REQUIRED_COMPONENT` code and singular reason,
 * the two-missing-components plural reason,
 * case-insensitive requirement matching, the opt-in
 * default-off behaviour, and the malformed-entry
 * configuration error asserted outside timing, plus the
 * algorithm-whitelist verify path a gateway runs to refuse
 * a foreign algorithm before any cryptography:
 * `verifyRequest` with `allowedAlgs` over one RSA-PSS
 * fixture signed outside timing (see ALLOWED_ALGS_*
 * below), measured twice — once with the whitelist
 * hitting the wire algorithm (the full RSA-PSS
 * verification cost) and once with a whitelist that
 * misses it (the pre-cryptographic `ALG_NOT_ALLOWED`
 * rejection cost) — with the opposite half pinned
 * outside timing in each row, so neither row can be
 * measuring an empty path, plus the response-signing pair a
 * gateway runs to sign and verify settlement callbacks:
 * `signResponse` and `verifyResponse` over one ed25519 fixture
 * signed outside timing with `created` pinned (see
 * RESPONSE_BENCH_* below) — the sign row measures sign cost
 * alone with the `@status`-binding shape re-pinned on every
 * measured pass, the verify row measures verify cost alone
 * with ok / alg / keyid / covered-components re-pinned on
 * every measured pass, and a 200 -> 500 status tamper is
 * pinned `SIGNATURE_MISMATCH` outside timing in both rows,
 * so neither row can be measuring an unsigned path, plus the
 * content-digest-presence verify path a receiver runs on the
 * response side to refuse a settlement callback whose body
 * carries no digest: `verifyResponse` with
 * `requireContentDigest` over the same ed25519 response
 * fixture signed outside timing with `created` pinned (see
 * RESPONSE_BENCH_* below) — the digest-carrying fixture
 * verifies with the option set, self-checked on every
 * measured pass (the result is ok and the covered
 * components include `content-digest`), with a digest-less
 * response's pinned `MISSING_CONTENT_DIGEST` result (code
 * and reason) and that same response's acceptance without
 * the option asserted outside timing, so the measured path
 * cannot be an empty one, plus the
 * dual-label response path a gateway runs to verify a
 * merchant-plus-gateway double-signed settlement response:
 * `signResponse` (merchant ed25519) with `addResponseSignature`
 * appending the gateway hmac-sha256 label, built outside timing
 * with `created` pinned — the measured pass verifies both labels
 * per round with `verifyResponse` (one call per label, no
 * loopback adapter), self-checked on every measured pass (each
 * label ok with its pinned alg / keyid / covered components),
 * and a flipped gateway-signature byte is pinned to fail
 * exactly the gateway label with `SIGNATURE_MISMATCH` (merchant
 * still ok) outside timing, so the row cannot be measuring a
 * path that ignores the second signature, plus the single-call
 * form of the same dual-label response path: `verifyAllResponseLabels`
 * verifies both labels in one call over the same dual-signed fixture
 * (same keys, same pinned `created`, same `@status` + content-digest
 * coverage), self-checked on every measured pass (both results ok, in
 * wire order, each with its pinned alg / keyid / covered components),
 * with the same flipped gateway-signature byte pinned outside timing
 * to fail exactly the gateway label, so the row measures the one-call
 * wrapper cost against the two-call row above, plus the throwing
 * twins of the response-side verify paths: `verifyResponseOrThrow`
 * over the same single-signed ed25519 response (the success path,
 * result unwrapping, self-checked on every measured pass against
 * the pinned identity, with the 200 -> 500 status tamper pinned
 * outside timing to throw `SIGNATURE_MISMATCH`) and
 * `verifyAllResponseLabelsOrThrow` over the same dual-signed
 * fixture with `@status` flipped 200 -> 500 (the failure path,
 * VerifyError construction with the full per-label `verifyResults`
 * attached — both labels fail, because both cover `@status` —
 * re-pinned on every measured call, with the throw count pinned
 * to warmup + timed iterations), so the cost difference between
 * the result-object and throwing response APIs is visible on both
 * paths, plus the
 * response-side whitelist pair over the same ed25519 response
 * fixture: `verifyResponse` with `allowedAlgs` hitting the wire
 * algorithm (the full ed25519 verification cost) and with a
 * whitelist that misses it (the pre-cryptographic
 * `ALG_NOT_ALLOWED` rejection cost) — with the opposite half
 * pinned outside timing in each row and the no-whitelist
 * default pinned verifying in both rows, so neither row can be
 * measuring a path that ignores the whitelist, plus the
 * response-side replay-defense pair the settlement-webhook
 * receiver runs against its shared nonce store:
 * `verifyResponse` with `replayCache` over the same ed25519
 * response fixture with a pinned nonce (first presentation ok,
 * second `NONCE_REPLAY`, with the nonce-less bypass, the
 * `requireNonce` + cache rejection, and the tampered-status
 * non-pollution pinned outside timing) and
 * `verifyAllResponseLabels` with `replayCacheByLabel` over the
 * same dual-signed fixture with the same bare nonce in both
 * labels (first presentation ok in each label's own store,
 * second `NONCE_REPLAY` in both, with the shared-store
 * contrast and the unmapped-label fallback pinned outside
 * timing) — so the response replay cost the request-side rows
 * never pay is priced on both paths. Zero
 * network here: the loopback `fromNodeResponse` rows already
 * cover HTTP adaptation, these rows isolate the wrapper cost, plus
 * the end-to-end receive path a webhook endpoint runs on every
 * delivery: `createVerifiedHandler` over a loopback server (one
 * ed25519 key, `maxBodyBytes` default, `now` pinned to the
 * signature's `created` + 60s), one pre-signed POST per measured
 * op with the 200 status and the business-handler call count
 * self-checked (the signed row), and the unsigned 401 rejection
 * on the same server with the handler never called (the unsigned
 * row) — these two rows time a full HTTP round trip per op, TCP
 * loopback included, unlike the adapter-only rows above, plus the
 * client-side mirror of that receive path: `verifiedFetch` over
 * the same loopback shape (one gateway ed25519 key signing the
 * settlement response, one client ed25519 key signing the request,
 * `now` pinned to the response signature's `created` + 60s), one
 * full sign → fetch → verify round trip per measured op with the
 * 200 status, the exact settlement body, and the pinned label /
 * keyid / alg / nonce self-checked — and a tampered-body delivery
 * pinned outside timing to fail with `BODY_DIGEST_MISMATCH`, so
 * the row cannot be measuring a path that skips verification,
 * plus the multi-label twin of that row: the same loopback
 * settlement response dual-signed (merchant ed25519, gateway
 * hmac-sha256) and verified in one `verifiedFetch` call with
 * `verify.verifyAllLabels` — one full sign → fetch → dual-verify
 * round trip per measured op, both labels' identities self-checked
 * on every pass, so the two rows price the one-call multi-label
 * wrapper against the single-label round trip, plus the
 * redirect-policy twin of that row: the default `redirect:
 * "error"` rejection steady state — one measured op signs the same
 * settlement-instruction POST and fetches a loopback 302,
 * re-pinning on every pass that the fetch rejects before the signed
 * request reaches the target (the target-hit count is unchanged
 * across warmup + timed passes), with the same-origin follow
 * (verified, `finalUrl` naming the settlement endpoint), the
 * cross-origin follow refused before verification unless explicitly
 * allowed, and the `manual` 302 failing verification with
 * `MISSING_SIGNATURE_INPUT` pinned outside timing, plus the fetch
 * twin of the `createVerifiedHandler` receive path:
 * `createVerifiedFetchHandler` called in-process with a standard
 * fetch `Request` (one client ed25519 key signing the request,
 * one server ed25519 key signing the response under
 * `signResponses`, `now` pinned to the request signature's
 * `created` + 60s), one handler call per measured op with the 200
 * status, the exact settlement body, and the response signature
 * headers self-checked — and a tampered-signature request pinned
 * outside timing to be answered 401 `SIGNATURE_MISMATCH` without
 * ever reaching the business handler, so the row cannot be
 * measuring a path that skips verification. No TCP and no loopback
 * here: the row prices the in-process handler, unlike the
 * loopback `createVerifiedHandler` rows above, plus the async twins
 * of those two receive paths: `createVerifiedHandlerAsync` over the
 * same loopback shape and `createVerifiedFetchHandlerAsync`
 * in-process, each with a counting async resolver that yields one
 * `setImmediate` tick before returning the key — the JWKS / Vault /
 * KMS hop a gateway pays per delivery — one handler call per
 * measured op with the 200 status, the pinned label / keyid, and
 * the resolver call count self-checked, and a throwing async
 * resolver pinned outside timing to be answered 401
 * `VERIFICATION_ERROR` (never a throw), so the rows price the
 * awaited lookup, not a path that skips it.
 * Numbers
 * vary with hardware — do not treat them as guaranteed throughput.
 *
 * Run: `npm run bench`
 */
import {
  createHmac,
  createSecretKey,
  createSign,
  generateKeyPairSync,
  sign as edSign,
  type KeyObject,
} from "node:crypto";
import { cpus } from "node:os";
import { createServer, get, request, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import {
  addResponseSignature,
  addSignature,
  algMatchesKeyShape,
  assertContentDigestAlg,
  assertHmacSecretLength,
  assertRsaModulusLength,
  buildJwksDocument,
  buildSignatureBase,
  canonicalizeStructuredFieldValue,
  canonicalizeStructuredFieldValueAs,
  contentDigest,
  contentDigestAlgOf,
  createVerifiedFetchHandler,
  createVerifiedFetchHandlerAsync,
  createVerifiedHandler,
  createVerifiedHandlerAsync,
  DEFAULT_MAX_SIGNATURE_INPUT_LENGTH,
  describeKey,
  exportPrivateKeyJwk,
  exportPrivateKeyJwkP256,
  exportPrivateKeyJwkP384,
  exportPrivateKeyJwkP521,
  exportPrivateKeyJwkRsa,
  exportPrivateKeyPem,
  exportPublicKeyJwk,
  exportPublicKeyJwkP256,
  exportPublicKeyJwkP384,
  exportPublicKeyJwkP521,
  exportPublicKeyJwkRsa,
  exportPublicKeyPem,
  exportSignedSnapshotsByLabel,
  exportSymmetricKeyJwk,
  fromFetchRequest,
  fromFetchResponse,
  fromNodeRequest,
  fromNodeResponse,
  generateEd25519KeyPair,
  generateHmacSecret,
  generateNonce,
  generateP256KeyPair,
  generateP384KeyPair,
  generateP521KeyPair,
  generateRsaPssKeyPair,
  generateRsaV15KeyPair,
  getHeader,
  getHeaderRaw,
  importPrivateKey,
  importPrivateKeyJwk,
  importPublicKey,
  importPublicKeyJwk,
  importPublicKeyJwkP256,
  importPublicKeyJwkP384,
  importPublicKeyJwkP521,
  importPublicKeyJwkRsa,
  importSymmetricKeyJwk,
  inferAlgFromKeyShape,
  isVerifyError,
  JwksKeyStore,
  joinHeaderValues,
  jwkThumbprint,
  listSignatureLabels,
  memoizeAsyncKeyResolver,
  memoizeKeyResolver,
  parseSignatureField,
  parseSignatureInput,
  ReplayCache,
  resolveComponent,
  secretKey,
  serializeDictionaryMemberValue,
  serializeSignatureParams,
  signRequest,
  signResponse,
  signatureInputValue,
  verifiedFetch,
  verifyAllLabels,
  verifyAllLabelsAsync,
  verifyAllLabelsOrThrow,
  verifyAllLabelsOrThrowAsync,
  verifyAllResponseLabels,
  verifyAllResponseLabelsAsync,
  verifyAllResponseLabelsOrThrow,
  verifyAllResponseLabelsOrThrowAsync,
  verifyRequest,
  verifyRequestAsync,
  verifyRequestOrThrow,
  verifyRequestOrThrowAsync,
  verifyResponse,
  verifyResponseAsync,
  verifyResponseOrThrow,
  verifyResponseOrThrowAsync,
  type AsyncKeyResolver,
  type ContentDigestAlg,
  type HttpResponseLike,
  type IncomingRequestLike,
  type JwksDocumentEntry,
  type JwksFetchImpl,
  type JwksFetchInit,
  type JwksFetchResponse,
  type MemoizedAsyncKeyResolver,
  type MemoizedKeyResolver,
  type NonceStore,
  type RequestLike,
  type ReplayCacheSignedSnapshotEnvelope,
  type SignatureParams,
  type SignAlg,
  type SignedHttpRequest,
  type SignedHttpResponse,
  type StructuredFieldType,
  type VerifiedFetchFn,
  type VerifyAllOptions,
} from "../src/index.js";

const ITERATIONS = 3000;
const WARMUP = 200;

const fixture = {
  method: "POST",
  url: "https://api.example.com/v1/payments",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ amount: 100, currency: "USD" }),
};

function measure(fn: () => void, iterations: number): number {
  for (let i = 0; i < WARMUP; i++) fn(); // warmup: JIT, key caching
  const start = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) fn();
  const elapsedSec = Number(process.hrtime.bigint() - start) / 1e9;
  return iterations / elapsedSec;
}

/** Async twin of {@link measure} for paths that return a promise. */
async function measureAsync(
  fn: () => Promise<void>,
  iterations: number,
): Promise<number> {
  for (let i = 0; i < WARMUP; i++) await fn(); // warmup: JIT, key caching
  const start = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) await fn();
  const elapsedSec = Number(process.hrtime.bigint() - start) / 1e9;
  return iterations / elapsedSec;
}

function benchmarkScenario(alg: SignAlg): { signOps: number; verifyOps: number } {
  let signKey: Parameters<typeof signRequest>[1]["key"];
  let verifyKey: Parameters<typeof verifyRequest>[1]["key"];

  if (alg === "ed25519") {
    const { publicKey, privateKey } = generateEd25519KeyPair();
    signKey = privateKey;
    verifyKey = publicKey;
  } else if (alg === "ecdsa-p256-sha256") {
    const { publicKey, privateKey } = generateP256KeyPair();
    signKey = privateKey;
    verifyKey = publicKey;
  } else if (alg === "ecdsa-p384-sha384") {
    // Same fixture caliber as the P-256 path above: one fresh key pair
    // (generateP384KeyPair) generated once per scenario, outside the
    // timed loops; only sign/verify calls are measured.
    const { publicKey, privateKey } = generateP384KeyPair();
    signKey = privateKey;
    verifyKey = publicKey;
  } else if (alg === "ecdsa-p521-sha512") {
    // Same fixture caliber as the P-256 / P-384 paths above: one fresh
    // key pair (generateP521KeyPair) generated once per scenario,
    // outside the timed loops; only sign/verify calls are measured.
    // P-521 signatures are raw r||s with each limb padded to 66 bytes
    // (132 bytes total, RFC 9421 §3.3.6).
    const { publicKey, privateKey } = generateP521KeyPair();
    signKey = privateKey;
    verifyKey = publicKey;
  } else if (alg === "rsa-pss-sha512") {
    const { publicKey, privateKey } = generateRsaPssKeyPair();
    signKey = privateKey;
    verifyKey = publicKey;
  } else if (alg === "rsa-v1_5-sha256") {
    const { publicKey, privateKey } = generateRsaV15KeyPair();
    signKey = privateKey;
    verifyKey = publicKey;
  } else {
    // Per-algorithm HMAC floors (RFC 2104 §3): hmac-sha256 → ≥ 32 bytes,
    // hmac-sha512 → ≥ 64 bytes. secretKey() enforces the 32-byte floor;
    // the 64-byte secret here also satisfies it, so the same helper works.
    const secret = secretKey(Buffer.alloc(alg === "hmac-sha512" ? 64 : 32, 0x42));
    signKey = secret;
    verifyKey = secret;
  }

  // A fresh request object per sign call: signRequest does not mutate its
  // input, and re-signing the same object is the honest steady-state cost.
  const signOpts = { keyId: "bench-key", alg, key: signKey };
  const signOps = measure(() => {
    signRequest(fixture, signOpts);
  }, ITERATIONS);

  const signed: SignedHttpRequest = signRequest(fixture, signOpts);
  const verifyOpts = { key: verifyKey };
  const verifyOps = measure(() => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok) throw new Error(`benchmark self-check failed: ${r.reason}`);
  }, ITERATIONS);

  return { signOps, verifyOps };
}

/**
 * The canonical multi-party scenario from test/addSignature.test.ts:
 * the merchant signs the request with its ed25519 key, then the payment
 * gateway appends its own hmac-sha256 signature under a second label.
 * Measures the steady-state throughput of verifyAllLabels (both labels
 * verified independently per call).
 */
function benchmarkMultiLabel(): number {
  const { publicKey: merchantPublic, privateKey: merchantPrivate } =
    generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

  const merchantSigned = signRequest(fixture, {
    keyId: "merchant-key",
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
  });
  const dual = addSignature(merchantSigned, {
    keyId: "gateway-key",
    alg: "hmac-sha256",
    key: gatewaySecret,
    label: "gateway",
  });

  return measure(() => {
    const results = verifyAllLabels(dual, {
      key: merchantPublic,
      keys: { gateway: gatewaySecret },
    });
    if (results.length !== 2 || results.some((r) => !r.ok)) {
      throw new Error(
        `benchmark self-check failed: ${JSON.stringify(results)}`,
      );
    }
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabelsOrThrow` benchmark: the
 * throwing twin of the `benchmarkMultiLabel` row above — the same
 * dual-signed fixture shape (merchant `sig1` ed25519 with a pinned
 * nonce, gateway hmac-sha256 under the `gateway` label, `created`
 * pinned, verifier `now` injected at the `created` instant — see
 * THROW_ALL_* below), verified in one throwing call per measured
 * op. Every measured pass self-checks the returned `VerifyResult[]`
 * (both labels ok, in wire order, each with its pinned label /
 * keyid / alg, and the merchant nonce echoed), so the row cannot be
 * measuring a path that skips verification; outside timing, the
 * tampered-body half is pinned once: the same request with one body
 * byte changed (amount 100 -> 101) throws the first failing label's
 * `VerifyError` (`BODY_DIGEST_MISMATCH` for `sig1`, the first label
 * in wire order, carrying its pinned label / keyid / alg and
 * passing the `isVerifyError` guard), and the non-throwing
 * `verifyAllLabels` contrast on the same tampered request reports
 * both labels failing with that code — the body-digest check runs
 * for every label whenever a `content-digest` header is present,
 * covered or not — so the throwing call hides the second failure by
 * surfacing only the first. Zero network, zero randomness in the
 * measured assertions, no wall clock (every verify instant is
 * injected).
 */
const THROW_ALL_CREATED = 1_700_000_000;
const THROW_ALL_MERCHANT_KID = "bench-throw-all-merchant-1";
const THROW_ALL_GATEWAY_KID = "bench-throw-all-gateway-1";
const THROW_ALL_NONCE = "bench-throw-all-nonce-1";
const THROW_ALL_TAMPERED_CODE = "BODY_DIGEST_MISMATCH";
const THROW_ALL_TAMPERED_BODY = JSON.stringify({
  amount: 101,
  currency: "USD",
});

function benchmarkVerifyAllLabelsOrThrow(): number {
  const { publicKey: merchantPublic, privateKey: merchantPrivate } =
    generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

  const merchantSigned = signRequest(fixture, {
    keyId: THROW_ALL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    created: THROW_ALL_CREATED,
    nonce: THROW_ALL_NONCE,
  });
  const dual = addSignature(merchantSigned, {
    keyId: THROW_ALL_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    label: "gateway",
    created: THROW_ALL_CREATED,
  });
  const verifyOpts = {
    key: merchantPublic,
    keys: { gateway: gatewaySecret },
    now: THROW_ALL_CREATED,
  };
  const assertAccepted = (where: string): void => {
    const results = verifyAllLabelsOrThrow(dual, verifyOpts);
    if (
      results.length !== 2 ||
      results[0]?.label !== "sig1" ||
      !results[0]?.ok ||
      results[0]?.keyId !== THROW_ALL_MERCHANT_KID ||
      results[0]?.alg !== "ed25519" ||
      results[0]?.nonce !== THROW_ALL_NONCE ||
      results[1]?.label !== "gateway" ||
      !results[1]?.ok ||
      results[1]?.keyId !== THROW_ALL_GATEWAY_KID ||
      results[1]?.alg !== "hmac-sha256"
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabelsOrThrow (${where}) gave ${JSON.stringify(results)}`,
      );
  };

  // Outside timing: the dual-signed fixture verifies through the
  // throwing wrapper and returns the pinned per-label results.
  assertAccepted("outside timing");

  // Outside timing: the same request with one body byte changed
  // throws the first failing label's VerifyError — `sig1`, the
  // first label in wire order — with the pinned code, and the
  // thrown error passes the `isVerifyError` guard.
  const tampered = { ...dual, body: THROW_ALL_TAMPERED_BODY };
  let thrown: unknown;
  try {
    verifyAllLabelsOrThrow(tampered, verifyOpts);
  } catch (e) {
    thrown = e;
  }
  if (
    !isVerifyError(thrown) ||
    thrown.code !== THROW_ALL_TAMPERED_CODE ||
    thrown.label !== "sig1" ||
    thrown.keyId !== THROW_ALL_MERCHANT_KID ||
    thrown.alg !== "ed25519"
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabelsOrThrow(tampered) gave ` +
        `${thrown instanceof Error ? `${thrown.name}: ${thrown.message}` : "no throw"} ` +
        `(expected VerifyError ${THROW_ALL_TAMPERED_CODE} for label "sig1")`,
    );

  // Outside timing: the non-throwing twin on the same tampered
  // request reports both labels failing with the pinned code —
  // the body-digest check runs for every label whenever a
  // `content-digest` header is present, covered or not — so the
  // throwing call hides the second failure by surfacing only the
  // first.
  const contrast = verifyAllLabels(tampered, verifyOpts);
  if (
    contrast.length !== 2 ||
    contrast[0]?.label !== "sig1" ||
    contrast[0]?.ok ||
    contrast[0]?.code !== THROW_ALL_TAMPERED_CODE ||
    contrast[1]?.label !== "gateway" ||
    contrast[1]?.ok ||
    contrast[1]?.code !== THROW_ALL_TAMPERED_CODE
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabels(tampered) gave ${JSON.stringify(contrast)} ` +
        `(expected both labels ${THROW_ALL_TAMPERED_CODE})`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Async twin of `benchmarkVerifyAllLabelsOrThrow`: `verifyAllLabelsAsync`
 * over the same dual-signed fixture (merchant `sig1` ed25519 with a pinned
 * nonce, gateway hmac-sha256, `created` pinned, verifier `now` injected at
 * the `created` instant — see THROW_ALL_* above), each label resolved
 * through its own async resolver that yields one `setImmediate` tick
 * before returning the key. The measured cost is therefore the sync
 * multi-label verify cost plus two awaits and two resolver ticks — the
 * overhead a gateway pays when merchant and gateway keys live behind
 * separate async stores. Self-checked on every measured pass (both
 * labels ok, in wire order, each with its pinned label / keyid / alg,
 * and the merchant nonce echoed), with each resolver's call count
 * pinned to exactly warmup + timed iterations after the run, so the
 * row cannot be measuring a path that skips a label's lookup; outside
 * timing, the one-byte-tampered body is pinned to fail both labels
 * with `BODY_DIGEST_MISMATCH` — the body-digest check runs for every
 * label whenever a `content-digest` header is present, covered or
 * not. Zero network, zero randomness in the measured assertions, no
 * wall clock (every verify instant is injected).
 */
async function benchmarkVerifyAllLabelsAsync(): Promise<number> {
  const { publicKey: merchantPublic, privateKey: merchantPrivate } =
    generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

  const merchantSigned = signRequest(fixture, {
    keyId: THROW_ALL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    created: THROW_ALL_CREATED,
    nonce: THROW_ALL_NONCE,
  });
  const dual = addSignature(merchantSigned, {
    keyId: THROW_ALL_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    label: "gateway",
    created: THROW_ALL_CREATED,
  });
  let merchantCalls = 0;
  let gatewayCalls = 0;
  const keyResolvers: Record<string, AsyncKeyResolver> = {
    sig1: async (keyId) => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      merchantCalls++;
      return keyId === THROW_ALL_MERCHANT_KID ? merchantPublic : undefined;
    },
    gateway: async (keyId) => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      gatewayCalls++;
      return keyId === THROW_ALL_GATEWAY_KID ? gatewaySecret : undefined;
    },
  };
  const verifyOpts = { keyResolvers, now: THROW_ALL_CREATED };
  const assertAccepted = async (where: string): Promise<void> => {
    const results = await verifyAllLabelsAsync(dual, verifyOpts);
    if (
      results.length !== 2 ||
      results[0]?.label !== "sig1" ||
      !results[0]?.ok ||
      results[0]?.keyId !== THROW_ALL_MERCHANT_KID ||
      results[0]?.alg !== "ed25519" ||
      results[0]?.nonce !== THROW_ALL_NONCE ||
      results[1]?.label !== "gateway" ||
      !results[1]?.ok ||
      results[1]?.keyId !== THROW_ALL_GATEWAY_KID ||
      results[1]?.alg !== "hmac-sha256"
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabelsAsync (${where}) gave ${JSON.stringify(results)}`,
      );
  };

  // Outside timing: the dual-signed fixture verifies through the async
  // entry point, and the same request with one body byte changed
  // (amount 100 -> 101) fails both labels with BODY_DIGEST_MISMATCH.
  await assertAccepted("outside timing");
  const tampered = { ...dual, body: THROW_ALL_TAMPERED_BODY };
  const tamperedResults = await verifyAllLabelsAsync(tampered, verifyOpts);
  if (
    tamperedResults.length !== 2 ||
    tamperedResults[0]?.label !== "sig1" ||
    tamperedResults[0]?.ok ||
    tamperedResults[0]?.code !== THROW_ALL_TAMPERED_CODE ||
    tamperedResults[1]?.label !== "gateway" ||
    tamperedResults[1]?.ok ||
    tamperedResults[1]?.code !== THROW_ALL_TAMPERED_CODE
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabelsAsync(tampered) gave ${JSON.stringify(tamperedResults)} ` +
        `(expected both labels ${THROW_ALL_TAMPERED_CODE})`,
    );

  // The outside-timing calls above also consulted both resolvers, so
  // the per-label counts are reset before the timed loop: each
  // measured op must resolve each label exactly once.
  merchantCalls = 0;
  gatewayCalls = 0;
  const ops = await measureAsync(async () => {
    await assertAccepted("measured pass");
  }, ITERATIONS);
  if (
    merchantCalls !== WARMUP + ITERATIONS ||
    gatewayCalls !== WARMUP + ITERATIONS
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabelsAsync resolvers called merchant ${merchantCalls} / gateway ${gatewayCalls} times (expected ${WARMUP + ITERATIONS} each)`,
    );
  return ops;
}

/**
 * Async twin of `benchmarkVerifyAllLabelsOrThrow`:
 * `verifyAllLabelsOrThrowAsync` over the same dual-signed fixture
 * (merchant `sig1` ed25519 with a pinned nonce, gateway hmac-sha256,
 * `created` pinned, verifier `now` injected at the `created` instant
 * — see THROW_ALL_* above), each label resolved through its own async
 * resolver that yields one `setImmediate` tick before returning the
 * key. The measured cost is therefore the sync multi-label throwing
 * cost plus two awaits and two resolver ticks — the overhead a
 * gateway pays when merchant and gateway keys live behind separate
 * async stores and its handler wants a throw instead of a per-label
 * report. Self-checked on every measured pass (both labels ok, in
 * wire order, each with its pinned label / keyid / alg, and the
 * merchant nonce echoed), with each resolver's call count pinned to
 * exactly warmup + timed iterations after the run, so the row cannot
 * be measuring a path that skips a label's lookup; outside timing,
 * the one-byte-tampered body throws a VerifyError carrying
 * BODY_DIGEST_MISMATCH for the first label (`sig1`) and attaches the
 * full per-label array as `verifyResults` — both labels failing with
 * the pinned code — so the throw hides nothing a caller needs. Zero
 * network, zero randomness in the measured assertions, no wall clock
 * (every verify instant is injected).
 */
async function benchmarkVerifyAllLabelsOrThrowAsync(): Promise<number> {
  const { publicKey: merchantPublic, privateKey: merchantPrivate } =
    generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

  const merchantSigned = signRequest(fixture, {
    keyId: THROW_ALL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    created: THROW_ALL_CREATED,
    nonce: THROW_ALL_NONCE,
  });
  const dual = addSignature(merchantSigned, {
    keyId: THROW_ALL_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    label: "gateway",
    created: THROW_ALL_CREATED,
  });
  let merchantCalls = 0;
  let gatewayCalls = 0;
  const keyResolvers: Record<string, AsyncKeyResolver> = {
    sig1: async (keyId) => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      merchantCalls++;
      return keyId === THROW_ALL_MERCHANT_KID ? merchantPublic : undefined;
    },
    gateway: async (keyId) => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      gatewayCalls++;
      return keyId === THROW_ALL_GATEWAY_KID ? gatewaySecret : undefined;
    },
  };
  const verifyOpts = { keyResolvers, now: THROW_ALL_CREATED };
  const assertAccepted = async (where: string): Promise<void> => {
    const results = await verifyAllLabelsOrThrowAsync(dual, verifyOpts);
    if (
      results.length !== 2 ||
      results[0]?.label !== "sig1" ||
      !results[0]?.ok ||
      results[0]?.keyId !== THROW_ALL_MERCHANT_KID ||
      results[0]?.alg !== "ed25519" ||
      results[0]?.nonce !== THROW_ALL_NONCE ||
      results[1]?.label !== "gateway" ||
      !results[1]?.ok ||
      results[1]?.keyId !== THROW_ALL_GATEWAY_KID ||
      results[1]?.alg !== "hmac-sha256"
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabelsOrThrowAsync (${where}) gave ${JSON.stringify(results)}`,
      );
  };

  // Outside timing: the dual-signed fixture verifies through the
  // throwing async entry point, and the same request with one body
  // byte changed (amount 100 -> 101) throws the first failing
  // label's VerifyError — `sig1`, the first label in wire order —
  // with the pinned code, while the attached `verifyResults` array
  // still reports both labels failing with that code.
  await assertAccepted("outside timing");
  const tampered = { ...dual, body: THROW_ALL_TAMPERED_BODY };
  let thrown: unknown;
  try {
    await verifyAllLabelsOrThrowAsync(tampered, verifyOpts);
  } catch (e) {
    thrown = e;
  }
  if (
    !isVerifyError(thrown) ||
    thrown.code !== THROW_ALL_TAMPERED_CODE ||
    thrown.label !== "sig1" ||
    thrown.keyId !== THROW_ALL_MERCHANT_KID ||
    thrown.alg !== "ed25519" ||
    !thrown.verifyResults ||
    thrown.verifyResults.length !== 2 ||
    thrown.verifyResults[0]?.label !== "sig1" ||
    thrown.verifyResults[0]?.ok ||
    thrown.verifyResults[0]?.code !== THROW_ALL_TAMPERED_CODE ||
    thrown.verifyResults[1]?.label !== "gateway" ||
    thrown.verifyResults[1]?.ok ||
    thrown.verifyResults[1]?.code !== THROW_ALL_TAMPERED_CODE
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabelsOrThrowAsync(tampered) gave ` +
        `${thrown instanceof Error ? `${thrown.name}: ${thrown.message}` : "no throw"} ` +
        `(expected VerifyError ${THROW_ALL_TAMPERED_CODE} for label "sig1" with both labels attached)`,
    );

  // The outside-timing calls above also consulted both resolvers, so
  // the per-label counts are reset before the timed loop: each
  // measured op must resolve each label exactly once.
  merchantCalls = 0;
  gatewayCalls = 0;
  const ops = await measureAsync(async () => {
    await assertAccepted("measured pass");
  }, ITERATIONS);
  if (
    merchantCalls !== WARMUP + ITERATIONS ||
    gatewayCalls !== WARMUP + ITERATIONS
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabelsOrThrowAsync resolvers called merchant ${merchantCalls} / gateway ${gatewayCalls} times (expected ${WARMUP + ITERATIONS} each)`,
    );
  return ops;
}

/**
 * Pinned shape of the dual-label response verification: the merchant
 * signs the settlement response with its ed25519 key and the payment
 * gateway appends its own hmac-sha256 signature with
 * `addResponseSignature` (see RESPONSE_BENCH_* above), both with
 * `created` pinned. Each label is verified per label with
 * `verifyResponse`, the response-side entry point — no loopback
 * adapter, so this row isolates the in-process dual-label response
 * cost the `fromNodeResponse + verifyAllLabels` loopback row does
 * not.
 */
function assertDualResponseLabelsOk(
  dual: SignedHttpResponse,
  merchantPublic: ReturnType<typeof generateEd25519KeyPair>["publicKey"],
  gatewaySecret: ReturnType<typeof secretKey>,
  where: string,
): void {
  assertVerifiedResponse(
    where,
    verifyResponse(dual, {
      key: merchantPublic,
      now: RESPONSE_BENCH_NOW,
      label: "merchant",
    }),
  );
  const gateway = verifyResponse(dual, {
    key: gatewaySecret,
    now: RESPONSE_BENCH_NOW,
    label: "gateway",
  });
  if (
    !gateway.ok ||
    gateway.alg !== "hmac-sha256" ||
    gateway.keyId !== RESPONSE_BENCH_GATEWAY_KID ||
    JSON.stringify(gateway.coveredComponents) !==
      JSON.stringify(RESPONSE_BENCH_COVERED)
  )
    throw new Error(
      `benchmark self-check failed: verifyResponse gateway (${where}) gave ${JSON.stringify(gateway)}`,
    );
}

/**
 * The response-side mirror of `benchmarkMultiLabel`: the merchant
 * signs the settlement response with its ed25519 key, then the
 * payment gateway appends its own hmac-sha256 signature under a
 * second label with `addResponseSignature`. Measures the steady-state
 * throughput of verifying both labels per round (`verifyResponse`
 * once per label), self-checked on every measured pass (each label
 * ok with its pinned alg / keyid / covered components).
 */
function benchmarkAddResponseSignature(): number {
  const { publicKey: merchantPublic, privateKey: merchantPrivate } =
    generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

  const merchantSigned = signResponse(
    { status: 200, headers: {}, body: RESPONSE_BENCH_BODY },
    {
      keyId: RESPONSE_BENCH_KID,
      alg: "ed25519",
      key: merchantPrivate,
      created: RESPONSE_BENCH_CREATED,
      label: "merchant",
    },
  );
  const dual = addResponseSignature(merchantSigned, {
    keyId: RESPONSE_BENCH_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: RESPONSE_BENCH_CREATED,
    label: "gateway",
  });

  // Outside timing: the appended dual verifies on both labels, and
  // flipping one base64 character of the gateway label's signature
  // bytes fails exactly that label with SIGNATURE_MISMATCH while
  // the merchant label still verifies — the measured row is not
  // accepting a path that ignores the second signature.
  assertDualResponseLabelsOk(dual, merchantPublic, gatewaySecret, "outside timing");
  const tampered: SignedHttpResponse = {
    ...dual,
    headers: {
      ...dual.headers,
      signature: (dual.headers["signature"] as string).replace(
        /((?:^|,)\s*gateway\s*=:)([A-Za-z0-9+/])/,
        (_m, prefix: string, p1: string) =>
          `${prefix}${p1 === "A" ? "B" : "A"}`,
      ),
    },
  };
  const merchantAfterTamper = verifyResponse(tampered, {
    key: merchantPublic,
    now: RESPONSE_BENCH_NOW,
    label: "merchant",
  });
  const gatewayAfterTamper = verifyResponse(tampered, {
    key: gatewaySecret,
    now: RESPONSE_BENCH_NOW,
    label: "gateway",
  });
  if (
    !merchantAfterTamper.ok ||
    gatewayAfterTamper.ok ||
    gatewayAfterTamper.code !== "SIGNATURE_MISMATCH"
  )
    throw new Error(
      `benchmark self-check failed: tampered gateway signature gave merchant ${JSON.stringify(merchantAfterTamper)} / gateway ${JSON.stringify(gatewayAfterTamper)} ` +
        "(expected merchant ok, gateway SIGNATURE_MISMATCH)",
    );

  return measure(() => {
    assertDualResponseLabelsOk(dual, merchantPublic, gatewaySecret, "measured pass");
  }, ITERATIONS);
}

/**
 * The single-call form of the dual-label response path above: the
 * merchant signs the settlement response with its ed25519 key, then
 * the payment gateway appends its own hmac-sha256 signature with
 * `addResponseSignature` — the same dual-signed fixture as
 * `benchmarkAddResponseSignature` (same keys, same pinned
 * `created`, same `@status` + content-digest coverage). Measures the
 * steady-state throughput of verifying both labels in one call with
 * `verifyAllResponseLabels`, self-checked on every measured pass
 * (both results ok, in wire order, each with its pinned alg / keyid /
 * covered components), so the row is directly comparable with the
 * two-call `addResponseSignature + verifyResponse` row above and
 * shows what the one-call wrapper costs. Outside timing, the same
 * flipped gateway-signature byte is pinned to fail exactly the
 * gateway label with `SIGNATURE_MISMATCH` while the merchant label
 * still verifies, so the row cannot be measuring a path that ignores
 * the second signature.
 */
function benchmarkVerifyAllResponseLabels(): number {
  const { publicKey: merchantPublic, privateKey: merchantPrivate } =
    generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

  const merchantSigned = signResponse(
    { status: 200, headers: {}, body: RESPONSE_BENCH_BODY },
    {
      keyId: RESPONSE_BENCH_KID,
      alg: "ed25519",
      key: merchantPrivate,
      created: RESPONSE_BENCH_CREATED,
      label: "merchant",
    },
  );
  const dual = addResponseSignature(merchantSigned, {
    keyId: RESPONSE_BENCH_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: RESPONSE_BENCH_CREATED,
    label: "gateway",
  });
  const verifyOpts = {
    key: merchantPublic,
    keys: { gateway: gatewaySecret },
    now: RESPONSE_BENCH_NOW,
  };
  const assertAccepted = (where: string): void => {
    const results = verifyAllResponseLabels(dual, verifyOpts);
    if (
      results.length !== 2 ||
      results[0]?.label !== "merchant" ||
      !results[0]?.ok ||
      results[0]?.alg !== "ed25519" ||
      results[0]?.keyId !== RESPONSE_BENCH_KID ||
      JSON.stringify(results[0]?.coveredComponents) !==
        JSON.stringify(RESPONSE_BENCH_COVERED) ||
      results[1]?.label !== "gateway" ||
      !results[1]?.ok ||
      results[1]?.alg !== "hmac-sha256" ||
      results[1]?.keyId !== RESPONSE_BENCH_GATEWAY_KID ||
      JSON.stringify(results[1]?.coveredComponents) !==
        JSON.stringify(RESPONSE_BENCH_COVERED)
    )
      throw new Error(
        `benchmark self-check failed: verifyAllResponseLabels (${where}) gave ${JSON.stringify(results)}`,
      );
  };

  // Outside timing: the dual-signed fixture verifies on both labels,
  // and flipping one base64 character of the gateway label's
  // signature bytes fails exactly that label with
  // SIGNATURE_MISMATCH while the merchant label still verifies.
  assertAccepted("outside timing");
  const tampered: SignedHttpResponse = {
    ...dual,
    headers: {
      ...dual.headers,
      signature: (dual.headers["signature"] as string).replace(
        /((?:^|,)\s*gateway\s*=:)([A-Za-z0-9+/])/,
        (_m, prefix: string, p1: string) =>
          `${prefix}${p1 === "A" ? "B" : "A"}`,
      ),
    },
  };
  const tamperedResults = verifyAllResponseLabels(tampered, verifyOpts);
  if (
    tamperedResults.length !== 2 ||
    tamperedResults[0]?.label !== "merchant" ||
    !tamperedResults[0]?.ok ||
    tamperedResults[1]?.label !== "gateway" ||
    tamperedResults[1]?.ok ||
    tamperedResults[1]?.code !== "SIGNATURE_MISMATCH"
  )
    throw new Error(
      `benchmark self-check failed: tampered gateway signature gave ${JSON.stringify(tamperedResults)} ` +
        "(expected merchant ok, gateway SIGNATURE_MISMATCH)",
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Async twin of `benchmarkVerifyAllResponseLabels`: the same dual-signed
 * fixture (merchant ed25519 + gateway hmac, same keys, same pinned
 * `created`, same `@status` + content-digest coverage) verified in one
 * `verifyAllResponseLabelsAsync` call, each label resolved through its
 * own async resolver that yields one `setImmediate` tick. The measured
 * cost is the sync single-call multi-label response verify cost plus
 * two awaits and two resolver ticks. Self-checked on every measured
 * pass (both results ok, in wire order, each with its pinned alg /
 * keyid / covered components), with each resolver's call count pinned
 * to exactly warmup + timed iterations after the run; outside timing,
 * the same flipped gateway-signature byte is pinned to fail exactly
 * the gateway label with `SIGNATURE_MISMATCH` while the merchant
 * label still verifies, so the row cannot be measuring a path that
 * ignores the second signature.
 */
async function benchmarkVerifyAllResponseLabelsAsync(): Promise<number> {
  const { publicKey: merchantPublic, privateKey: merchantPrivate } =
    generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

  const merchantSigned = signResponse(
    { status: 200, headers: {}, body: RESPONSE_BENCH_BODY },
    {
      keyId: RESPONSE_BENCH_KID,
      alg: "ed25519",
      key: merchantPrivate,
      created: RESPONSE_BENCH_CREATED,
      label: "merchant",
    },
  );
  const dual = addResponseSignature(merchantSigned, {
    keyId: RESPONSE_BENCH_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: RESPONSE_BENCH_CREATED,
    label: "gateway",
  });
  let merchantCalls = 0;
  let gatewayCalls = 0;
  const keyResolvers: Record<string, AsyncKeyResolver> = {
    merchant: async (keyId) => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      merchantCalls++;
      return keyId === RESPONSE_BENCH_KID ? merchantPublic : undefined;
    },
    gateway: async (keyId) => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      gatewayCalls++;
      return keyId === RESPONSE_BENCH_GATEWAY_KID ? gatewaySecret : undefined;
    },
  };
  const verifyOpts = { keyResolvers, now: RESPONSE_BENCH_NOW };
  const assertAccepted = async (where: string): Promise<void> => {
    const results = await verifyAllResponseLabelsAsync(dual, verifyOpts);
    if (
      results.length !== 2 ||
      results[0]?.label !== "merchant" ||
      !results[0]?.ok ||
      results[0]?.alg !== "ed25519" ||
      results[0]?.keyId !== RESPONSE_BENCH_KID ||
      JSON.stringify(results[0]?.coveredComponents) !==
        JSON.stringify(RESPONSE_BENCH_COVERED) ||
      results[1]?.label !== "gateway" ||
      !results[1]?.ok ||
      results[1]?.alg !== "hmac-sha256" ||
      results[1]?.keyId !== RESPONSE_BENCH_GATEWAY_KID ||
      JSON.stringify(results[1]?.coveredComponents) !==
        JSON.stringify(RESPONSE_BENCH_COVERED)
    )
      throw new Error(
        `benchmark self-check failed: verifyAllResponseLabelsAsync (${where}) gave ${JSON.stringify(results)}`,
      );
  };

  // Outside timing: the dual-signed fixture verifies on both labels,
  // and flipping one base64 character of the gateway label's
  // signature bytes fails exactly that label with
  // SIGNATURE_MISMATCH while the merchant label still verifies.
  await assertAccepted("outside timing");
  const tampered: SignedHttpResponse = {
    ...dual,
    headers: {
      ...dual.headers,
      signature: (dual.headers["signature"] as string).replace(
        /((?:^|,)\s*gateway\s*=:)([A-Za-z0-9+/])/,
        (_m, prefix: string, p1: string) =>
          `${prefix}${p1 === "A" ? "B" : "A"}`,
      ),
    },
  };
  const tamperedResults = await verifyAllResponseLabelsAsync(
    tampered,
    verifyOpts,
  );
  if (
    tamperedResults.length !== 2 ||
    tamperedResults[0]?.label !== "merchant" ||
    !tamperedResults[0]?.ok ||
    tamperedResults[1]?.label !== "gateway" ||
    tamperedResults[1]?.ok ||
    tamperedResults[1]?.code !== "SIGNATURE_MISMATCH"
  )
    throw new Error(
      `benchmark self-check failed: tampered gateway signature gave ${JSON.stringify(tamperedResults)} ` +
        "(expected merchant ok, gateway SIGNATURE_MISMATCH)",
    );

  // The outside-timing calls above also consulted both resolvers, so
  // the per-label counts are reset before the timed loop: each
  // measured op must resolve each label exactly once.
  merchantCalls = 0;
  gatewayCalls = 0;
  const ops = await measureAsync(async () => {
    await assertAccepted("measured pass");
  }, ITERATIONS);
  if (
    merchantCalls !== WARMUP + ITERATIONS ||
    gatewayCalls !== WARMUP + ITERATIONS
  )
    throw new Error(
      `benchmark self-check failed: verifyAllResponseLabelsAsync resolvers called merchant ${merchantCalls} / gateway ${gatewayCalls} times (expected ${WARMUP + ITERATIONS} each)`,
    );
  return ops;
}

/**
 * Async throwing twin of `benchmarkVerifyAllResponseLabelsAsync`:
 * the same dual-signed fixture (merchant ed25519 + gateway hmac,
 * same keys, same pinned `created`, same `@status` + content-digest
 * coverage) verified in one `verifyAllResponseLabelsOrThrowAsync`
 * call, each label resolved through its own async resolver that
 * yields one `setImmediate` tick. The measured cost is the sync
 * throwing dual-label response verify cost plus two awaits and two
 * resolver ticks. Self-checked on every measured pass (both results
 * ok, in wire order, each with its pinned label / keyid / alg /
 * covered components), with each resolver's call count pinned to
 * exactly warmup + timed iterations after the run; outside timing,
 * the 200 -> 500 status flip is pinned to throw the first failing
 * label's `SIGNATURE_MISMATCH` VerifyError with both labels
 * attached as failures, so the row cannot be measuring a path that
 * lets either label through.
 */
async function benchmarkVerifyAllResponseLabelsOrThrowAsync(): Promise<number> {
  const { publicKey: merchantPublic, privateKey: merchantPrivate } =
    generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

  const merchantSigned = signResponse(
    { status: 200, headers: {}, body: RESPONSE_BENCH_BODY },
    {
      keyId: RESPONSE_BENCH_KID,
      alg: "ed25519",
      key: merchantPrivate,
      created: RESPONSE_BENCH_CREATED,
      label: "merchant",
    },
  );
  const dual = addResponseSignature(merchantSigned, {
    keyId: RESPONSE_BENCH_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: RESPONSE_BENCH_CREATED,
    label: "gateway",
  });
  let merchantCalls = 0;
  let gatewayCalls = 0;
  const keyResolvers: Record<string, AsyncKeyResolver> = {
    merchant: async (keyId) => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      merchantCalls++;
      return keyId === RESPONSE_BENCH_KID ? merchantPublic : undefined;
    },
    gateway: async (keyId) => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      gatewayCalls++;
      return keyId === RESPONSE_BENCH_GATEWAY_KID ? gatewaySecret : undefined;
    },
  };
  const verifyOpts = { keyResolvers, now: RESPONSE_BENCH_NOW };
  const assertAccepted = async (where: string): Promise<void> => {
    const results = await verifyAllResponseLabelsOrThrowAsync(
      dual,
      verifyOpts,
    );
    if (
      results.length !== 2 ||
      results[0]?.label !== "merchant" ||
      !results[0]?.ok ||
      results[0]?.alg !== "ed25519" ||
      results[0]?.keyId !== RESPONSE_BENCH_KID ||
      JSON.stringify(results[0]?.coveredComponents) !==
        JSON.stringify(RESPONSE_BENCH_COVERED) ||
      results[1]?.label !== "gateway" ||
      !results[1]?.ok ||
      results[1]?.alg !== "hmac-sha256" ||
      results[1]?.keyId !== RESPONSE_BENCH_GATEWAY_KID ||
      JSON.stringify(results[1]?.coveredComponents) !==
        JSON.stringify(RESPONSE_BENCH_COVERED)
    )
      throw new Error(
        `benchmark self-check failed: verifyAllResponseLabelsOrThrowAsync (${where}) gave ${JSON.stringify(results)}`,
      );
  };

  // Outside timing: the dual-signed fixture verifies on both labels
  // through the throwing async entry point, and the status flip
  // (200 -> 500) throws the first failing label's VerifyError with
  // both labels attached as failures — both signatures cover
  // `@status`, so both fail with SIGNATURE_MISMATCH.
  await assertAccepted("outside timing");
  const tampered: SignedHttpResponse = { ...dual, status: 500 };
  let thrown: unknown;
  try {
    await verifyAllResponseLabelsOrThrowAsync(tampered, verifyOpts);
  } catch (e) {
    thrown = e;
  }
  if (!isPinnedDualResponseOrThrowError(thrown))
    throw new Error(
      `benchmark self-check failed: verifyAllResponseLabelsOrThrowAsync(tampered) gave ` +
        `${thrown instanceof Error ? `${thrown.name}: ${thrown.message}` : "no throw"} ` +
        "(expected VerifyError SIGNATURE_MISMATCH for merchant with both labels attached as failures)",
    );

  // The outside-timing calls above also consulted both resolvers, so
  // the per-label counts are reset before the timed loop: each
  // measured op must resolve each label exactly once.
  merchantCalls = 0;
  gatewayCalls = 0;
  const ops = await measureAsync(async () => {
    await assertAccepted("measured pass");
  }, ITERATIONS);
  if (
    merchantCalls !== WARMUP + ITERATIONS ||
    gatewayCalls !== WARMUP + ITERATIONS
  )
    throw new Error(
      `benchmark self-check failed: verifyAllResponseLabelsOrThrowAsync resolvers called merchant ${merchantCalls} / gateway ${gatewayCalls} times (expected ${WARMUP + ITERATIONS} each)`,
    );
  return ops;
}

/**
 * The throwing single-label form of `benchmarkVerifyResponse`: the
 * same ed25519-signed settlement response (same keys, same pinned
 * `created`, same `@status` + content-digest coverage) verified
 * with `verifyResponseOrThrow` — the throwing twin a
 * settlement-webhook receiver calls to reject a bad gateway
 * signature with one call instead of branching on `result.ok`.
 * Measures the steady-state throughput of the success path (result
 * unwrapping over `verifyResponse`), self-checked on every measured
 * pass (label, keyid, alg, `created`, covered components
 * re-pinned), with the 200 -> 500 status tamper pinned outside
 * timing to throw the pinned `SIGNATURE_MISMATCH` VerifyError, so
 * the row cannot be measuring an unsigned path.
 */
function benchmarkVerifyResponseOrThrow(): number {
  const { signed, publicKey } = responseSigningFixture();
  const verifyOpts = { key: publicKey, now: RESPONSE_BENCH_NOW };

  // Outside timing: the fixture verifies to the pinned identity,
  // and a status-code tamper (200 -> 500) throws the pinned
  // VerifyError instead of returning a failure result.
  assertVerifiedResponseIdentity(
    "outside timing",
    verifyResponseOrThrow(signed, verifyOpts),
  );
  assertResponseOrThrowTamperRejected(signed, publicKey);

  return measure(() => {
    assertVerifiedResponseIdentity(
      "measured pass",
      verifyResponseOrThrow(signed, verifyOpts),
    );
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllResponseLabelsOrThrow` failure over
 * the status-flipped dual-signed fixture: the throw is a
 * `VerifyError` carrying the first failing label's
 * `SIGNATURE_MISMATCH` code, with the full per-label array attached
 * as `verifyResults` — both labels `ok: false` with the same code,
 * because both signatures cover the flipped `@status`.
 */
function isPinnedDualResponseOrThrowError(thrown: unknown): boolean {
  if (!isVerifyError(thrown)) return false;
  if (thrown.code !== "SIGNATURE_MISMATCH" || thrown.label !== "merchant")
    return false;
  const attached = thrown.verifyResults;
  return (
    attached !== undefined &&
    attached.length === 2 &&
    attached[0]?.label === "merchant" &&
    attached[0]?.ok === false &&
    attached[0]?.code === "SIGNATURE_MISMATCH" &&
    attached[1]?.label === "gateway" &&
    attached[1]?.ok === false &&
    attached[1]?.code === "SIGNATURE_MISMATCH"
  );
}

/**
 * The throwing multi-label form of
 * `benchmarkVerifyAllResponseLabels`: the same dual-signed fixture
 * (merchant ed25519 + gateway hmac, same keys, same pinned
 * `created`, same `@status` + content-digest coverage) with
 * `@status` flipped 200 -> 500 — both labels cover `@status`, so
 * both fail with `SIGNATURE_MISMATCH` and the throw carries the
 * full per-label array as `verifyResults`. Measures the
 * steady-state throughput of the failure path (VerifyError
 * construction plus the `verifyResults` attachment), self-checked
 * on every measured call (the error code, the first failing label,
 * and both attached results `ok: false` with `SIGNATURE_MISMATCH`
 * re-pinned inside timing), with the throw count pinned to warmup
 * + timed iterations exactly — the row is directly comparable with
 * the non-throwing dual-label row above and shows what the
 * throwing wrapper costs on the failure path.
 */
function benchmarkVerifyAllResponseLabelsOrThrowTampered(): number {
  const { publicKey: merchantPublic, privateKey: merchantPrivate } =
    generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

  const merchantSigned = signResponse(
    { status: 200, headers: {}, body: RESPONSE_BENCH_BODY },
    {
      keyId: RESPONSE_BENCH_KID,
      alg: "ed25519",
      key: merchantPrivate,
      created: RESPONSE_BENCH_CREATED,
      label: "merchant",
    },
  );
  const dual = addResponseSignature(merchantSigned, {
    keyId: RESPONSE_BENCH_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: RESPONSE_BENCH_CREATED,
    label: "gateway",
  });
  const verifyOpts = {
    key: merchantPublic,
    keys: { gateway: gatewaySecret },
    now: RESPONSE_BENCH_NOW,
  };
  const tampered: SignedHttpResponse = { ...dual, status: 500 };

  // Outside timing: the dual-signed fixture verifies on both labels
  // (the non-throwing twin), and the status flip throws the pinned
  // VerifyError with both labels attached as failures — the measured
  // row is not timing a path that lets either label through.
  assertDualResponseLabelsOk(dual, merchantPublic, gatewaySecret, "outside timing");
  let thrownOutside: unknown;
  try {
    verifyAllResponseLabelsOrThrow(tampered, verifyOpts);
  } catch (e) {
    thrownOutside = e;
  }
  if (!isPinnedDualResponseOrThrowError(thrownOutside))
    throw new Error(
      `benchmark self-check failed: verifyAllResponseLabelsOrThrow(tampered) gave ` +
        `${thrownOutside instanceof Error ? `${thrownOutside.name}: ${thrownOutside.message}` : "no throw"} ` +
        "(expected VerifyError SIGNATURE_MISMATCH for merchant with both labels attached as failures)",
    );

  let thrownCount = 0;
  const ops = measure(() => {
    let thrown: unknown;
    try {
      verifyAllResponseLabelsOrThrow(tampered, verifyOpts);
    } catch (e) {
      thrown = e;
    }
    if (!isPinnedDualResponseOrThrowError(thrown))
      throw new Error(
        "benchmark self-check failed: verifyAllResponseLabelsOrThrow(tampered) did not throw the pinned VerifyError in the measured loop",
      );
    thrownCount++;
  }, ITERATIONS);
  if (thrownCount !== WARMUP + ITERATIONS)
    throw new Error(
      `benchmark self-check failed: ${thrownCount} tampered throws (expected ${WARMUP + ITERATIONS})`,
    );
  return ops;
}


/**
 * Build a JwksKeyStore entirely offline, as the backlog requires: the
 * store is restored from a snapshot of one freshly generated ed25519
 * key, and its fetch implementation throws if it is ever called — the
 * key-resolution benchmarks below perform zero network I/O.
 */
function offlineJwksStore(): JwksKeyStore {
  const { publicKey } = generateEd25519KeyPair();
  const snapshot = {
    v: 1 as const,
    fetchedAtSec: 1_700_000_000,
    keys: [{ ...exportPublicKeyJwk(publicKey), kid: "bench-key" }],
  };
  return JwksKeyStore.restore(
    snapshot,
    "https://gateway.example.com/.well-known/jwks.json",
    {
      fetchImpl: async () => {
        throw new Error("benchmark must not fetch (offline store)");
      },
      now: () => 1_700_000_000,
    },
  );
}

/**
 * Pinned shape of the `JwksKeyStore.exportSnapshot` benchmark store:
 * the three key shapes the store supports (ed25519 / P-256 / RSA),
 * one freshly generated key pair per shape (generated once, outside
 * timing), restored offline under these kids at this fetch time.
 * The exported envelope must reproduce these literals exactly on
 * every pass — never values derived from `exportSnapshot` itself.
 */
const JWKS_EXPORT_FETCHED_AT_SEC = 1_700_000_000;
const JWKS_EXPORT_KIDS = [
  "bench-export-ed25519",
  "bench-export-p256",
  "bench-export-rsa",
] as const;
const JWKS_EXPORT_KTYS = ["OKP", "EC", "RSA"] as const;

/**
 * Build the three-shape JwksKeyStore for the export benchmark,
 * entirely offline like {@link offlineJwksStore}: restored from a
 * hand-built snapshot, with a fetch implementation that throws if
 * it is ever called — the export benchmark performs zero network I/O.
 */
function offlineJwksExportStore(): JwksKeyStore {
  const ed25519 = generateEd25519KeyPair();
  const p256 = generateP256KeyPair();
  const rsa = generateRsaPssKeyPair();
  const snapshot = {
    v: 1 as const,
    fetchedAtSec: JWKS_EXPORT_FETCHED_AT_SEC,
    keys: [
      { ...exportPublicKeyJwk(ed25519.publicKey), kid: JWKS_EXPORT_KIDS[0] },
      { ...exportPublicKeyJwkP256(p256.publicKey), kid: JWKS_EXPORT_KIDS[1] },
      { ...exportPublicKeyJwkRsa(rsa.publicKey), kid: JWKS_EXPORT_KIDS[2] },
    ],
  };
  return JwksKeyStore.restore(
    snapshot,
    "https://gateway.example.com/.well-known/jwks.json",
    {
      fetchImpl: async () => {
        throw new Error("benchmark must not fetch (offline store)");
      },
      now: () => JWKS_EXPORT_FETCHED_AT_SEC,
    },
  );
}

/**
 * Pin one exported snapshot against the hand-written envelope
 * expectation: version 1, the pinned fetch time, exactly the three
 * pinned kids in restore order, the per-shape `kty` dispatch
 * (OKP / EC / RSA, the EC entry naming P-256), and public-only JWK
 * material — no entry may carry a private `"d"` member.
 */
function assertJwksExportSnapshot(
  snapshot: ReturnType<JwksKeyStore["exportSnapshot"]>,
): void {
  if (snapshot.v !== 1)
    throw new Error(
      `benchmark self-check failed: exportSnapshot v ${String(snapshot.v)} (expected 1)`,
    );
  if (snapshot.fetchedAtSec !== JWKS_EXPORT_FETCHED_AT_SEC)
    throw new Error(
      `benchmark self-check failed: exportSnapshot fetchedAtSec ${snapshot.fetchedAtSec} ` +
        `(expected ${JWKS_EXPORT_FETCHED_AT_SEC})`,
    );
  if (snapshot.keys.length !== JWKS_EXPORT_KIDS.length)
    throw new Error(
      `benchmark self-check failed: exportSnapshot exported ${snapshot.keys.length} keys ` +
        `(expected ${JWKS_EXPORT_KIDS.length})`,
    );
  for (let i = 0; i < JWKS_EXPORT_KIDS.length; i++) {
    const key = snapshot.keys[i]!;
    if (key.kid !== JWKS_EXPORT_KIDS[i])
      throw new Error(
        `benchmark self-check failed: exportSnapshot keys[${i}].kid ${JSON.stringify(key.kid)} ` +
          `(expected ${JSON.stringify(JWKS_EXPORT_KIDS[i])})`,
      );
    if (key.kty !== JWKS_EXPORT_KTYS[i])
      throw new Error(
        `benchmark self-check failed: exportSnapshot keys[${i}].kty ${JSON.stringify(key.kty)} ` +
          `(expected ${JSON.stringify(JWKS_EXPORT_KTYS[i])})`,
      );
    if ("d" in key)
      throw new Error(
        `benchmark self-check failed: exportSnapshot keys[${i}] carries private "d" material`,
      );
  }
  const ecCrv = (snapshot.keys[1] as { crv?: unknown }).crv;
  if (ecCrv !== "P-256")
    throw new Error(
      `benchmark self-check failed: exportSnapshot EC crv ${JSON.stringify(ecCrv)} (expected "P-256")`,
    );
}

/**
 * `JwksKeyStore.exportSnapshot` steady state: every measured call
 * re-exports the three-shape store and re-pins the whole envelope
 * (see {@link assertJwksExportSnapshot}) — the per-key JWK export
 * dispatch plus envelope assembly a gateway pays when it persists
 * its key store before a restart. Outside timing, the same pin runs
 * once exhaustively, and a never-refreshed store's export must be
 * refused with the pinned full message (there is no meaningful
 * `fetchedAtSec` for keys that were never fetched).
 */
function benchmarkJwksExportSnapshot(store: JwksKeyStore): number {
  assertJwksExportSnapshot(store.exportSnapshot());
  const fresh = new JwksKeyStore(
    "https://gateway.example.com/.well-known/jwks.json",
    {
      fetchImpl: async () => {
        throw new Error("benchmark must not fetch (offline store)");
      },
      now: () => JWKS_EXPORT_FETCHED_AT_SEC,
    },
  );
  let refusal: string | undefined;
  try {
    fresh.exportSnapshot();
  } catch (err) {
    refusal = err instanceof Error ? err.message : String(err);
  }
  if (
    refusal !==
    "JwksKeyStore: cannot export a snapshot before a successful refresh() " +
      "(no keys have been fetched yet)"
  )
    throw new Error(
      `benchmark self-check failed: unrefreshed exportSnapshot refusal ${JSON.stringify(refusal)}`,
    );
  return measure(() => {
    assertJwksExportSnapshot(store.exportSnapshot());
  }, ITERATIONS);
}

/**
 * Pinned shape of the `buildJwksDocument` benchmark: the three key
 * shapes the signer publishes (ed25519 / P-256 / RSA), one freshly
 * generated key pair per shape (generated once, outside timing),
 * published under these kids. The built document must reproduce
 * these literals exactly on every pass — never values derived from
 * `buildJwksDocument` itself.
 */
const JWKS_DOCUMENT_KIDS = [
  "bench-publish-ed25519",
  "bench-publish-p256",
  "bench-publish-rsa",
] as const;
const JWKS_DOCUMENT_KTYS = ["OKP", "EC", "RSA"] as const;
const JWKS_DOCUMENT_FETCHED_AT_SEC = 1_700_000_000;

/**
 * Build the fixed three-shape entry list for the `buildJwksDocument`
 * benchmark: one freshly generated public key per shape, outside
 * timing — key generation is the signer's one-off setup, not the
 * per-rotation document build the row measures.
 */
function jwksDocumentEntries(): readonly JwksDocumentEntry[] {
  const ed25519 = generateEd25519KeyPair();
  const p256 = generateP256KeyPair();
  const rsa = generateRsaPssKeyPair();
  return [
    { key: ed25519.publicKey, kid: JWKS_DOCUMENT_KIDS[0] },
    { key: p256.publicKey, kid: JWKS_DOCUMENT_KIDS[1] },
    { key: rsa.publicKey, kid: JWKS_DOCUMENT_KIDS[2] },
  ];
}

/**
 * Pin one built document against the hand-written expectation:
 * exactly the three pinned kids in entry order, the per-shape `kty`
 * dispatch (OKP / EC / RSA, the EC entry naming P-256), and
 * public-only JWK material — no entry may carry a private `"d"`
 * member.
 */
function assertJwksDocument(doc: ReturnType<typeof buildJwksDocument>): void {
  if (doc.keys.length !== JWKS_DOCUMENT_KIDS.length)
    throw new Error(
      `benchmark self-check failed: buildJwksDocument built ${doc.keys.length} keys ` +
        `(expected ${JWKS_DOCUMENT_KIDS.length})`,
    );
  for (let i = 0; i < JWKS_DOCUMENT_KIDS.length; i++) {
    const key = doc.keys[i]!;
    if (key.kid !== JWKS_DOCUMENT_KIDS[i])
      throw new Error(
        `benchmark self-check failed: buildJwksDocument keys[${i}].kid ${JSON.stringify(key.kid)} ` +
          `(expected ${JSON.stringify(JWKS_DOCUMENT_KIDS[i])})`,
      );
    if (key.kty !== JWKS_DOCUMENT_KTYS[i])
      throw new Error(
        `benchmark self-check failed: buildJwksDocument keys[${i}].kty ${JSON.stringify(key.kty)} ` +
          `(expected ${JSON.stringify(JWKS_DOCUMENT_KTYS[i])})`,
      );
    if ("d" in key)
      throw new Error(
        `benchmark self-check failed: buildJwksDocument keys[${i}] carries private "d" material`,
      );
  }
  const ecCrv = (doc.keys[1] as { crv?: unknown }).crv;
  if (ecCrv !== "P-256")
    throw new Error(
      `benchmark self-check failed: buildJwksDocument EC crv ${JSON.stringify(ecCrv)} (expected "P-256")`,
    );
}

/**
 * `buildJwksDocument` steady state: every measured call rebuilds the
 * three-shape document from the fixed entries and re-pins the whole
 * document (see {@link assertJwksDocument}) — the per-key JWK export
 * dispatch plus envelope assembly a signer pays on every key
 * rotation. Outside timing, the assembled document is restored
 * offline into a `JwksKeyStore` and all three kids resolve (the row
 * measures a document a verifier can actually consume, not an empty
 * path), and a duplicate-kid entry list is refused with the pinned
 * message.
 */
function benchmarkBuildJwksDocument(
  entries: readonly JwksDocumentEntry[],
): number {
  assertJwksDocument(buildJwksDocument(entries));
  const store = JwksKeyStore.restore(
    {
      v: 1,
      fetchedAtSec: JWKS_DOCUMENT_FETCHED_AT_SEC,
      keys: buildJwksDocument(entries).keys,
    },
    "https://signer.example.com/.well-known/jwks.json",
    {
      fetchImpl: async () => {
        throw new Error("benchmark must not fetch (offline store)");
      },
      now: () => JWKS_DOCUMENT_FETCHED_AT_SEC,
    },
  );
  for (const kid of JWKS_DOCUMENT_KIDS) {
    if (store.resolve(kid) === undefined)
      throw new Error(
        `benchmark self-check failed: built JWKS document's kid ${JSON.stringify(kid)} does not resolve`,
      );
  }
  let refusal: string | undefined;
  try {
    buildJwksDocument([
      { key: entries[0]!.key, kid: JWKS_DOCUMENT_KIDS[0] },
      { key: entries[1]!.key, kid: JWKS_DOCUMENT_KIDS[0] },
    ]);
  } catch (err) {
    refusal = err instanceof Error ? err.message : String(err);
  }
  if (
    refusal !==
    `buildJwksDocument: duplicate kid ${JSON.stringify(JWKS_DOCUMENT_KIDS[0])} at entries[1] ` +
      `(kids must be unique across the document — a verifier resolves by kid alone)`
  )
    throw new Error(
      `benchmark self-check failed: duplicate-kid refusal ${JSON.stringify(refusal)}`,
    );
  return measure(() => {
    assertJwksDocument(buildJwksDocument(entries));
  }, ITERATIONS);
}

/**
 * Pinned shape of the `JwksKeyStore.restoreSnapshot` benchmark:
 * a source store refreshed once through a counting fake fetch
 * (three keys, one per supported shape, generated once outside
 * timing) at this fetch instant under a 120-second TTL, and a
 * target store primed through its own counting fake fetch at the
 * instant exactly one TTL after the source fetch — so in the
 * target's clock the exported envelope sits exactly at its
 * staleness boundary (`isStale()` uses `>=` semantics).
 */
const JWKS_RESTORE_FETCHED_AT_SEC = 1_700_000_000;
const JWKS_RESTORE_TTL_SEC = 120;
const JWKS_RESTORE_KIDS = [
  "bench-restore-jwks-ed25519",
  "bench-restore-jwks-p256",
  "bench-restore-jwks-rsa",
] as const;
const JWKS_RESTORE_KTYS = ["OKP", "EC", "RSA"] as const;
/** Kid of the target store's own primed key, replaced by a restore. */
const JWKS_RESTORE_TARGET_KID = "bench-restore-target-key";

/**
 * Pin one restore-source envelope against the hand-written
 * expectation: version 1, the pinned fetch time, exactly the
 * three pinned kids in document order, the per-shape `kty`
 * dispatch (OKP / EC / RSA, the EC entry naming P-256), and
 * public-only JWK material — no entry may carry a private `"d"`.
 */
function assertJwksRestoreSnapshot(
  snapshot: ReturnType<JwksKeyStore["exportSnapshot"]>,
): void {
  if (snapshot.v !== 1)
    throw new Error(
      `benchmark self-check failed: restoreSnapshot envelope v ${String(snapshot.v)} (expected 1)`,
    );
  if (snapshot.fetchedAtSec !== JWKS_RESTORE_FETCHED_AT_SEC)
    throw new Error(
      `benchmark self-check failed: restoreSnapshot envelope fetchedAtSec ${snapshot.fetchedAtSec} ` +
        `(expected ${JWKS_RESTORE_FETCHED_AT_SEC})`,
    );
  if (snapshot.keys.length !== JWKS_RESTORE_KIDS.length)
    throw new Error(
      `benchmark self-check failed: restoreSnapshot envelope carries ${snapshot.keys.length} keys ` +
        `(expected ${JWKS_RESTORE_KIDS.length})`,
    );
  for (let i = 0; i < JWKS_RESTORE_KIDS.length; i++) {
    const key = snapshot.keys[i]!;
    if (key.kid !== JWKS_RESTORE_KIDS[i])
      throw new Error(
        `benchmark self-check failed: restoreSnapshot envelope keys[${i}].kid ${JSON.stringify(key.kid)} ` +
          `(expected ${JSON.stringify(JWKS_RESTORE_KIDS[i])})`,
      );
    if (key.kty !== JWKS_RESTORE_KTYS[i])
      throw new Error(
        `benchmark self-check failed: restoreSnapshot envelope keys[${i}].kty ${JSON.stringify(key.kty)} ` +
          `(expected ${JSON.stringify(JWKS_RESTORE_KTYS[i])})`,
      );
    if ("d" in key)
      throw new Error(
        `benchmark self-check failed: restoreSnapshot envelope keys[${i}] carries private "d" material`,
      );
  }
  const ecCrv = (snapshot.keys[1] as { crv?: unknown }).crv;
  if (ecCrv !== "P-256")
    throw new Error(
      `benchmark self-check failed: restoreSnapshot envelope EC crv ${JSON.stringify(ecCrv)} (expected "P-256")`,
    );
}

/**
 * `JwksKeyStore.restoreSnapshot` steady state: every measured
 * call restores the pinned three-shape envelope into the primed
 * target store and re-pins the restore contract — the pinned
 * kid resolves afterwards, `stats()` is identical before and
 * after the restore (the counters are not part of a snapshot
 * and restoring resets none of them), the freshness timestamp
 * is the envelope's original fetch time, and `isStale()` counts
 * from that time, so at the target clock's TTL-boundary instant
 * the just-restored store is already stale. Outside timing, the
 * full contract is pinned once exhaustively (all three kids
 * resolve, the target's primed kid no longer does, the restored
 * store re-exports the identical envelope), and two corrupt
 * envelopes — an unsupported version and an empty kid — are
 * rejected with the pinned full messages while leaving the
 * store's keys, freshness and counters exactly as they were
 * (restore is fail-closed, never partially applied). Both
 * stores fetch only through counting fake fetches: the bench
 * performs zero network I/O and no wall-clock assertions.
 */
async function benchmarkJwksRestoreSnapshot(): Promise<number> {
  const ed = generateEd25519KeyPair();
  const p256 = generateP256KeyPair();
  const rsa = generateRsaPssKeyPair();
  const sourceDoc = {
    keys: [
      { ...exportPublicKeyJwk(ed.publicKey), kid: JWKS_RESTORE_KIDS[0] },
      { ...exportPublicKeyJwkP256(p256.publicKey), kid: JWKS_RESTORE_KIDS[1] },
      { ...exportPublicKeyJwkRsa(rsa.publicKey), kid: JWKS_RESTORE_KIDS[2] },
    ],
  };
  let sourceFetches = 0;
  const sourceFetch: JwksFetchImpl = async () => {
    sourceFetches++;
    return { ok: true, status: 200, json: async () => sourceDoc };
  };
  const source = new JwksKeyStore(
    "https://gateway.example.com/.well-known/jwks.json",
    {
      fetchImpl: sourceFetch,
      ttlSec: JWKS_RESTORE_TTL_SEC,
      now: () => JWKS_RESTORE_FETCHED_AT_SEC,
    },
  );
  await source.refresh();
  if (sourceFetches !== 1)
    throw new Error(
      `benchmark self-check failed: source store made ${sourceFetches} fetches (expected 1)`,
    );
  const snapshot = source.exportSnapshot();
  assertJwksRestoreSnapshot(snapshot);

  const targetPair = generateEd25519KeyPair();
  const targetDoc = {
    keys: [
      { ...exportPublicKeyJwk(targetPair.publicKey), kid: JWKS_RESTORE_TARGET_KID },
    ],
  };
  let targetFetches = 0;
  const targetFetch: JwksFetchImpl = async () => {
    targetFetches++;
    return { ok: true, status: 200, json: async () => targetDoc };
  };
  const targetNow = JWKS_RESTORE_FETCHED_AT_SEC + JWKS_RESTORE_TTL_SEC;
  const target = new JwksKeyStore(
    "https://gateway.example.com/.well-known/jwks.json",
    { fetchImpl: targetFetch, ttlSec: JWKS_RESTORE_TTL_SEC, now: () => targetNow },
  );
  await target.refresh();
  if (targetFetches !== 1 || target.isStale())
    throw new Error(
      "benchmark self-check failed: primed target store did not fetch exactly once or is stale at its own fetch instant",
    );
  if (target.resolve(JWKS_RESTORE_TARGET_KID) === undefined)
    throw new Error(
      "benchmark self-check failed: primed target store does not resolve its own kid",
    );
  if (target.resolve("bench-restore-unknown") !== undefined)
    throw new Error(
      "benchmark self-check failed: primed target store resolves an unknown kid",
    );
  const primedStats = target.stats();
  if (
    primedStats.refreshes !== 1 ||
    primedStats.refreshFailures !== 0 ||
    primedStats.hits !== 1 ||
    primedStats.misses !== 1
  )
    throw new Error(
      `benchmark self-check failed: primed target stats ${JSON.stringify(primedStats)} ` +
        "(expected refreshes 1, refreshFailures 0, hits 1, misses 1)",
    );

  // Outside timing: one restore pins the whole contract.
  target.restoreSnapshot(snapshot);
  if (JSON.stringify(target.stats()) !== JSON.stringify(primedStats))
    throw new Error(
      `benchmark self-check failed: restoreSnapshot changed stats ${JSON.stringify(target.stats())} ` +
        `(expected ${JSON.stringify(primedStats)})`,
    );
  if (target.size !== JWKS_RESTORE_KIDS.length)
    throw new Error(
      `benchmark self-check failed: restored size ${target.size} (expected ${JWKS_RESTORE_KIDS.length})`,
    );
  if (target.lastRefreshedAt !== JWKS_RESTORE_FETCHED_AT_SEC)
    throw new Error(
      `benchmark self-check failed: restored lastRefreshedAt ${target.lastRefreshedAt} ` +
        `(expected ${JWKS_RESTORE_FETCHED_AT_SEC})`,
    );
  if (!target.isStale())
    throw new Error(
      "benchmark self-check failed: restored store is not stale at the TTL boundary of the original fetch time",
    );
  for (const kid of JWKS_RESTORE_KIDS) {
    if (target.resolve(kid) === undefined)
      throw new Error(
        `benchmark self-check failed: restored store does not resolve ${kid}`,
      );
  }
  if (target.resolve(JWKS_RESTORE_TARGET_KID) !== undefined)
    throw new Error(
      "benchmark self-check failed: restored store still resolves the replaced target kid",
    );
  if (JSON.stringify(target.exportSnapshot()) !== JSON.stringify(snapshot))
    throw new Error(
      "benchmark self-check failed: restored store does not re-export the identical envelope",
    );

  // Outside timing: corrupt envelopes are rejected, store unchanged.
  const statsBeforeCorrupt = target.stats();
  const badVersion = JSON.parse(JSON.stringify(snapshot)) as Record<string, unknown>;
  badVersion["v"] = 2;
  let versionError: string | undefined;
  try {
    target.restoreSnapshot(badVersion);
  } catch (err) {
    versionError = err instanceof Error ? err.message : String(err);
  }
  if (
    versionError !==
    "JwksKeyStore: invalid snapshot: unsupported snapshot version 2 (expected 1)"
  )
    throw new Error(
      `benchmark self-check failed: wrong-version restore error ${JSON.stringify(versionError)}`,
    );
  const badKid = JSON.parse(JSON.stringify(snapshot)) as {
    keys: Array<Record<string, unknown>>;
  };
  badKid.keys[0]!["kid"] = "";
  let kidError: string | undefined;
  try {
    target.restoreSnapshot(badKid);
  } catch (err) {
    kidError = err instanceof Error ? err.message : String(err);
  }
  if (
    kidError !==
    "JwksKeyStore: invalid snapshot: keys[0]: kid must be a non-empty string " +
      "(snapshot restore is fail-closed: unlike refresh(), kid-less entries are not skipped)"
  )
    throw new Error(
      `benchmark self-check failed: empty-kid restore error ${JSON.stringify(kidError)}`,
    );
  if (
    JSON.stringify(target.stats()) !== JSON.stringify(statsBeforeCorrupt) ||
    target.size !== JWKS_RESTORE_KIDS.length ||
    target.lastRefreshedAt !== JWKS_RESTORE_FETCHED_AT_SEC ||
    JSON.stringify(target.exportSnapshot()) !== JSON.stringify(snapshot)
  )
    throw new Error(
      "benchmark self-check failed: a rejected restoreSnapshot changed the store",
    );
  if (sourceFetches !== 1 || targetFetches !== 1)
    throw new Error(
      "benchmark self-check failed: restore path performed a fetch (restores are offline)",
    );

  return measure(() => {
    const before = target.stats();
    target.restoreSnapshot(snapshot);
    const after = target.stats();
    if (
      after.refreshes !== before.refreshes ||
      after.refreshFailures !== before.refreshFailures ||
      after.hits !== before.hits ||
      after.misses !== before.misses
    )
      throw new Error(
        `benchmark self-check failed: restoreSnapshot changed stats ${JSON.stringify(before)} -> ${JSON.stringify(after)}`,
      );
    if (target.size !== JWKS_RESTORE_KIDS.length)
      throw new Error(
        `benchmark self-check failed: restored size ${target.size} (expected ${JWKS_RESTORE_KIDS.length})`,
      );
    if (target.lastRefreshedAt !== JWKS_RESTORE_FETCHED_AT_SEC)
      throw new Error(
        `benchmark self-check failed: restored lastRefreshedAt ${target.lastRefreshedAt} ` +
          `(expected ${JWKS_RESTORE_FETCHED_AT_SEC})`,
      );
    if (!target.isStale())
      throw new Error(
        "benchmark self-check failed: restored store is not stale at the TTL boundary of the original fetch time",
      );
    if (target.resolve(JWKS_RESTORE_KIDS[0]) === undefined)
      throw new Error(
        "benchmark self-check failed: restored store does not resolve the pinned kid",
      );
  }, ITERATIONS);
}

/**
 * Pinned shape of the `JwksKeyStore` signed-snapshot benchmark:
 * the three key shapes the store supports (ed25519 / P-256 / RSA),
 * one freshly generated key pair per shape (generated once, outside
 * timing), under these kids at this fetch time, wrapped with this
 * fixed secret. The secret is a bench fixture only — it is never a
 * real signing secret, and the envelope assertions below pin that
 * it never appears in the persisted JSON.
 */
const JWKS_SIGNED_SNAPSHOT_FETCHED_AT_SEC = 1_700_000_000;
const JWKS_SIGNED_SNAPSHOT_TTL_SEC = 300;
const JWKS_SIGNED_SNAPSHOT_SECRET = "bench-signed-snapshot-secret-32-bytes-ok";
const JWKS_SIGNED_SNAPSHOT_KIDS = [
  "bench-signed-ed25519",
  "bench-signed-p256",
  "bench-signed-rsa",
] as const;
const JWKS_SIGNED_SNAPSHOT_KTYS = ["OKP", "EC", "RSA"] as const;
/** Pinned MAC-mismatch refusal for a tampered envelope / wrong secret. */
const JWKS_SIGNED_SNAPSHOT_MAC_MISMATCH =
  "JwksKeyStore: signed snapshot MAC mismatch: the snapshot was tampered with or the secret is wrong";

/**
 * Pin one signed envelope against the hand-written expectation:
 * envelope version 1, snapshot version 1, the pinned fetch time,
 * exactly the three pinned kids in order, the per-shape `kty`
 * dispatch (OKP / EC / RSA, the EC entry naming P-256),
 * public-only JWK material (no entry may carry a private `"d"`),
 * a 64-character lowercase hex HMAC, and no trace of the secret
 * in the persisted JSON.
 */
function assertJwksSignedSnapshotEnvelope(
  envelope: ReturnType<JwksKeyStore["exportSignedSnapshot"]>,
): void {
  if (envelope.v !== 1)
    throw new Error(
      `benchmark self-check failed: exportSignedSnapshot envelope v ${String(envelope.v)} (expected 1)`,
    );
  const snapshot = envelope.snapshot;
  if (snapshot.v !== 1)
    throw new Error(
      `benchmark self-check failed: signed snapshot v ${String(snapshot.v)} (expected 1)`,
    );
  if (snapshot.fetchedAtSec !== JWKS_SIGNED_SNAPSHOT_FETCHED_AT_SEC)
    throw new Error(
      `benchmark self-check failed: signed snapshot fetchedAtSec ${snapshot.fetchedAtSec} ` +
        `(expected ${JWKS_SIGNED_SNAPSHOT_FETCHED_AT_SEC})`,
    );
  if (snapshot.keys.length !== JWKS_SIGNED_SNAPSHOT_KIDS.length)
    throw new Error(
      `benchmark self-check failed: signed snapshot carries ${snapshot.keys.length} keys ` +
        `(expected ${JWKS_SIGNED_SNAPSHOT_KIDS.length})`,
    );
  for (let i = 0; i < JWKS_SIGNED_SNAPSHOT_KIDS.length; i++) {
    const key = snapshot.keys[i]!;
    if (key.kid !== JWKS_SIGNED_SNAPSHOT_KIDS[i])
      throw new Error(
        `benchmark self-check failed: signed snapshot keys[${i}].kid ${JSON.stringify(key.kid)} ` +
          `(expected ${JSON.stringify(JWKS_SIGNED_SNAPSHOT_KIDS[i])})`,
      );
    if (key.kty !== JWKS_SIGNED_SNAPSHOT_KTYS[i])
      throw new Error(
        `benchmark self-check failed: signed snapshot keys[${i}].kty ${JSON.stringify(key.kty)} ` +
          `(expected ${JSON.stringify(JWKS_SIGNED_SNAPSHOT_KTYS[i])})`,
      );
    if ("d" in key)
      throw new Error(
        `benchmark self-check failed: signed snapshot keys[${i}] carries private "d" material`,
      );
  }
  const ecCrv = (snapshot.keys[1] as { crv?: unknown }).crv;
  if (ecCrv !== "P-256")
    throw new Error(
      `benchmark self-check failed: signed snapshot EC crv ${JSON.stringify(ecCrv)} (expected "P-256")`,
    );
  if (!/^[0-9a-f]{64}$/.test(envelope.mac))
    throw new Error(
      "benchmark self-check failed: signed snapshot mac is not a 64-character lowercase hex digest",
    );
  if (JSON.stringify(envelope).includes(JWKS_SIGNED_SNAPSHOT_SECRET))
    throw new Error(
      "benchmark self-check failed: signed snapshot envelope leaks the secret",
    );
}

/**
 * Pin one signed-snapshot restore against the hand-written
 * expectation: the restored store holds exactly the three pinned
 * keys, its freshness timestamp is the envelope's original fetch
 * time (restoring never renews freshness), and every pinned kid
 * resolves.
 */
function assertJwksSignedSnapshotRestored(store: JwksKeyStore): void {
  if (store.size !== JWKS_SIGNED_SNAPSHOT_KIDS.length)
    throw new Error(
      `benchmark self-check failed: restored signed snapshot size ${store.size} ` +
        `(expected ${JWKS_SIGNED_SNAPSHOT_KIDS.length})`,
    );
  if (store.lastRefreshedAt !== JWKS_SIGNED_SNAPSHOT_FETCHED_AT_SEC)
    throw new Error(
      `benchmark self-check failed: restored signed snapshot lastRefreshedAt ${store.lastRefreshedAt} ` +
        `(expected ${JWKS_SIGNED_SNAPSHOT_FETCHED_AT_SEC})`,
    );
  for (const kid of JWKS_SIGNED_SNAPSHOT_KIDS) {
    if (store.resolve(kid) === undefined)
      throw new Error(
        `benchmark self-check failed: restored signed snapshot does not resolve ${kid}`,
      );
  }
}

/**
 * Verify one signed fixture per restored key shape through the
 * restored store's resolver: the ed25519 / P-256 / RSA fixtures
 * are signed outside timing with `created` pinned at the fetch
 * instant, and the verifier's injected `now` is that same instant.
 * This is the end-to-end proof that a restored snapshot actually
 * verifies — it runs outside timing (see below) so the timed
 * restore row stays the restore cost alone, not a verify cost.
 */
function verifyJwksSignedSnapshotRestored(
  keys: {
    ed: ReturnType<typeof generateEd25519KeyPair>;
    p256: ReturnType<typeof generateP256KeyPair>;
    rsa: ReturnType<typeof generateRsaPssKeyPair>;
  },
  restored: JwksKeyStore,
): void {
  const cases = [
    {
      kid: JWKS_SIGNED_SNAPSHOT_KIDS[0],
      alg: "ed25519" as const,
      key: keys.ed.privateKey,
    },
    {
      kid: JWKS_SIGNED_SNAPSHOT_KIDS[1],
      alg: "ecdsa-p256-sha256" as const,
      key: keys.p256.privateKey,
    },
    {
      kid: JWKS_SIGNED_SNAPSHOT_KIDS[2],
      alg: "rsa-pss-sha512" as const,
      key: keys.rsa.privateKey,
    },
  ] as const;
  for (const { kid, alg, key } of cases) {
    const signed = signRequest(fixture, {
      keyId: kid,
      alg,
      key,
      created: JWKS_SIGNED_SNAPSHOT_FETCHED_AT_SEC,
    });
    const res = verifyRequest(signed, {
      keyResolver: restored.resolve,
      now: JWKS_SIGNED_SNAPSHOT_FETCHED_AT_SEC,
    });
    if (!res.ok || res.keyId !== kid)
      throw new Error(
        `benchmark self-check failed: restored signed snapshot does not verify ${kid}: ${JSON.stringify(res)}`,
      );
  }
}

/**
 * Build the three-shape store for the signed-export benchmark,
 * entirely offline: restored from a hand-built snapshot (the same
 * offline pattern as {@link offlineJwksExportStore}), with a fetch
 * implementation that throws if it is ever called — the export
 * benchmark performs zero network I/O. The private keys are kept
 * so the exported envelope can be proven end to end outside timing.
 */
function offlineJwksSignedSnapshotStore(): {
  store: JwksKeyStore;
  keys: {
    ed: ReturnType<typeof generateEd25519KeyPair>;
    p256: ReturnType<typeof generateP256KeyPair>;
    rsa: ReturnType<typeof generateRsaPssKeyPair>;
  };
} {
  const ed = generateEd25519KeyPair();
  const p256 = generateP256KeyPair();
  const rsa = generateRsaPssKeyPair();
  const snapshot = {
    v: 1 as const,
    fetchedAtSec: JWKS_SIGNED_SNAPSHOT_FETCHED_AT_SEC,
    keys: [
      { ...exportPublicKeyJwk(ed.publicKey), kid: JWKS_SIGNED_SNAPSHOT_KIDS[0] },
      { ...exportPublicKeyJwkP256(p256.publicKey), kid: JWKS_SIGNED_SNAPSHOT_KIDS[1] },
      { ...exportPublicKeyJwkRsa(rsa.publicKey), kid: JWKS_SIGNED_SNAPSHOT_KIDS[2] },
    ],
  };
  const store = JwksKeyStore.restore(
    snapshot,
    "https://gateway.example.com/.well-known/jwks.json",
    {
      fetchImpl: async () => {
        throw new Error("benchmark must not fetch (offline store)");
      },
      now: () => JWKS_SIGNED_SNAPSHOT_FETCHED_AT_SEC,
    },
  );
  return { store, keys: { ed, p256, rsa } };
}

/**
 * `JwksKeyStore.exportSignedSnapshot` steady state: every measured
 * call re-exports the three-shape store and re-pins the whole
 * envelope (see {@link assertJwksSignedSnapshotEnvelope}) — the
 * unsigned export plus the canonical-JSON sort and HMAC a gateway
 * pays when it persists a restart-proof snapshot. Outside timing,
 * the envelope is proven end to end once: a JSON round-trip
 * restores it into a fresh store, the restored store holds the
 * pinned size and fetch time, resolves every pinned kid, and
 * verifies one fixture per key shape through its resolver.
 */
function benchmarkJwksExportSignedSnapshot(): number {
  const { store, keys } = offlineJwksSignedSnapshotStore();
  assertJwksSignedSnapshotEnvelope(
    store.exportSignedSnapshot(JWKS_SIGNED_SNAPSHOT_SECRET),
  );
  const persisted = JSON.parse(
    JSON.stringify(store.exportSignedSnapshot(JWKS_SIGNED_SNAPSHOT_SECRET)),
  ) as unknown;
  const restored = new JwksKeyStore(
    "https://gateway.example.com/.well-known/jwks.json",
    {
      fetchImpl: async () => {
        throw new Error("benchmark must not fetch (offline store)");
      },
      now: () => JWKS_SIGNED_SNAPSHOT_FETCHED_AT_SEC,
    },
  );
  restored.restoreSignedSnapshot(persisted, JWKS_SIGNED_SNAPSHOT_SECRET);
  assertJwksSignedSnapshotRestored(restored);
  verifyJwksSignedSnapshotRestored(keys, restored);
  return measure(() => {
    assertJwksSignedSnapshotEnvelope(
      store.exportSignedSnapshot(JWKS_SIGNED_SNAPSHOT_SECRET),
    );
  }, ITERATIONS);
}

/**
 * `JwksKeyStore.restoreSignedSnapshot` steady state: every measured
 * call parses the persisted JSON envelope and restores it into the
 * target store, then re-pins the restore contract (size, original
 * fetch time, pinned-kid resolution). The MAC check inside the
 * restore IS the per-call authenticity verification — a tampered
 * envelope throws instead of restoring — so the timed region is
 * the JSON round-trip plus canonical-JSON recomputation and HMAC
 * comparison a cold start pays, not a `verifyRequest` cost (the
 * full three-shape `verifyRequest` round-trip is pinned outside
 * timing, below). Outside timing, the fail-closed half is pinned
 * once: a tampered key and a wrong secret are each rejected with
 * the pinned MAC-mismatch message, and after both rejections the
 * old store is untouched (same size, same fetch time, same
 * resolved kids, and the same re-exported envelope).
 */
async function benchmarkJwksRestoreSignedSnapshot(): Promise<number> {
  const ed = generateEd25519KeyPair();
  const p256 = generateP256KeyPair();
  const rsa = generateRsaPssKeyPair();
  const keys = { ed, p256, rsa };
  const sourceDoc = {
    keys: [
      { ...exportPublicKeyJwk(ed.publicKey), kid: JWKS_SIGNED_SNAPSHOT_KIDS[0] },
      { ...exportPublicKeyJwkP256(p256.publicKey), kid: JWKS_SIGNED_SNAPSHOT_KIDS[1] },
      { ...exportPublicKeyJwkRsa(rsa.publicKey), kid: JWKS_SIGNED_SNAPSHOT_KIDS[2] },
    ],
  };
  let sourceFetches = 0;
  const sourceFetch: JwksFetchImpl = async () => {
    sourceFetches++;
    return { ok: true, status: 200, json: async () => sourceDoc };
  };
  const source = new JwksKeyStore(
    "https://gateway.example.com/.well-known/jwks.json",
    {
      fetchImpl: sourceFetch,
      ttlSec: JWKS_SIGNED_SNAPSHOT_TTL_SEC,
      now: () => JWKS_SIGNED_SNAPSHOT_FETCHED_AT_SEC,
    },
  );
  await source.refresh();
  if (sourceFetches !== 1)
    throw new Error(
      `benchmark self-check failed: signed snapshot source made ${sourceFetches} fetches (expected 1)`,
    );
  const envelope = source.exportSignedSnapshot(JWKS_SIGNED_SNAPSHOT_SECRET);
  assertJwksSignedSnapshotEnvelope(envelope);

  const target = new JwksKeyStore(
    "https://gateway.example.com/.well-known/jwks.json",
    {
      fetchImpl: async () => {
        throw new Error("benchmark must not fetch (offline store)");
      },
      ttlSec: JWKS_SIGNED_SNAPSHOT_TTL_SEC,
      now: () => JWKS_SIGNED_SNAPSHOT_FETCHED_AT_SEC,
    },
  );
  target.restoreSignedSnapshot(
    JSON.parse(JSON.stringify(envelope)),
    JWKS_SIGNED_SNAPSHOT_SECRET,
  );
  assertJwksSignedSnapshotRestored(target);
  verifyJwksSignedSnapshotRestored(keys, target);
  const goodEnvelope = JSON.parse(JSON.stringify(envelope)) as unknown;

  // Outside timing: tamper and wrong secret are rejected, old store untouched.
  const tampered = JSON.parse(JSON.stringify(envelope)) as {
    snapshot: { keys: Array<Record<string, unknown>> };
  };
  tampered.snapshot.keys[0]!["kid"] = "bench-signed-tampered";
  for (const attempt of [
    { envelope: tampered as unknown, secret: JWKS_SIGNED_SNAPSHOT_SECRET },
    { envelope: goodEnvelope, secret: "wrong-bench-secret" },
  ]) {
    let refusal: string | undefined;
    try {
      target.restoreSignedSnapshot(attempt.envelope, attempt.secret);
    } catch (err) {
      refusal = err instanceof Error ? err.message : String(err);
    }
    if (refusal !== JWKS_SIGNED_SNAPSHOT_MAC_MISMATCH)
      throw new Error(
        `benchmark self-check failed: signed snapshot tamper refusal ${JSON.stringify(refusal)} ` +
          `(expected ${JSON.stringify(JWKS_SIGNED_SNAPSHOT_MAC_MISMATCH)})`,
      );
    assertJwksSignedSnapshotRestored(target);
    if (
      JSON.stringify(target.exportSignedSnapshot(JWKS_SIGNED_SNAPSHOT_SECRET)) !==
      JSON.stringify(envelope)
    )
      throw new Error(
        "benchmark self-check failed: a rejected signed restore changed the store",
      );
  }

  return measure(() => {
    target.restoreSignedSnapshot(
      JSON.parse(JSON.stringify(envelope)),
      JWKS_SIGNED_SNAPSHOT_SECRET,
    );
    assertJwksSignedSnapshotRestored(target);
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` keyResolver benchmark:
 * two ed25519 key pairs (generated once, outside timing) held
 * in a plain Map keystore under these kids, and one signed
 * fixture request per kid over the shared bench fixture, both
 * signed outside timing with `created` pinned at this instant
 * — the verifier's injected `now`, so no wall clock is read.
 */
const KEY_RESOLVER_CREATED = 1_700_000_000;
const KEY_RESOLVER_KIDS = [
  "bench-resolver-key-1",
  "bench-resolver-key-2",
] as const;
const KEY_RESOLVER_UNKNOWN_KID = "bench-resolver-unknown";

/**
 * `verifyRequest` through a `keyResolver` steady state: the
 * keyid→key resolution form a gateway uses while its keys
 * rotate — every measured call first resolves the signature's
 * claimed `keyid` through the pinned Map resolver and only
 * then runs the cryptographic check, the cost the static-`key`
 * verify rows above never pay as a separate step. One measured
 * op verifies both pinned fixtures (one per keyid) and
 * re-pins both results: each must be ok and each returned
 * `keyId` must equal the kid that fixture was signed under.
 * Outside timing, the fail-closed half is pinned once: a
 * fixture signed under an unknown kid returns exactly
 * `{ ok: false, code: "KEY_RESOLUTION_FAILED" }` carrying
 * that kid and the pinned reason, and passing a static `key`
 * together with the resolver throws the pinned
 * mutual-exclusion configuration error. Zero network, zero
 * randomness in the measured assertions, no wall clock (the
 * verifier clock is the pinned `created` instant).
 */
function benchmarkVerifyKeyResolver(): number {
  const k1 = generateEd25519KeyPair();
  const k2 = generateEd25519KeyPair();
  const store = new Map<string, KeyObject>([
    [KEY_RESOLVER_KIDS[0], k1.publicKey],
    [KEY_RESOLVER_KIDS[1], k2.publicKey],
  ]);
  const keyResolver = (id: string) => store.get(id);
  const signed1 = signRequest(fixture, {
    keyId: KEY_RESOLVER_KIDS[0],
    alg: "ed25519",
    key: k1.privateKey,
    created: KEY_RESOLVER_CREATED,
  });
  const signed2 = signRequest(fixture, {
    keyId: KEY_RESOLVER_KIDS[1],
    alg: "ed25519",
    key: k2.privateKey,
    created: KEY_RESOLVER_CREATED,
  });
  const verifyOpts = { keyResolver, now: KEY_RESOLVER_CREATED };
  const assertResolved = (
    signed: SignedHttpRequest,
    kid: string,
    where: string,
  ): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok)
      throw new Error(
        `benchmark self-check failed: verifyRequest via keyResolver (${where}) gave ${JSON.stringify(r)}`,
      );
    if (r.keyId !== kid)
      throw new Error(
        `benchmark self-check failed: verifyRequest via keyResolver (${where}) returned keyId ${JSON.stringify(r.keyId)} (expected ${JSON.stringify(kid)})`,
      );
  };

  // Outside timing: both keyids verify through the resolver.
  assertResolved(signed1, KEY_RESOLVER_KIDS[0], "outside timing");
  assertResolved(signed2, KEY_RESOLVER_KIDS[1], "outside timing");

  // Outside timing: an unknown keyid fails closed.
  const unknownSigned = signRequest(fixture, {
    keyId: KEY_RESOLVER_UNKNOWN_KID,
    alg: "ed25519",
    key: k1.privateKey,
    created: KEY_RESOLVER_CREATED,
  });
  const unknown = verifyRequest(unknownSigned, verifyOpts);
  if (
    unknown.ok ||
    unknown.code !== "KEY_RESOLUTION_FAILED" ||
    unknown.keyId !== KEY_RESOLVER_UNKNOWN_KID ||
    unknown.reason !==
      `keyid "${KEY_RESOLVER_UNKNOWN_KID}" could not be resolved to a key`
  )
    throw new Error(
      `benchmark self-check failed: unknown keyid result ${JSON.stringify(unknown)} ` +
        `(expected KEY_RESOLUTION_FAILED for ${KEY_RESOLVER_UNKNOWN_KID})`,
    );

  // Outside timing: key + keyResolver together is a caller
  // configuration error, not a verification failure.
  let conflict: string | undefined;
  try {
    verifyRequest(signed1, {
      key: k1.publicKey,
      keyResolver,
      now: KEY_RESOLVER_CREATED,
    });
  } catch (err) {
    conflict = err instanceof Error ? err.message : String(err);
  }
  if (
    conflict !==
    "verifyRequest: `key`, `keyResolver`, and `candidateKeys` are mutually exclusive — pass exactly one"
  )
    throw new Error(
      `benchmark self-check failed: key+keyResolver conflict ${JSON.stringify(conflict)}`,
    );

  return measure(() => {
    assertResolved(signed1, KEY_RESOLVER_KIDS[0], "measured pass");
    assertResolved(signed2, KEY_RESOLVER_KIDS[1], "measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` x live `JwksKeyStore`
 * benchmark: three ed25519 key pairs (generated once,
 * outside timing) held as a fixed three-kid snapshot in
 * one offline-restored `JwksKeyStore` (snapshot restore,
 * fetch implementation throws if ever called, zero
 * network), and one signed fixture per kid over the
 * shared bench fixture, each signed outside timing with
 * `created` pinned at this instant — the verifier's
 * injected `now`, and the store's injected clock, so no
 * wall clock is read.
 */
const JWKS_SINGLE_CREATED = 1_700_000_000;
const JWKS_SINGLE_KIDS = [
  "bench-jwks-single-key-1",
  "bench-jwks-single-key-2",
  "bench-jwks-single-key-3",
] as const;
const JWKS_SINGLE_UNKNOWN_KID = "bench-jwks-single-unknown";
const JWKS_SINGLE_URL =
  "https://gateway.example.com/.well-known/jwks.json";
const JWKS_SINGLE_MAX_STALE_SEC = 600;
const JWKS_SINGLE_UNKNOWN_REASON =
  `keyid "${JWKS_SINGLE_UNKNOWN_KID}" could not be resolved to a key`;

/**
 * `verifyRequest` through a live `JwksKeyStore.resolve`
 * steady state: the key-resolution form a gateway uses
 * when its keys live behind a JWKS endpoint — every
 * measured call first resolves the signature's claimed
 * `keyid` through the store (snapshot hit plus the
 * store's `isStale`/`maxStaleSec` gate) and only then
 * runs the cryptographic check, the cost the plain-Map
 * `keyResolver` row above never pays. One measured op
 * verifies the one pinned fixture signed under the
 * first kid and re-pins that the result is ok, that the
 * returned `keyId` equals that kid, and that the
 * store's `stats().hits` grew by exactly one — the
 * resolver ran once for the one label. Outside timing,
 * the fail-closed half is pinned once: a fixture signed
 * under an unknown kid returns exactly
 * `{ ok: false, code: "KEY_RESOLUTION_FAILED" }` with
 * the pinned reason; a snapshot restored 1000 seconds
 * past its 300-second TTL still resolves (`isStale()`
 * is advisory only); and a store capped with
 * `maxStaleSec: 600` still resolves exactly at the
 * 600-second bound but refuses one second past it,
 * which surfaces as `KEY_RESOLUTION_FAILED`. Zero
 * network, zero randomness in the measured assertions,
 * no wall clock (the verifier clock and the store
 * clocks are pinned).
 */
function benchmarkVerifyJwksKeyStore(): number {
  const k1 = generateEd25519KeyPair();
  const k2 = generateEd25519KeyPair();
  const k3 = generateEd25519KeyPair();
  const offlineFetch: JwksFetchImpl = async () => {
    throw new Error("benchmark must not fetch (offline store)");
  };
  const buildSnapshot = () => ({
    v: 1 as const,
    fetchedAtSec: JWKS_SINGLE_CREATED,
    keys: [
      { ...exportPublicKeyJwk(k1.publicKey), kid: JWKS_SINGLE_KIDS[0] },
      { ...exportPublicKeyJwk(k2.publicKey), kid: JWKS_SINGLE_KIDS[1] },
      { ...exportPublicKeyJwk(k3.publicKey), kid: JWKS_SINGLE_KIDS[2] },
    ],
  });
  const store = JwksKeyStore.restore(buildSnapshot(), JWKS_SINGLE_URL, {
    fetchImpl: offlineFetch,
    ttlSec: 300,
    now: () => JWKS_SINGLE_CREATED,
  });
  const signed1 = signRequest(fixture, {
    keyId: JWKS_SINGLE_KIDS[0],
    alg: "ed25519",
    key: k1.privateKey,
    created: JWKS_SINGLE_CREATED,
  });
  const signed2 = signRequest(fixture, {
    keyId: JWKS_SINGLE_KIDS[1],
    alg: "ed25519",
    key: k2.privateKey,
    created: JWKS_SINGLE_CREATED,
  });
  const signed3 = signRequest(fixture, {
    keyId: JWKS_SINGLE_KIDS[2],
    alg: "ed25519",
    key: k3.privateKey,
    created: JWKS_SINGLE_CREATED,
  });
  const verifyOpts = { keyResolver: store.resolve, now: JWKS_SINGLE_CREATED };
  const assertResolved = (
    signed: SignedHttpRequest,
    kid: string,
    where: string,
  ): void => {
    const before = store.stats().hits;
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok)
      throw new Error(
        `benchmark self-check failed: verifyRequest via JwksKeyStore (${where}) gave ${JSON.stringify(r)}`,
      );
    if (r.keyId !== kid)
      throw new Error(
        `benchmark self-check failed: verifyRequest via JwksKeyStore (${where}) returned keyId ${JSON.stringify(r.keyId)} (expected ${JSON.stringify(kid)})`,
      );
    if (store.stats().hits !== before + 1)
      throw new Error(
        `benchmark self-check failed: verifyRequest via JwksKeyStore (${where}) moved stats().hits from ${before} to ${store.stats().hits} (expected exactly +1)`,
      );
  };

  // Outside timing: all three snapshot kids verify.
  assertResolved(signed1, JWKS_SINGLE_KIDS[0], "outside timing");
  assertResolved(signed2, JWKS_SINGLE_KIDS[1], "outside timing");
  assertResolved(signed3, JWKS_SINGLE_KIDS[2], "outside timing");

  // Outside timing: an unknown keyid fails closed.
  const unknownSigned = signRequest(fixture, {
    keyId: JWKS_SINGLE_UNKNOWN_KID,
    alg: "ed25519",
    key: k1.privateKey,
    created: JWKS_SINGLE_CREATED,
  });
  const unknown = verifyRequest(unknownSigned, verifyOpts);
  if (
    unknown.ok ||
    unknown.code !== "KEY_RESOLUTION_FAILED" ||
    unknown.keyId !== JWKS_SINGLE_UNKNOWN_KID ||
    unknown.reason !== JWKS_SINGLE_UNKNOWN_REASON
  )
    throw new Error(
      `benchmark self-check failed: unknown keyid result ${JSON.stringify(unknown)} ` +
        `(expected KEY_RESOLUTION_FAILED for ${JWKS_SINGLE_UNKNOWN_KID})`,
    );

  // Outside timing: a stale snapshot still resolves.
  const staleStore = JwksKeyStore.restore(buildSnapshot(), JWKS_SINGLE_URL, {
    fetchImpl: offlineFetch,
    ttlSec: 300,
    now: () => JWKS_SINGLE_CREATED + 1000,
  });
  if (!staleStore.isStale())
    throw new Error(
      `benchmark self-check failed: verifyRequest via JwksKeyStore (outside timing, stale store) reported fresh at CREATED + 1000s past a 300s TTL`,
    );
  const stale = verifyRequest(signed1, {
    keyResolver: staleStore.resolve,
    now: JWKS_SINGLE_CREATED,
  });
  if (!stale.ok || stale.keyId !== JWKS_SINGLE_KIDS[0])
    throw new Error(
      `benchmark self-check failed: verifyRequest via JwksKeyStore (outside timing, stale snapshot) gave ${JSON.stringify(stale)}`,
    );

  // Outside timing: the maxStaleSec cutoff — exactly at
  // the bound still resolves, one second past it refuses.
  const cutoffBoundaryStore = JwksKeyStore.restore(
    buildSnapshot(),
    JWKS_SINGLE_URL,
    {
      fetchImpl: offlineFetch,
      ttlSec: 300,
      maxStaleSec: JWKS_SINGLE_MAX_STALE_SEC,
      now: () => JWKS_SINGLE_CREATED + JWKS_SINGLE_MAX_STALE_SEC,
    },
  );
  const boundary = verifyRequest(signed1, {
    keyResolver: cutoffBoundaryStore.resolve,
    now: JWKS_SINGLE_CREATED,
  });
  if (!boundary.ok || boundary.keyId !== JWKS_SINGLE_KIDS[0])
    throw new Error(
      `benchmark self-check failed: verifyRequest via JwksKeyStore (outside timing, maxStaleSec boundary) gave ${JSON.stringify(boundary)}`,
    );
  const cutoffStore = JwksKeyStore.restore(buildSnapshot(), JWKS_SINGLE_URL, {
    fetchImpl: offlineFetch,
    ttlSec: 300,
    maxStaleSec: JWKS_SINGLE_MAX_STALE_SEC,
    now: () => JWKS_SINGLE_CREATED + JWKS_SINGLE_MAX_STALE_SEC + 1,
  });
  if (cutoffStore.resolve(JWKS_SINGLE_KIDS[0]) !== undefined)
    throw new Error(
      `benchmark self-check failed: verifyRequest via JwksKeyStore (outside timing, maxStaleSec cutoff) still resolved past the bound`,
    );
  const cutoff = verifyRequest(signed1, {
    keyResolver: cutoffStore.resolve,
    now: JWKS_SINGLE_CREATED,
  });
  if (
    cutoff.ok ||
    cutoff.code !== "KEY_RESOLUTION_FAILED" ||
    cutoff.keyId !== JWKS_SINGLE_KIDS[0]
  )
    throw new Error(
      `benchmark self-check failed: verifyRequest via JwksKeyStore (outside timing, maxStaleSec cutoff) gave ${JSON.stringify(cutoff)}`,
    );

  return measure(() => {
    assertResolved(signed1, JWKS_SINGLE_KIDS[0], "measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` maxSignatureAgeSec
 * benchmark: one ed25519 key pair (generated once, outside
 * timing), a dated fixture signed outside timing with
 * `created` pinned at this instant and no `expires`, a
 * 300-second age cap, and the verifier's injected `now`
 * 60 seconds after `created` — inside the cap, so the
 * measured steady state is the accepting path.
 */
const MAX_AGE_CREATED = 1_700_000_000;
const MAX_AGE_SEC = 300;
const MAX_AGE_KID = "bench-max-age-key-1";
const MAX_AGE_WITHIN_AT_SEC = MAX_AGE_CREATED + 60;
const MAX_AGE_TOO_OLD_AT_SEC = MAX_AGE_CREATED + MAX_AGE_SEC + 1;
const MAX_AGE_NO_CREATED_EXPIRES = MAX_AGE_CREATED + 3600;
const MAX_AGE_COVERED_COMPONENTS: string[] = [
  "@method",
  "@authority",
  "@path",
];

/**
 * `verifyRequest` with `maxSignatureAgeSec` steady state:
 * the age-cap form a receiver uses to bound how long a
 * signed message stays replayable when it carries
 * `created` but no `expires` — every measured call runs
 * the age computation (`now - created`) and the strict
 * `>` boundary check the plain verify rows above never
 * pay, because they pass no cap. One measured op verifies
 * the one pinned dated fixture at the within-cap instant
 * and re-pins that the result is ok. Outside timing, the
 * rejecting and bypass halves are pinned once: the same
 * fixture at one second past the cap returns exactly
 * `{ ok: false, code: "SIGNATURE_TOO_OLD" }` with the
 * pinned reason, and a hand-built signature carrying no
 * `created` at all (only `expires`, `keyid`, `alg` —
 * built with `buildSignatureBase` + `signatureInputValue`
 * + a raw ed25519 sign, the shape
 * `test/signatureMaxAge.test.ts` uses) still verifies at
 * that past-cap instant, because a signature with no
 * `created` bypasses the age check entirely. Zero
 * network, zero randomness in the measured assertions,
 * no wall clock (every verify instant is injected).
 */
function benchmarkVerifyMaxSignatureAge(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: MAX_AGE_KID,
    alg: "ed25519",
    key: privateKey,
    created: MAX_AGE_CREATED,
  });
  const verifyOpts = {
    key: publicKey,
    now: MAX_AGE_WITHIN_AT_SEC,
    maxSignatureAgeSec: MAX_AGE_SEC,
  };
  const assertWithinCap = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok)
      throw new Error(
        `benchmark self-check failed: verifyRequest with maxSignatureAgeSec (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the dated fixture verifies inside the cap.
  assertWithinCap("outside timing");

  // Outside timing: one second past the cap the same
  // fixture is rejected as too old, with the pinned reason.
  const tooOld = verifyRequest(signed, {
    key: publicKey,
    now: MAX_AGE_TOO_OLD_AT_SEC,
    maxSignatureAgeSec: MAX_AGE_SEC,
  });
  if (
    tooOld.ok ||
    tooOld.code !== "SIGNATURE_TOO_OLD" ||
    tooOld.reason !==
      `signature is too old: created ${MAX_AGE_TOO_OLD_AT_SEC - MAX_AGE_CREATED}s ago, older than maxSignatureAgeSec=${MAX_AGE_SEC}`
  )
    throw new Error(
      `benchmark self-check failed: past-cap result ${JSON.stringify(tooOld)} ` +
        `(expected SIGNATURE_TOO_OLD at age ${MAX_AGE_TOO_OLD_AT_SEC - MAX_AGE_CREATED}s)`,
    );

  // Outside timing: a signature with no `created` bypasses
  // the age check entirely, even at the past-cap instant.
  const noCreatedParams: SignatureParams = {
    keyid: MAX_AGE_KID,
    alg: "ed25519",
    expires: MAX_AGE_NO_CREATED_EXPIRES,
  };
  const noCreatedRequest: RequestLike = {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: {},
  };
  const noCreatedBase = buildSignatureBase(
    MAX_AGE_COVERED_COMPONENTS,
    noCreatedRequest,
    noCreatedParams,
  );
  const noCreatedSig = edSign(
    null,
    Buffer.from(noCreatedBase, "utf8"),
    privateKey,
  );
  const noCreatedSigned: SignedHttpRequest = {
    method: noCreatedRequest.method,
    url: noCreatedRequest.url,
    headers: {
      "signature-input": signatureInputValue(
        "sig1",
        MAX_AGE_COVERED_COMPONENTS,
        noCreatedParams,
      ),
      signature: `sig1=:${noCreatedSig.toString("base64")}:`,
    },
  };
  const noCreated = verifyRequest(noCreatedSigned, {
    key: publicKey,
    now: MAX_AGE_TOO_OLD_AT_SEC,
    maxSignatureAgeSec: MAX_AGE_SEC,
  });
  if (!noCreated.ok)
    throw new Error(
      `benchmark self-check failed: no-created bypass gave ${JSON.stringify(noCreated)}`,
    );

  return measure(() => {
    assertWithinCap("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` requireExpires
 * benchmark: one ed25519 key pair (generated once, outside
 * timing), a fixture signed outside timing with `created`
 * and `expires` both pinned (a 600-second lifetime), and
 * the verifier's injected `now` at the `created` instant —
 * inside the lifetime, so the measured steady state is the
 * accepting path.
 */
const REQUIRE_EXPIRES_CREATED = 1_700_000_000;
const REQUIRE_EXPIRES_EXPIRES = REQUIRE_EXPIRES_CREATED + 600;
const REQUIRE_EXPIRES_KID = "bench-require-expires-key-1";
const REQUIRE_EXPIRES_COVERED_COMPONENTS: string[] = [
  "@method",
  "@authority",
  "@path",
];

/**
 * `verifyRequest` with `requireExpires` steady state: the
 * expiry-presence form a receiver uses to refuse a
 * signature with no bounded lifetime — every measured call
 * runs the post-cryptographic `expires === undefined`
 * presence check the plain verify rows above never pay,
 * because they pass no such requirement. One measured op
 * verifies the one pinned dated fixture with
 * `requireExpires: true` and re-pins that the result is
 * ok. Outside timing, the rejecting and default halves are
 * pinned once: a hand-built signature carrying `created`
 * but no `expires` (built with `buildSignatureBase` +
 * `signatureInputValue` + a raw ed25519 sign, the shape
 * `test/requireFreshness.test.ts` uses, because
 * `signRequest` always emits `created` and a third-party
 * signer may omit `expires`) returns exactly
 * `{ ok: false, code: "MISSING_EXPIRES" }` with the pinned
 * reason under `requireExpires: true`, and the same
 * signature still verifies with the option unset, because
 * the requirement is opt-in. Zero network, zero randomness
 * in the measured assertions, no wall clock (every verify
 * instant is injected).
 */
function benchmarkVerifyRequireExpires(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: REQUIRE_EXPIRES_KID,
    alg: "ed25519",
    key: privateKey,
    created: REQUIRE_EXPIRES_CREATED,
    expires: REQUIRE_EXPIRES_EXPIRES,
  });
  const verifyOpts = {
    key: publicKey,
    now: REQUIRE_EXPIRES_CREATED,
    requireExpires: true,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok)
      throw new Error(
        `benchmark self-check failed: verifyRequest with requireExpires (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the dated fixture verifies under the
  // requirement.
  assertAccepted("outside timing");

  // Outside timing: a hand-built signature with no
  // `expires` is rejected with the pinned code and reason.
  const noExpiresParams: SignatureParams = {
    keyid: REQUIRE_EXPIRES_KID,
    alg: "ed25519",
    created: REQUIRE_EXPIRES_CREATED,
  };
  const noExpiresRequest: RequestLike = {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: {},
  };
  const noExpiresBase = buildSignatureBase(
    REQUIRE_EXPIRES_COVERED_COMPONENTS,
    noExpiresRequest,
    noExpiresParams,
  );
  const noExpiresSig = edSign(
    null,
    Buffer.from(noExpiresBase, "utf8"),
    privateKey,
  );
  const noExpiresSigned: SignedHttpRequest = {
    method: noExpiresRequest.method,
    url: noExpiresRequest.url,
    headers: {
      "signature-input": signatureInputValue(
        "sig1",
        REQUIRE_EXPIRES_COVERED_COMPONENTS,
        noExpiresParams,
      ),
      signature: `sig1=:${noExpiresSig.toString("base64")}:`,
    },
  };
  const missing = verifyRequest(noExpiresSigned, {
    key: publicKey,
    now: REQUIRE_EXPIRES_CREATED,
    requireExpires: true,
  });
  if (
    missing.ok ||
    missing.code !== "MISSING_EXPIRES" ||
    missing.reason !==
      "signature carries no `expires` timestamp but requireExpires is set"
  )
    throw new Error(
      `benchmark self-check failed: no-expires result ${JSON.stringify(missing)} ` +
        `(expected MISSING_EXPIRES)`,
    );

  // Outside timing: without the option the same
  // no-`expires` signature verifies — the requirement is
  // opt-in and the default behaviour is unchanged.
  const defaulted = verifyRequest(noExpiresSigned, {
    key: publicKey,
    now: REQUIRE_EXPIRES_CREATED,
  });
  if (!defaulted.ok)
    throw new Error(
      `benchmark self-check failed: no-expires default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` requireCreated
 * benchmark: one ed25519 key pair (generated once, outside
 * timing), a hand-built signature with no `created`
 * parameter (built with `buildSignatureBase` +
 * `signatureInputValue` + a raw ed25519 sign — the shape
 * `test/requireFreshness.test.ts` uses, because
 * `signRequest` always emits `created` and a third-party
 * signer may omit it), and the verifier's injected `now`
 * — so the measured steady state is the rejecting path:
 * the post-cryptographic `created === undefined` presence
 * check the plain verify rows above never pay, because
 * they pass no such requirement.
 */
const REQUIRE_CREATED_NOW = 1_700_000_000;
const REQUIRE_CREATED_KID = "bench-require-created-key-1";
const REQUIRE_CREATED_COVERED_COMPONENTS: string[] = [
  "@method",
  "@authority",
  "@path",
];
const REQUIRE_CREATED_CODE = "MISSING_CREATED";
const REQUIRE_CREATED_REASON =
  "signature carries no `created` timestamp but requireCreated is set";

/**
 * `verifyRequest` with `requireCreated` steady state: the
 * created-presence form a receiver uses to refuse
 * signatures with no bounded age — every measured call
 * runs the post-cryptographic `created === undefined`
 * presence check the plain verify rows above never pay,
 * because they set no requirement. One measured op
 * verifies the one pinned hand-built no-`created`
 * fixture with `requireCreated: true` and re-pins that
 * the result is exactly `{ ok: false, code:
 * "MISSING_CREATED" }` with the pinned reason.
 * Outside timing, the accepting and ordering halves are
 * pinned once: the same no-`created` signature still
 * verifies with the option unset (the requirement is
 * opt-in), a dated `signRequest` fixture verifies under
 * `requireCreated: true`, and a forged (tampered
 * signature bytes) no-`created` signature returns
 * `SIGNATURE_MISMATCH` — the cryptographic check runs
 * before the presence check, so a forgery is never
 * mistaken for a policy violation. Zero network, zero
 * randomness in the measured assertions, no wall clock
 * (every verify instant is injected).
 */
function benchmarkVerifyRequireCreated(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const noCreatedParams: SignatureParams = {
    keyid: REQUIRE_CREATED_KID,
    alg: "ed25519",
  };
  const noCreatedRequest: RequestLike = {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: {},
  };
  const noCreatedBase = buildSignatureBase(
    REQUIRE_CREATED_COVERED_COMPONENTS,
    noCreatedRequest,
    noCreatedParams,
  );
  const noCreatedSig = edSign(
    null,
    Buffer.from(noCreatedBase, "utf8"),
    privateKey,
  );
  const noCreatedSigned: SignedHttpRequest = {
    method: noCreatedRequest.method,
    url: noCreatedRequest.url,
    headers: {
      "signature-input": signatureInputValue(
        "sig1",
        REQUIRE_CREATED_COVERED_COMPONENTS,
        noCreatedParams,
      ),
      signature: `sig1=:${noCreatedSig.toString("base64")}:`,
    },
  };
  const verifyOpts = {
    key: publicKey,
    now: REQUIRE_CREATED_NOW,
    requireCreated: true,
  };
  const assertRejected = (where: string): void => {
    const r = verifyRequest(noCreatedSigned, verifyOpts);
    if (
      r.ok ||
      r.code !== REQUIRE_CREATED_CODE ||
      r.reason !== REQUIRE_CREATED_REASON
    )
      throw new Error(
        `benchmark self-check failed: verifyRequest with requireCreated (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the hand-built no-`created` fixture
  // is rejected with the pinned code and reason.
  assertRejected("outside timing");

  // Outside timing: without the option the same
  // no-`created` signature verifies — the requirement is
  // opt-in and the default behaviour is unchanged.
  const defaulted = verifyRequest(noCreatedSigned, {
    key: publicKey,
    now: REQUIRE_CREATED_NOW,
  });
  if (!defaulted.ok)
    throw new Error(
      `benchmark self-check failed: no-created default gave ${JSON.stringify(defaulted)}`,
    );

  // Outside timing: a dated signature still verifies
  // under the requirement.
  const dated = signRequest(noCreatedRequest, {
    keyId: REQUIRE_CREATED_KID,
    alg: "ed25519",
    key: privateKey,
    created: REQUIRE_CREATED_NOW,
  });
  const datedResult = verifyRequest(dated, verifyOpts);
  if (!datedResult.ok)
    throw new Error(
      `benchmark self-check failed: dated fixture under requireCreated gave ${JSON.stringify(datedResult)}`,
    );

  // Outside timing: a forged no-`created` signature
  // (signature bytes tampered) is reported as
  // SIGNATURE_MISMATCH — the cryptographic check runs
  // before the presence check.
  const tamperedBytes = Buffer.from(noCreatedSig);
  tamperedBytes[tamperedBytes.length - 1]! ^= 0xff;
  const forged: SignedHttpRequest = {
    method: noCreatedRequest.method,
    url: noCreatedRequest.url,
    headers: {
      ...noCreatedSigned.headers,
      signature: `sig1=:${tamperedBytes.toString("base64")}:`,
    },
  };
  const forgedResult = verifyRequest(forged, verifyOpts);
  if (forgedResult.ok || forgedResult.code !== "SIGNATURE_MISMATCH")
    throw new Error(
      `benchmark self-check failed: forged no-created result ${JSON.stringify(forgedResult)} ` +
        `(expected SIGNATURE_MISMATCH)`,
    );

  return measure(() => {
    assertRejected("measured pass");
  }, ITERATIONS);
}
const EXPECTED_TAG_VALUE = "payment-webhook-v1";
const EXPECTED_TAG_OTHER = "refund-webhook-v1";
const EXPECTED_TAG_CREATED = 1_700_000_000;
const EXPECTED_TAG_KID = "bench-expected-tag-key-1";

/**
 * `verifyRequest` with `expectedTag` steady state: the
 * application-tag-pinning form a receiver uses for
 * cross-protocol replay protection (RFC 9421 §2.3) — every
 * measured call runs the post-cryptographic
 * `tag === expectedTag` comparison the plain verify rows
 * above never pay, because they set no expectation. One
 * measured op verifies the one pinned tagged fixture with
 * the matching `expectedTag` and re-pins that the result
 * is ok and the returned `tag` equals the pinned value.
 * Outside timing, the rejecting and default halves are
 * pinned once: the same signature under a different
 * `expectedTag` returns exactly
 * `{ ok: false, code: "TAG_MISMATCH" }` with the pinned
 * `tag mismatch: expected "<expected>", got "<actual>"`
 * reason, a fixture signed with no `tag` at all under the
 * same expectation returns `TAG_MISMATCH` with the pinned
 * `got no tag` reason shape, and the same tagged signature
 * still verifies with the option unset, because the
 * requirement is opt-in. Zero network, zero randomness in
 * the measured assertions, no wall clock (every verify
 * instant is injected).
 */
function benchmarkVerifyExpectedTag(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: EXPECTED_TAG_KID,
    alg: "ed25519",
    key: privateKey,
    created: EXPECTED_TAG_CREATED,
    tag: EXPECTED_TAG_VALUE,
  });
  const verifyOpts = {
    key: publicKey,
    now: EXPECTED_TAG_CREATED,
    expectedTag: EXPECTED_TAG_VALUE,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok || r.tag !== EXPECTED_TAG_VALUE)
      throw new Error(
        `benchmark self-check failed: verifyRequest with expectedTag (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the tagged fixture verifies under the
  // matching expectation.
  assertAccepted("outside timing");

  // Outside timing: a different expectedTag is rejected
  // with the pinned code and reason.
  const mismatch = verifyRequest(signed, {
    key: publicKey,
    now: EXPECTED_TAG_CREATED,
    expectedTag: EXPECTED_TAG_OTHER,
  });
  if (
    mismatch.ok ||
    mismatch.code !== "TAG_MISMATCH" ||
    mismatch.reason !==
      `tag mismatch: expected "${EXPECTED_TAG_OTHER}", got "${EXPECTED_TAG_VALUE}"`
  )
    throw new Error(
      `benchmark self-check failed: tag-mismatch result ${JSON.stringify(mismatch)} ` +
        `(expected TAG_MISMATCH)`,
    );

  // Outside timing: a signature with no tag at all is
  // rejected with the pinned `no tag` reason shape.
  const untagged = signRequest(fixture, {
    keyId: EXPECTED_TAG_KID,
    alg: "ed25519",
    key: privateKey,
    created: EXPECTED_TAG_CREATED,
  });
  const noTag = verifyRequest(untagged, {
    key: publicKey,
    now: EXPECTED_TAG_CREATED,
    expectedTag: EXPECTED_TAG_VALUE,
  });
  if (
    noTag.ok ||
    noTag.code !== "TAG_MISMATCH" ||
    noTag.reason !==
      `tag mismatch: expected "${EXPECTED_TAG_VALUE}", got no tag`
  )
    throw new Error(
      `benchmark self-check failed: no-tag result ${JSON.stringify(noTag)} ` +
        `(expected TAG_MISMATCH)`,
    );

  // Outside timing: without the option the same tagged
  // signature verifies — the requirement is opt-in and the
  // default behaviour is unchanged.
  const defaulted = verifyRequest(signed, {
    key: publicKey,
    now: EXPECTED_TAG_CREATED,
  });
  if (!defaulted.ok || defaulted.tag !== EXPECTED_TAG_VALUE)
    throw new Error(
      `benchmark self-check failed: tagged default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` replayCache
 * benchmark: one ed25519 key pair (generated once,
 * outside timing), a fixture signed outside timing
 * with `created` pinned and `nonce` pinned, and the
 * cache sharing the verifier's injected clock — the
 * measured steady state is the replay-rejecting path.
 */
const REPLAY_CACHE_NOW = 1_700_000_000;
/**
 * Bound for the replay-cache bench fixtures' signature lifetime
 * (backlog #1411): a `ReplayCache`'s default TTL is 3600s, and
 * every nonced bench fixture is verified at its `created`
 * instant (age 0), so a 3600s window changes no outcome — it
 * only satisfies `verifyRequest`'s replay-lifetime consistency
 * check. Every verify call below that passes a `replayCache` to
 * a nonced, dated fixture carries this window; without it
 * `npm run bench` throws before the first measured row.
 */
const REPLAY_CACHE_BENCH_MAX_AGE_SEC = 3600;
const REPLAY_CACHE_KID = "bench-replay-cache-key-1";
const REPLAY_CACHE_NONCE = "bench-replay-nonce-1";
const REPLAY_CACHE_CODE = "NONCE_REPLAY";
const REPLAY_CACHE_REASON = `nonce replay detected: "${REPLAY_CACHE_NONCE}" was already seen`;

/**
 * `verifyRequest` with `replayCache` steady state: the
 * replay-defense form a receiver runs to refuse a
 * request whose signature is valid but was already
 * seen — every measured op consults the cache the
 * plain verify rows above never pay, because they
 * pass no cache. One measured op verifies the one
 * pinned nonced fixture twice against a fresh
 * `ReplayCache` sharing the verifier's injected
 * clock: the first verify records the nonce and is
 * ok, the second is rejected with exactly the pinned
 * `NONCE_REPLAY` code and reason. Outside timing,
 * the bypassing and non-polluting halves are pinned
 * once: without a cache the same fixture verifies
 * twice (both ok), a nonce-less signature verifies
 * twice under a cache (nonce-less signatures bypass
 * the cache entirely), and a forged signature
 * (signature bytes tampered) with a cache returns
 * `SIGNATURE_MISMATCH` — the cryptographic check
 * runs before the cache consultation, so a forgery
 * never pollutes the cache, and the unmodified
 * fixture still verifies (and is then
 * replay-rejected) afterwards. Zero network, zero
 * randomness in the measured assertions, no wall
 * clock (every verify instant is injected; the
 * cache's own clock is that same pinned instant).
 */
function benchmarkVerifyReplayCache(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: REPLAY_CACHE_KID,
    alg: "ed25519",
    key: privateKey,
    created: REPLAY_CACHE_NOW,
    nonce: REPLAY_CACHE_NONCE,
  });

  const verifyWithCache = (cache: ReplayCache) =>
    verifyRequest(signed, {
      key: publicKey,
      now: REPLAY_CACHE_NOW,
      maxSignatureAgeSec: REPLAY_CACHE_BENCH_MAX_AGE_SEC,
      replayCache: cache,
    });

  const assertReplayed = (cache: ReplayCache, where: string): void => {
    const r = verifyWithCache(cache);
    if (r.ok || r.code !== REPLAY_CACHE_CODE || r.reason !== REPLAY_CACHE_REASON)
      throw new Error(
        `benchmark self-check failed: verifyRequest with replayCache (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: without a cache the same fixture
  // verifies twice — replay defense is opt-in and the
  // default behaviour is unchanged.
  const uncachedFirst = verifyRequest(signed, {
    key: publicKey,
    now: REPLAY_CACHE_NOW,
  });
  const uncachedSecond = verifyRequest(signed, {
    key: publicKey,
    now: REPLAY_CACHE_NOW,
  });
  if (!uncachedFirst.ok || !uncachedSecond.ok)
    throw new Error(
      `benchmark self-check failed: uncached fixture gave ${JSON.stringify(uncachedFirst)} / ${JSON.stringify(uncachedSecond)}`,
    );

  // Outside timing: a nonce-less signature verifies
  // twice under a cache — nonce-less signatures
  // bypass the replay cache entirely.
  const nonceLess = signRequest(fixture, {
    keyId: REPLAY_CACHE_KID,
    alg: "ed25519",
    key: privateKey,
    created: REPLAY_CACHE_NOW,
  });
  const nonceLessCache = new ReplayCache({ now: () => REPLAY_CACHE_NOW });
  const verifyNonceLess = () =>
    verifyRequest(nonceLess, {
      key: publicKey,
      now: REPLAY_CACHE_NOW,
      replayCache: nonceLessCache,
    });
  if (!verifyNonceLess().ok || !verifyNonceLess().ok)
    throw new Error(
      `benchmark self-check failed: nonce-less fixture under cache did not verify twice`,
    );

  // Outside timing: a forged signature (signature
  // bytes tampered) with a cache returns
  // SIGNATURE_MISMATCH — the cryptographic check runs
  // before the cache consultation, so a forgery never
  // pollutes the cache; the unmodified fixture still
  // verifies and is then replay-rejected afterwards.
  const poisonedCache = new ReplayCache({ now: () => REPLAY_CACHE_NOW });
  const sigField = signed.headers["signature"]!;
  const sigMatch = /^sig1=:(.+):$/.exec(sigField);
  if (!sigMatch)
    throw new Error(
      `benchmark self-check failed: unexpected signature header shape ${JSON.stringify(sigField)}`,
    );
  const raw = Buffer.from(sigMatch[1]!, "base64");
  raw[raw.length - 1]! ^= 0xff;
  const forged: SignedHttpRequest = {
    method: signed.method,
    url: signed.url,
    headers: {
      ...signed.headers,
      signature: `sig1=:${raw.toString("base64")}:`,
    },
  };
  const forgedResult = verifyRequest(forged, {
    key: publicKey,
    now: REPLAY_CACHE_NOW,
    maxSignatureAgeSec: REPLAY_CACHE_BENCH_MAX_AGE_SEC,
    replayCache: poisonedCache,
  });
  if (forgedResult.ok || forgedResult.code !== "SIGNATURE_MISMATCH")
    throw new Error(
      `benchmark self-check failed: forged result ${JSON.stringify(forgedResult)} ` +
        `(expected SIGNATURE_MISMATCH)`,
    );
  if (!verifyWithCache(poisonedCache).ok)
    throw new Error(
      `benchmark self-check failed: fixture after forgery was rejected (cache was polluted)`,
    );
  assertReplayed(poisonedCache, "replay after unpolluted first verify");

  return measure(() => {
    const cache = new ReplayCache({ now: () => REPLAY_CACHE_NOW });
    const first = verifyWithCache(cache);
    if (!first.ok)
      throw new Error(
        `benchmark self-check failed: verifyRequest with replayCache (measured first pass) gave ${JSON.stringify(first)}`,
      );
    assertReplayed(cache, "measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` custom-`NonceStore`
 * benchmark: two ed25519 key pairs (generated once,
 * outside timing), two fixtures signed outside timing
 * under different keyids sharing one pinned `nonce`
 * string, and a caller-supplied `Map`-backed store —
 * the measured steady state is the scoped accepting
 * path a multi-tenant gateway pays on every request.
 */
const CUSTOM_NONCE_STORE_NOW = 1_700_000_000;
/**
 * Bound for the custom-store bench fixtures' signature lifetime
 * (same rule as REPLAY_CACHE_BENCH_MAX_AGE_SEC above): a custom
 * store exposes no TTL, so `verifyRequest`'s replay-lifetime
 * consistency check only requires the lifetime to be bounded —
 * a 3600s window at age 0 changes no outcome.
 */
const CUSTOM_NONCE_STORE_MAX_AGE_SEC = 3600;
const CUSTOM_NONCE_STORE_KID_A = "bench-custom-nonce-store-key-a";
const CUSTOM_NONCE_STORE_KID_B = "bench-custom-nonce-store-key-b";
const CUSTOM_NONCE_STORE_NONCE = "bench-custom-nonce-1";
const CUSTOM_NONCE_STORE_CODE = "NONCE_REPLAY";
const CUSTOM_NONCE_STORE_REASON = `nonce replay detected: "${CUSTOM_NONCE_STORE_NONCE}" was already seen`;

/**
 * A caller-supplied `NonceStore` backed by a plain `Map`, the
 * shape a deployment uses when it plugs its own storage (e.g.
 * Redis) behind the `NonceStore` interface: the key is the
 * `scope` (wire `keyid`, `""` when the signature carries
 * none) joined to the nonce, so two signers sharing one store
 * never collide on the same nonce string — the scope contract
 * of backlog #1412, which a store that ignores the third
 * argument silently breaks.
 */
class MapNonceStore implements NonceStore {
  private readonly seen = new Map<string, number>();

  check(nonce: string, now = 0, scope = ""): boolean {
    const key = `${scope}\0${nonce}`;
    if (this.seen.has(key)) return true;
    this.seen.set(key, now);
    return false;
  }

  /** Number of (scope, nonce) entries currently tracked. */
  get size(): number {
    return this.seen.size;
  }

  /** Whether this exact (scope, nonce) pair is already tracked. */
  has(nonce: string, scope: string): boolean {
    return this.seen.has(`${scope}\0${nonce}`);
  }
}

/**
 * `verifyRequest` with a caller-supplied custom `NonceStore`
 * steady state: the scoped accepting path a multi-tenant
 * gateway runs when its nonce store is its own (shared
 * storage behind the `NonceStore` interface) rather than the
 * built-in `ReplayCache` — every measured op verifies two
 * fixtures that share one nonce string but carry different
 * keyids, and re-pins that both results are ok and the store
 * holds exactly one entry per keyid scope, so the measured
 * path cannot be one that collapses the scopes. Outside
 * timing, the rejecting halves are pinned once: the same
 * keyid presenting the same nonce a second time returns
 * exactly the pinned `NONCE_REPLAY` code and reason; a
 * keyid-less signature records under the `""` scope and
 * does not collide with either keyed scope; and a forged
 * signature returns `SIGNATURE_MISMATCH` without polluting
 * the store — the genuine fixture still verifies afterwards
 * and is then replay-rejected. Zero network, zero
 * randomness in the measured assertions, no wall clock
 * (every verify instant is injected).
 */
function benchmarkVerifyCustomNonceStore(): number {
  const pairA = generateEd25519KeyPair();
  const pairB = generateEd25519KeyPair();
  const keys = new Map<string, KeyObject>([
    [CUSTOM_NONCE_STORE_KID_A, pairA.publicKey],
    [CUSTOM_NONCE_STORE_KID_B, pairB.publicKey],
  ]);
  const keyResolver = (id: string) => keys.get(id);
  const signedA = signRequest(fixture, {
    keyId: CUSTOM_NONCE_STORE_KID_A,
    alg: "ed25519",
    key: pairA.privateKey,
    created: CUSTOM_NONCE_STORE_NOW,
    nonce: CUSTOM_NONCE_STORE_NONCE,
  });
  const signedB = signRequest(fixture, {
    keyId: CUSTOM_NONCE_STORE_KID_B,
    alg: "ed25519",
    key: pairB.privateKey,
    created: CUSTOM_NONCE_STORE_NOW,
    nonce: CUSTOM_NONCE_STORE_NONCE,
  });
  const verifyOpts: Parameters<typeof verifyRequest>[1] = {
    keyResolver,
    now: CUSTOM_NONCE_STORE_NOW,
    maxSignatureAgeSec: CUSTOM_NONCE_STORE_MAX_AGE_SEC,
  };
  // A keyid-less signature has nothing to resolve, so it
  // cannot go through the resolver (it would fail closed
  // with KEY_RESOLUTION_FAILED) — it verifies against the
  // direct key instead, and still records under the ""
  // scope, the old single-namespace behavior.
  const verifyKeylessOpts: Parameters<typeof verifyRequest>[1] = {
    key: pairA.publicKey,
    now: CUSTOM_NONCE_STORE_NOW,
    maxSignatureAgeSec: CUSTOM_NONCE_STORE_MAX_AGE_SEC,
  };
  const verifyScoped = (
    signed: SignedHttpRequest,
    store: NonceStore,
    opts: Parameters<typeof verifyRequest>[1],
    where: string,
  ): void => {
    const r = verifyRequest(signed, { ...opts, replayCache: store });
    if (!r.ok)
      throw new Error(
        `benchmark self-check failed: verifyRequest with custom NonceStore (${where}) gave ${JSON.stringify(r)}`,
      );
  };
  const assertReplayed = (
    signed: SignedHttpRequest,
    store: NonceStore,
    opts: Parameters<typeof verifyRequest>[1],
    where: string,
  ): void => {
    const r = verifyRequest(signed, { ...opts, replayCache: store });
    if (
      r.ok ||
      r.code !== CUSTOM_NONCE_STORE_CODE ||
      r.reason !== CUSTOM_NONCE_STORE_REASON
    )
      throw new Error(
        `benchmark self-check failed: verifyRequest with custom NonceStore (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the same keyid presenting the same nonce a
  // second time is a replay — the scope is per keyid, not per
  // nonce string alone.
  const replayStore = new MapNonceStore();
  verifyScoped(signedA, replayStore, verifyOpts, "outside timing, first A");
  assertReplayed(signedA, replayStore, verifyOpts, "outside timing, second A");

  // Outside timing: a keyid-less signature records under the ""
  // scope — it neither collides with the keyed scopes nor
  // shares their entries.
  const keyless = signRequest(fixture, {
    alg: "ed25519",
    key: pairA.privateKey,
    created: CUSTOM_NONCE_STORE_NOW,
    nonce: CUSTOM_NONCE_STORE_NONCE,
  });
  const keylessStore = new MapNonceStore();
  verifyScoped(signedA, keylessStore, verifyOpts, "outside timing, keyed A");
  verifyScoped(
    keyless,
    keylessStore,
    verifyKeylessOpts,
    "outside timing, keyless after A",
  );
  if (
    keylessStore.size !== 2 ||
    !keylessStore.has(CUSTOM_NONCE_STORE_NONCE, CUSTOM_NONCE_STORE_KID_A) ||
    !keylessStore.has(CUSTOM_NONCE_STORE_NONCE, "")
  )
    throw new Error(
      `benchmark self-check failed: keyless scope isolation gave size ${keylessStore.size}`,
    );
  assertReplayed(
    keyless,
    keylessStore,
    verifyKeylessOpts,
    "outside timing, second keyless",
  );

  // Outside timing: a forged signature (signature bytes
  // tampered) returns SIGNATURE_MISMATCH and never pollutes
  // the store — the genuine fixture still verifies afterwards.
  const forgedStore = new MapNonceStore();
  const sigField = signedA.headers["signature"]!;
  const sigMatch = /^sig1=:(.+):$/.exec(sigField);
  if (!sigMatch)
    throw new Error(
      `benchmark self-check failed: unexpected signature header shape ${JSON.stringify(sigField)}`,
    );
  const raw = Buffer.from(sigMatch[1]!, "base64");
  raw[raw.length - 1]! ^= 0xff;
  const forged: SignedHttpRequest = {
    method: signedA.method,
    url: signedA.url,
    headers: {
      ...signedA.headers,
      signature: `sig1=:${raw.toString("base64")}:`,
    },
  };
  const forgedResult = verifyRequest(forged, {
    ...verifyOpts,
    replayCache: forgedStore,
  });
  if (forgedResult.ok || forgedResult.code !== "SIGNATURE_MISMATCH")
    throw new Error(
      `benchmark self-check failed: forged result ${JSON.stringify(forgedResult)} ` +
        `(expected SIGNATURE_MISMATCH)`,
    );
  verifyScoped(signedA, forgedStore, verifyOpts, "after forgery");
  assertReplayed(
    signedA,
    forgedStore,
    verifyOpts,
    "replay after unpolluted first verify",
  );

  return measure(() => {
    const store = new MapNonceStore();
    verifyScoped(signedA, store, verifyOpts, "measured pass, A");
    verifyScoped(signedB, store, verifyOpts, "measured pass, B");
    if (
      store.size !== 2 ||
      !store.has(CUSTOM_NONCE_STORE_NONCE, CUSTOM_NONCE_STORE_KID_A) ||
      !store.has(CUSTOM_NONCE_STORE_NONCE, CUSTOM_NONCE_STORE_KID_B)
    )
      throw new Error(
        `benchmark self-check failed: custom NonceStore scopes gave size ${store.size} (expected 2)`,
      );
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` requireNonce
 * benchmark: one ed25519 key pair (generated once,
 * outside timing), a fixture signed outside timing
 * with `created` pinned and `nonce` pinned, and the
 * verifier's injected `now` at the `created` instant —
 * so the measured steady state is the accepting path
 * with the nonce-presence check included.
 */
const REQUIRE_NONCE_NOW = 1_700_000_000;
const REQUIRE_NONCE_KID = "bench-require-nonce-key-1";
const REQUIRE_NONCE_VALUE = "bench-require-nonce-1";
const REQUIRE_NONCE_CODE = "MISSING_NONCE";
const REQUIRE_NONCE_REASON =
  "signature carries no `nonce` but requireNonce is set";

/**
 * `verifyRequest` with `requireNonce` steady state: the
 * nonce-presence form a receiver runs to refuse signatures
 * that carry no (non-empty) nonce before they ever reach
 * the replay store — every measured call runs the
 * post-cryptographic `nonce === undefined || nonce === ""`
 * presence check the plain verify rows above never pay,
 * because they set no requirement. One measured op
 * verifies the one pinned nonced fixture with
 * `requireNonce: true` and re-pins that the result is ok
 * and the returned `nonce` equals the pinned value.
 * Outside timing, the rejecting half is pinned once: a
 * nonce-less signature under the option returns exactly
 * `{ ok: false, code: "MISSING_NONCE" }` with the pinned
 * reason — so the measured path cannot be an empty one —
 * and the same nonce-less signature still verifies with
 * the option unset, because the requirement is opt-in.
 * (A forged nonce-less signature reports
 * `SIGNATURE_MISMATCH`, not `MISSING_NONCE` — the
 * cryptographic check runs first — pinned in
 * `test/requireNonce.test.ts`, not repeated here.) Zero
 * network, zero randomness in the measured assertions, no
 * wall clock (every verify instant is injected).
 */
function benchmarkVerifyRequireNonce(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: REQUIRE_NONCE_KID,
    alg: "ed25519",
    key: privateKey,
    created: REQUIRE_NONCE_NOW,
    nonce: REQUIRE_NONCE_VALUE,
  });
  const verifyOpts = {
    key: publicKey,
    now: REQUIRE_NONCE_NOW,
    requireNonce: true,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok || r.nonce !== REQUIRE_NONCE_VALUE)
      throw new Error(
        `benchmark self-check failed: verifyRequest with requireNonce (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the nonced fixture verifies under the
  // requirement and the returned nonce is the pinned value.
  assertAccepted("outside timing");

  // Outside timing: a nonce-less signature under the option
  // is rejected with the pinned code and reason.
  const nonceLess = signRequest(fixture, {
    keyId: REQUIRE_NONCE_KID,
    alg: "ed25519",
    key: privateKey,
    created: REQUIRE_NONCE_NOW,
  });
  const missing = verifyRequest(nonceLess, {
    key: publicKey,
    now: REQUIRE_NONCE_NOW,
    requireNonce: true,
  });
  if (
    missing.ok ||
    missing.code !== REQUIRE_NONCE_CODE ||
    missing.reason !== REQUIRE_NONCE_REASON
  )
    throw new Error(
      `benchmark self-check failed: nonce-less result ${JSON.stringify(missing)} ` +
        `(expected MISSING_NONCE)`,
    );

  // Outside timing: without the option the same
  // nonce-less signature verifies — the requirement is
  // opt-in and the default behaviour is unchanged.
  const defaulted = verifyRequest(nonceLess, {
    key: publicKey,
    now: REQUIRE_NONCE_NOW,
  });
  if (!defaulted.ok)
    throw new Error(
      `benchmark self-check failed: nonce-less default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` candidateKeys
 * benchmark: two ed25519 key pairs (old + new, generated
 * once, outside timing) under one pinned keyid — the
 * rotation window a gateway runs while a signer rolls
 * keys — one fixture signed outside timing under the
 * new key with `created` pinned, one under the old key,
 * one under a retired third key that is in neither list,
 * and the verifier's injected `now` at the `created`
 * instant. The measured steady state is the accepting
 * path with the ordered candidate walk included: the
 * new-key fixture verifies against
 * `candidateKeys: [old, new]`, so every measured call
 * pays one failed cryptographic attempt against the
 * stale entry before the second candidate passes — the
 * cost the plain single-`key` rows above never pay.
 */
const CANDIDATE_KEYS_CREATED = 1_700_000_000;
const CANDIDATE_KEYS_KID = "bench-candidate-keys-key-1";
const CANDIDATE_KEYS_MISMATCH_CODE = "SIGNATURE_MISMATCH";
const CANDIDATE_KEYS_EXCLUSION_MESSAGE =
  "verifyRequest: `key`, `keyResolver`, and `candidateKeys` are mutually exclusive — pass exactly one";

/**
 * `verifyRequest` with `candidateKeys` steady state: the
 * key-rotation form a receiver runs while a signer rolls
 * keys (the Stripe-style rollover window) — every measured
 * call runs the ordered candidate walk for the one label,
 * which the plain single-`key` rows and the resolver rows
 * above never pay (one lookup, no walk). One measured op
 * verifies the one pinned new-key fixture with
 * `candidateKeys: [old, new]` and re-pins that the result
 * is ok. The walk provably reaches the second candidate:
 * outside timing the same fixture against
 * `candidateKeys: [old]` alone returns exactly
 * `{ ok: false, code: "SIGNATURE_MISMATCH" }`, so the
 * measured acceptance can only come from the second
 * entry — and the old-key fixture still verifies against
 * the same `[old, new]` list, pinning that the window
 * accepts the outgoing key at the first candidate.
 * Outside timing, the fail-closed and configuration halves
 * are pinned once: a fixture signed under a retired key
 * that is in neither entry returns exactly
 * `SIGNATURE_MISMATCH`, and passing `candidateKeys`
 * together with `key` throws the pinned mutual-exclusion
 * configuration error instead of silently picking one key
 * source. Zero network, zero randomness in the measured
 * assertions, no wall clock (every verify instant is
 * injected).
 */
function benchmarkVerifyRequestCandidateKeys(): number {
  const { publicKey: oldPublic, privateKey: oldPrivate } =
    generateEd25519KeyPair();
  const { publicKey: newPublic, privateKey: newPrivate } =
    generateEd25519KeyPair();
  const { privateKey: retiredPrivate } = generateEd25519KeyPair();
  const signedNew = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_KID,
    alg: "ed25519",
    key: newPrivate,
    created: CANDIDATE_KEYS_CREATED,
  });
  const signedOld = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_KID,
    alg: "ed25519",
    key: oldPrivate,
    created: CANDIDATE_KEYS_CREATED,
  });
  const signedRetired = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_KID,
    alg: "ed25519",
    key: retiredPrivate,
    created: CANDIDATE_KEYS_CREATED,
  });
  const verifyOpts = {
    candidateKeys: [oldPublic, newPublic],
    now: CANDIDATE_KEYS_CREATED,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(signedNew, verifyOpts);
    if (!r.ok)
      throw new Error(
        `benchmark self-check failed: verifyRequest with candidateKeys (${where}, new-key fixture) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the new-key fixture verifies against
  // the rotation list.
  assertAccepted("outside timing");

  // Outside timing: the same fixture against only the old
  // key mismatches — so the measured acceptance can only
  // come from the walk reaching the second candidate.
  const oldOnly = verifyRequest(signedNew, {
    candidateKeys: [oldPublic],
    now: CANDIDATE_KEYS_CREATED,
  });
  if (oldOnly.ok || oldOnly.code !== CANDIDATE_KEYS_MISMATCH_CODE)
    throw new Error(
      `benchmark self-check failed: new-key fixture against [old] gave ${JSON.stringify(oldOnly)} ` +
        `(expected SIGNATURE_MISMATCH)`,
    );

  // Outside timing: the old-key fixture still verifies
  // against the same list — the window accepts the
  // outgoing key at the first candidate.
  const windowed = verifyRequest(signedOld, verifyOpts);
  if (!windowed.ok)
    throw new Error(
      `benchmark self-check failed: old-key fixture against [old, new] gave ${JSON.stringify(windowed)}`,
    );

  // Outside timing: a retired key that is in neither
  // entry mismatches instead of falling through.
  const retired = verifyRequest(signedRetired, verifyOpts);
  if (retired.ok || retired.code !== CANDIDATE_KEYS_MISMATCH_CODE)
    throw new Error(
      `benchmark self-check failed: retired-key fixture gave ${JSON.stringify(retired)} ` +
        `(expected SIGNATURE_MISMATCH)`,
    );

  // Outside timing: `candidateKeys` together with `key`
  // is a caller configuration error, not a verification
  // failure.
  let exclusionError: unknown;
  try {
    verifyRequest(signedNew, {
      key: newPublic,
      candidateKeys: [oldPublic, newPublic],
      now: CANDIDATE_KEYS_CREATED,
    });
  } catch (e) {
    exclusionError = e;
  }
  if (
    !(exclusionError instanceof Error) ||
    exclusionError.message !== CANDIDATE_KEYS_EXCLUSION_MESSAGE
  )
    throw new Error(
      `benchmark self-check failed: candidateKeys + key did not throw the pinned error, got ${exclusionError instanceof Error ? JSON.stringify(exclusionError.message) : String(exclusionError)}`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` requireContentDigest
 * benchmark: one ed25519 key pair (generated once,
 * outside timing), a fixture signed outside timing with
 * `created` pinned and the body pinned (the signer mints
 * a sha-512 `content-digest` over the fixture body and
 * covers it, so the measured steady state is the
 * accepting path with the digest-presence check
 * included), and the verifier's injected `now` at the
 * `created` instant. The digest-less rejection fixture
 * is hand-built with `buildSignatureBase` +
 * `signatureInputValue` + a raw ed25519 sign over
 * `["@method", "@authority", "@path"]` (the shape
 * `test/requireContentDigest.test.ts` uses, because
 * `signRequest` always emits a digest when the body is
 * covered and cannot mint a digest-less body at all).
 */
const REQUIRE_CONTENT_DIGEST_NOW = 1_700_000_000;
const REQUIRE_CONTENT_DIGEST_KID = "bench-require-content-digest-key-1";
const REQUIRE_CONTENT_DIGEST_CODE = "MISSING_CONTENT_DIGEST";
const REQUIRE_CONTENT_DIGEST_REASON =
  "request carries a non-empty body but no content-digest header and requireContentDigest is set";
const REQUIRE_CONTENT_DIGEST_COVERED_COMPONENTS = [
  "@method",
  "@authority",
  "@path",
];

/**
 * `verifyRequest` with `requireContentDigest` steady state:
 * the digest-presence form a receiver runs to refuse a
 * non-empty body that carries no `content-digest` header
 * before any key resolution or crypto runs — every
 * measured call runs the pre-cryptographic
 * `hasNonEmptyBody(body) && no content-digest header`
 * presence check the plain verify rows above never pay,
 * because they set no requirement. One measured op
 * verifies the one pinned digest-carrying fixture with
 * `requireContentDigest: true` and re-pins that the
 * result is ok and the covered components include
 * `content-digest`. Outside timing, the rejecting half
 * is pinned once: a digest-less signature under the
 * option returns exactly `{ ok: false, code:
 * "MISSING_CONTENT_DIGEST" }` with the pinned reason —
 * so the measured path cannot be an empty one — and the
 * same digest-less signature still verifies with the
 * option unset, because the requirement is opt-in.
 * (A forged digest-less signature reports
 * `SIGNATURE_MISMATCH`, not `MISSING_CONTENT_DIGEST` —
 * the cryptographic check runs first — pinned in
 * `test/requireContentDigest.test.ts`, not repeated
 * here.) Zero network, zero randomness in the measured
 * assertions, no wall clock (every verify instant is
 * injected).
 */
function benchmarkVerifyRequireContentDigest(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: REQUIRE_CONTENT_DIGEST_KID,
    alg: "ed25519",
    key: privateKey,
    created: REQUIRE_CONTENT_DIGEST_NOW,
  });
  if (
    !signed.headers["content-digest"]?.startsWith("sha-512=:")
  )
    throw new Error(
      `benchmark setup failed: signed fixture carries no sha-512 content-digest header, got ${JSON.stringify(signed.headers["content-digest"])}`,
    );
  const verifyOpts = {
    key: publicKey,
    now: REQUIRE_CONTENT_DIGEST_NOW,
    requireContentDigest: true,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok || !r.coveredComponents?.includes("content-digest"))
      throw new Error(
        `benchmark self-check failed: verifyRequest with requireContentDigest (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the digest-carrying fixture verifies
  // under the requirement and the digest is covered.
  assertAccepted("outside timing");

  // Outside timing: a digest-less signature under the
  // option is rejected with the pinned code and reason.
  // Hand-built: `signRequest` always emits a digest when
  // the body is covered, so it cannot mint this shape.
  const digestLessParams: SignatureParams = {
    keyid: REQUIRE_CONTENT_DIGEST_KID,
    alg: "ed25519",
    created: REQUIRE_CONTENT_DIGEST_NOW,
  };
  const digestLessRequest: RequestLike = {
    method: "POST",
    url: fixture.url,
    headers: {},
    body: fixture.body,
  };
  const digestLessBase = buildSignatureBase(
    REQUIRE_CONTENT_DIGEST_COVERED_COMPONENTS,
    digestLessRequest,
    digestLessParams,
  );
  const digestLessSig = edSign(
    null,
    Buffer.from(digestLessBase, "utf8"),
    privateKey,
  );
  const digestLess: SignedHttpRequest = {
    method: digestLessRequest.method,
    url: digestLessRequest.url,
    headers: {
      "signature-input": signatureInputValue(
        "sig1",
        REQUIRE_CONTENT_DIGEST_COVERED_COMPONENTS,
        digestLessParams,
      ),
      signature: `sig1=:${digestLessSig.toString("base64")}:`,
    },
    body: digestLessRequest.body,
  };
  if (digestLess.headers["content-digest"] !== undefined)
    throw new Error(
      "benchmark setup failed: digest-less fixture carries a content-digest header",
    );
  const missing = verifyRequest(digestLess, verifyOpts);
  if (
    missing.ok ||
    missing.code !== REQUIRE_CONTENT_DIGEST_CODE ||
    missing.reason !== REQUIRE_CONTENT_DIGEST_REASON
  )
    throw new Error(
      `benchmark self-check failed: digest-less result ${JSON.stringify(missing)} ` +
        `(expected MISSING_CONTENT_DIGEST)`,
    );

  // Outside timing: without the option the same
  // digest-less signature verifies — the requirement is
  // opt-in and the default behaviour is unchanged.
  const defaulted = verifyRequest(digestLess, {
    key: publicKey,
    now: REQUIRE_CONTENT_DIGEST_NOW,
  });
  if (!defaulted.ok)
    throw new Error(
      `benchmark self-check failed: digest-less default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the oversized `signature-input` rejection
 * benchmark: one ed25519 key pair (generated once, outside
 * timing), the shared fixture signed over it with `created`
 * pinned, and the same request with its `signature-input`
 * header bloated past the default 65,536-byte gate by
 * repeating the `"@path"` covered component inside the
 * component list — a well-formed header a hostile peer
 * could send, rejected before any parsing runs. Every
 * measured call runs `verifyRequest` over the oversized
 * request and re-pins the exact fail-closed result
 * `{ ok: false, code: "SIGNATURE_INPUT_TOO_LARGE" }` with
 * the pinned reason carrying the oversized byte count, so
 * the measured path cannot be an empty one. Outside timing,
 * the per-label half is pinned once: a dual-signed request
 * under `verifyAllLabels` with
 * `maxSignatureInputLengthByLabel: { sig1: 50 }` rejects
 * only the over-limit label and still verifies the other.
 * Zero network, zero randomness in the measured assertions,
 * no wall clock (every verify instant is injected).
 */
const MAX_SIG_INPUT_NOW = 1_700_000_000;
const MAX_SIG_INPUT_KID = "bench-max-sig-input-key-1";
const MAX_SIG_INPUT_CODE = "SIGNATURE_INPUT_TOO_LARGE";
const MAX_SIG_INPUT_PAD_COMPONENT = '"@path"';

function benchmarkVerifyOversizedSignatureInput(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: MAX_SIG_INPUT_KID,
    alg: "ed25519",
    key: privateKey,
    created: MAX_SIG_INPUT_NOW,
  });
  const legalInput = signed.headers["signature-input"];
  if (typeof legalInput !== "string")
    throw new Error(
      "benchmark setup failed: signed fixture carries no string signature-input header",
    );
  // Bloat the component list past the gate: insert repeated
  // "@path" components before the first parameter separator,
  // keeping a well-formed signature-input value. The padded
  // byte count is deterministic (fixed components, pinned
  // keyid/created, and the 64-byte ed25519 signature never
  // appears in this header), so the expected reason is
  // pinned exactly.
  const insertAt = legalInput.indexOf(";");
  if (insertAt < 0)
    throw new Error(
      "benchmark setup failed: signed fixture signature-input has no parameter separator",
    );
  const padUnit = ` ${MAX_SIG_INPUT_PAD_COMPONENT}`;
  const padCount = Math.ceil(
    (DEFAULT_MAX_SIGNATURE_INPUT_LENGTH +
      1 -
      Buffer.byteLength(legalInput, "utf8")) /
      Buffer.byteLength(padUnit, "utf8"),
  );
  const oversizedInput =
    legalInput.slice(0, insertAt) +
    padUnit.repeat(padCount) +
    legalInput.slice(insertAt);
  const oversizedBytes = Buffer.byteLength(oversizedInput, "utf8");
  if (oversizedBytes <= DEFAULT_MAX_SIGNATURE_INPUT_LENGTH)
    throw new Error(
      `benchmark setup failed: oversized signature-input is ${oversizedBytes} bytes, not over the ${DEFAULT_MAX_SIGNATURE_INPUT_LENGTH} byte limit`,
    );
  const oversizedRequest: SignedHttpRequest = {
    ...signed,
    headers: { ...signed.headers, "signature-input": oversizedInput },
  };
  const verifyOpts = { key: publicKey, now: MAX_SIG_INPUT_NOW };
  const expectedReason =
    `signature-input header is ${oversizedBytes} bytes, ` +
    `over the maxSignatureInputLength=${DEFAULT_MAX_SIGNATURE_INPUT_LENGTH} byte limit`;
  const assertRejected = (where: string): void => {
    const r = verifyRequest(oversizedRequest, verifyOpts);
    if (
      r.ok ||
      r.code !== MAX_SIG_INPUT_CODE ||
      r.reason !== expectedReason
    )
      throw new Error(
        `benchmark self-check failed: verifyRequest over oversized signature-input (${where}) gave ${JSON.stringify(r)} ` +
          `(expected SIGNATURE_INPUT_TOO_LARGE)`,
      );
  };

  // Outside timing: the oversized request is rejected with
  // the pinned code and reason.
  assertRejected("outside timing");

  // Outside timing: the per-label map rejects only its own
  // label — the shared signature-input header exceeds 50
  // bytes for sig1 while sig2 falls back to the 64 KiB
  // default and still verifies.
  const { publicKey: dualPublic, privateKey: dualPrivate } =
    generateEd25519KeyPair();
  const dualBase = signRequest(fixture, {
    keyId: "bench-max-sig-input-dual-1",
    alg: "ed25519",
    key: dualPrivate,
    created: MAX_SIG_INPUT_NOW,
  });
  const dual = addSignature(dualBase, {
    keyId: "bench-max-sig-input-dual-2",
    alg: "ed25519",
    key: dualPrivate,
    created: MAX_SIG_INPUT_NOW,
    label: "sig2",
  });
  const dualInput = dual.headers["signature-input"];
  if (typeof dualInput !== "string")
    throw new Error(
      "benchmark setup failed: dual-signed fixture carries no string signature-input header",
    );
  const dualBytes = Buffer.byteLength(dualInput, "utf8");
  const perLabel = verifyAllLabels(dual, {
    key: dualPublic,
    now: MAX_SIG_INPUT_NOW,
    maxSignatureInputLengthByLabel: { sig1: 50 },
  });
  if (
    perLabel.length !== 2 ||
    perLabel[0]?.label !== "sig1" ||
    perLabel[0]?.ok ||
    perLabel[0]?.code !== MAX_SIG_INPUT_CODE ||
    perLabel[0]?.reason !==
      `signature-input header is ${dualBytes} bytes, over the maxSignatureInputLength=50 byte limit` ||
    perLabel[1]?.label !== "sig2" ||
    !perLabel[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: per-label limit result ${JSON.stringify(perLabel)} ` +
        `(expected SIGNATURE_INPUT_TOO_LARGE on sig1 only)`,
    );

  return measure(() => {
    assertRejected("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the within-limit `signature-input`
 * control row: the same signed fixture the oversized row
 * rejects, verified whole — one ed25519 key pair
 * (generated once, outside timing), the shared fixture
 * signed over it with `created` pinned, and the verifier's
 * injected `now` at the `created` instant. Every measured
 * call verifies the legal-length request and re-pins that
 * the result is ok, so the two rows sit side by side on
 * the same request: the oversized row shows what the
 * pre-parse short circuit saves against this full
 * verification. Zero network, zero randomness in the
 * measured assertions, no wall clock (every verify instant
 * is injected).
 */
function benchmarkVerifySignatureInputWithinLimit(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: MAX_SIG_INPUT_KID,
    alg: "ed25519",
    key: privateKey,
    created: MAX_SIG_INPUT_NOW,
  });
  const verifyOpts = { key: publicKey, now: MAX_SIG_INPUT_NOW };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok)
      throw new Error(
        `benchmark self-check failed: verifyRequest within-limit signature-input (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the legal-length fixture verifies.
  assertAccepted("outside timing");

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the per-label `signature` length-limit
 * benchmark: the mirror of the per-label half pinned inside
 * `benchmarkVerifyOversizedSignatureInput`, promoted to its own
 * measured row — the `maxSignatureInputLengthByLabel` twin only
 * ever ran as an outside-timing self-check, so the per-label
 * `signature` value limit had no measured cost of its own. One
 * ed25519 merchant key pair plus one HMAC gateway secret
 * (generated once, outside timing), the shared fixture signed
 * by the merchant with `created` pinned and the gateway label
 * appended, and the same dual-signed request verified per
 * measured call under `verifyAllLabels` with
 * `maxSignatureLengthByLabel: { gateway: 100 }`. The limit is
 * enforced against the shared `Signature` header per label, so
 * the gateway label is rejected with `SIGNATURE_TOO_LARGE`
 * (the shared header is over its own 100-byte limit) while the
 * merchant label falls back to the 64 KiB default and still
 * verifies — every measured call re-pins both labels, their
 * codes and the pinned reason carrying the shared header's
 * byte count, so the row cannot be measuring a path that skips
 * the limit check or the merchant verification. The limit check
 * runs after parsing and before any cryptography for the
 * rejected label, so the measured call pays one ed25519
 * verification (merchant) plus the parse and the gate. Outside
 * timing, the boundary is pinned once: a limit exactly equal
 * to the shared header's byte count lets both labels verify —
 * a limit rejects only a strictly-over header. Zero network,
 * zero randomness in the measured assertions, no wall clock
 * (every verify instant is injected).
 */
const MAX_SIG_LEN_NOW = 1_700_000_000;
const MAX_SIG_LEN_MERCHANT_KID = "bench-max-sig-length-merchant-1";
const MAX_SIG_LEN_GATEWAY_KID = "bench-max-sig-length-gateway-1";
const MAX_SIG_LEN_GATEWAY_LIMIT = 100;
const MAX_SIG_LEN_CODE = "SIGNATURE_TOO_LARGE";

function benchmarkVerifyAllLabelsMaxSignatureLengthByLabel(): number {
  const { publicKey: merchantPublic, privateKey: merchantPrivate } =
    generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

  const merchantSigned = signRequest(fixture, {
    keyId: MAX_SIG_LEN_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    created: MAX_SIG_LEN_NOW,
    label: "merchant",
  });
  const dual = addSignature(merchantSigned, {
    keyId: MAX_SIG_LEN_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    label: "gateway",
    created: MAX_SIG_LEN_NOW,
  });
  const dualSignature = dual.headers["signature"];
  if (typeof dualSignature !== "string")
    throw new Error(
      "benchmark setup failed: dual-signed fixture carries no string signature header",
    );
  const dualSignatureBytes = Buffer.byteLength(dualSignature, "utf8");
  if (dualSignatureBytes <= MAX_SIG_LEN_GATEWAY_LIMIT)
    throw new Error(
      `benchmark setup failed: shared signature header is ${dualSignatureBytes} bytes, not over the ${MAX_SIG_LEN_GATEWAY_LIMIT} byte gateway limit`,
    );
  const expectedReason =
    `signature header is ${dualSignatureBytes} bytes, ` +
    `over the maxSignatureLength=${MAX_SIG_LEN_GATEWAY_LIMIT} byte limit`;
  const verifyOpts = {
    key: merchantPublic,
    keys: { gateway: gatewaySecret },
    now: MAX_SIG_LEN_NOW,
    maxSignatureLengthByLabel: { gateway: MAX_SIG_LEN_GATEWAY_LIMIT },
  };
  const assertMixed = (where: string): void => {
    const results = verifyAllLabels(dual, verifyOpts);
    if (
      results.length !== 2 ||
      results[0]?.label !== "merchant" ||
      !results[0]?.ok ||
      results[1]?.label !== "gateway" ||
      results[1]?.ok ||
      results[1]?.code !== MAX_SIG_LEN_CODE ||
      results[1]?.reason !== expectedReason
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with maxSignatureLengthByLabel (${where}) gave ${JSON.stringify(results)} ` +
          `(expected merchant ok plus gateway SIGNATURE_TOO_LARGE)`,
      );
  };

  // Outside timing: the gateway label is rejected with the pinned
  // code and reason while the merchant label still verifies.
  assertMixed("outside timing");

  // Outside timing: the boundary — a limit exactly equal to the
  // shared header's byte count lets both labels verify.
  const boundary = verifyAllLabels(dual, {
    key: merchantPublic,
    keys: { gateway: gatewaySecret },
    now: MAX_SIG_LEN_NOW,
    maxSignatureLengthByLabel: { gateway: dualSignatureBytes },
  });
  if (
    boundary.length !== 2 ||
    boundary.some((r, i) => r.label !== ["merchant", "gateway"][i] || !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabels at the per-label signature length boundary gave ${JSON.stringify(boundary)} (expected both labels ok)`,
    );

  return measure(() => {
    assertMixed("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` requireTag
 * benchmark: one ed25519 key pair (generated once, outside
 * timing), a fixture signed outside timing carrying the
 * pinned `tag`, and the measured presence check — every
 * measured call verifies the tagged fixture with
 * `requireTag: true` and re-pins that the result is ok
 * and the returned tag is the pinned value. Outside
 * timing, the rejecting and default halves are pinned
 * once: the same request signed without a tag under the
 * option returns exactly `{ ok: false, code: "MISSING_TAG" }`
 * with the pinned reason, a differently-tagged fixture
 * still verifies (requireTag checks presence, never
 * value), and with no option passed the tag-less fixture
 * verifies because the requirement is opt-in. Zero
 * network, zero randomness in the measured assertions, no
 * wall clock (every verify instant is injected).
 */
const REQUIRE_TAG_NOW = 1_700_000_000;
const REQUIRE_TAG_KID = "bench-require-tag-key-1";
const REQUIRE_TAG_VALUE = "bench-require-tag-1";
const REQUIRE_TAG_OTHER_VALUE = "bench-require-tag-other";
const REQUIRE_TAG_CODE = "MISSING_TAG";
const REQUIRE_TAG_REASON =
  "signature carries no `tag` but requireTag is set";

function benchmarkVerifyRequireTag(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: REQUIRE_TAG_KID,
    alg: "ed25519",
    key: privateKey,
    created: REQUIRE_TAG_NOW,
    tag: REQUIRE_TAG_VALUE,
  });
  const verifyOpts = {
    key: publicKey,
    now: REQUIRE_TAG_NOW,
    requireTag: true,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok || r.tag !== REQUIRE_TAG_VALUE)
      throw new Error(
        `benchmark self-check failed: verifyRequest with requireTag (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the tagged fixture verifies under the
  // requirement and the returned tag is the pinned value.
  assertAccepted("outside timing");

  // Outside timing: a tag-less signature under the option
  // is rejected with the pinned code and reason.
  const tagLess = signRequest(fixture, {
    keyId: REQUIRE_TAG_KID,
    alg: "ed25519",
    key: privateKey,
    created: REQUIRE_TAG_NOW,
  });
  const missing = verifyRequest(tagLess, {
    key: publicKey,
    now: REQUIRE_TAG_NOW,
    requireTag: true,
  });
  if (
    missing.ok ||
    missing.code !== REQUIRE_TAG_CODE ||
    missing.reason !== REQUIRE_TAG_REASON
  )
    throw new Error(
      `benchmark self-check failed: tag-less result ${JSON.stringify(missing)} ` +
        `(expected MISSING_TAG)`,
    );

  // Outside timing: requireTag checks presence, never
  // value — a differently-tagged fixture still verifies
  // and echoes its own tag.
  const otherTagged = signRequest(fixture, {
    keyId: REQUIRE_TAG_KID,
    alg: "ed25519",
    key: privateKey,
    created: REQUIRE_TAG_NOW,
    tag: REQUIRE_TAG_OTHER_VALUE,
  });
  const other = verifyRequest(otherTagged, {
    key: publicKey,
    now: REQUIRE_TAG_NOW,
    requireTag: true,
  });
  if (!other.ok || other.tag !== REQUIRE_TAG_OTHER_VALUE)
    throw new Error(
      `benchmark self-check failed: differently-tagged result ${JSON.stringify(other)}`,
    );

  // Outside timing: without the option the same
  // tag-less signature verifies — the requirement is
  // opt-in and the default behaviour is unchanged.
  const defaulted = verifyRequest(tagLess, {
    key: publicKey,
    now: REQUIRE_TAG_NOW,
  });
  if (!defaulted.ok)
    throw new Error(
      `benchmark self-check failed: tag-less default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` clockSkewToleranceSec
 * benchmark: one ed25519 key pair (generated once, outside
 * timing), a fixture signed outside timing with `created`
 * pinned 30 seconds ahead of the verifier's injected `now`,
 * and the measured tolerance of 120 seconds — wide enough
 * to accept that skew, so the measured steady state is the
 * accepting path.
 */
const CLOCK_SKEW_NOW = 1_700_000_000;
const CLOCK_SKEW_CREATED = CLOCK_SKEW_NOW + 30;
const CLOCK_SKEW_TOLERANCE_SEC = 120;
const CLOCK_SKEW_NARROW_SEC = 10;
const CLOCK_SKEW_KID = "bench-clock-skew-key-1";

/**
 * `verifyRequest` with `clockSkewToleranceSec` steady
 * state: the future-`created` tolerance form a receiver
 * uses to accept signatures from a signer whose clock runs
 * ahead — every measured call runs the
 * `created > now + skew` future check with a caller-pinned
 * tolerance the plain verify rows above never pay, because
 * they rely on the 60-second default against fixtures that
 * are not dated in the future. One measured op verifies
 * the one pinned future-dated fixture with
 * `clockSkewToleranceSec: 120` and re-pins that the result
 * is ok. Outside timing, the rejecting, boundary and
 * default halves are pinned once: the same fixture under
 * a 10-second tolerance returns exactly
 * `{ ok: false, code: "CREATED_IN_FUTURE" }` with the
 * pinned reason, at exactly the boundary
 * (`clockSkewToleranceSec` equal to the 30-second skew,
 * so `created === now + skew`) the same fixture still
 * verifies because the comparison is strict `>`, and with
 * no option passed the same fixture verifies because the
 * 60-second default covers the 30-second skew. Zero
 * network, zero randomness in the measured assertions, no
 * wall clock (every verify instant is injected).
 */
function benchmarkVerifyClockSkewTolerance(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: CLOCK_SKEW_KID,
    alg: "ed25519",
    key: privateKey,
    created: CLOCK_SKEW_CREATED,
  });
  const verifyOpts = {
    key: publicKey,
    now: CLOCK_SKEW_NOW,
    clockSkewToleranceSec: CLOCK_SKEW_TOLERANCE_SEC,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok)
      throw new Error(
        `benchmark self-check failed: verifyRequest with clockSkewToleranceSec (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the future-dated fixture verifies
  // under the wide tolerance.
  assertAccepted("outside timing");

  // Outside timing: under a narrow 10-second tolerance the
  // same fixture is rejected as created in the future,
  // with the pinned code and reason.
  const future = verifyRequest(signed, {
    key: publicKey,
    now: CLOCK_SKEW_NOW,
    clockSkewToleranceSec: CLOCK_SKEW_NARROW_SEC,
  });
  if (
    future.ok ||
    future.code !== "CREATED_IN_FUTURE" ||
    future.reason !== "signature created in the future (clock skew)"
  )
    throw new Error(
      `benchmark self-check failed: narrow-tolerance result ${JSON.stringify(future)} ` +
        `(expected CREATED_IN_FUTURE)`,
    );

  // Outside timing: exactly at the boundary
  // (`created === now + skew`) the same fixture still
  // verifies — the future check is a strict `>`.
  const boundary = verifyRequest(signed, {
    key: publicKey,
    now: CLOCK_SKEW_NOW,
    clockSkewToleranceSec: CLOCK_SKEW_CREATED - CLOCK_SKEW_NOW,
  });
  if (!boundary.ok)
    throw new Error(
      `benchmark self-check failed: boundary result ${JSON.stringify(boundary)}`,
    );

  // Outside timing: with no option passed the same fixture
  // verifies — the 60-second default covers the 30-second
  // skew, so the default behaviour is unchanged.
  const defaulted = verifyRequest(signed, {
    key: publicKey,
    now: CLOCK_SKEW_NOW,
  });
  if (!defaulted.ok)
    throw new Error(
      `benchmark self-check failed: default-skew result ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` expiredToleranceSec
 * benchmark: one ed25519 key pair (generated once, outside
 * timing), a fixture signed outside timing with `created`
 * pinned one hour before and `expires` pinned 30 seconds
 * before the verifier's injected `now`, and the measured
 * grace of 120 seconds — wide enough to accept that
 * expiry, so the measured steady state is the accepting
 * path.
 */
const EXPIRED_TOLERANCE_NOW = 1_700_000_000;
const EXPIRED_TOLERANCE_CREATED = EXPIRED_TOLERANCE_NOW - 3_600;
const EXPIRED_TOLERANCE_EXPIRES = EXPIRED_TOLERANCE_NOW - 30;
const EXPIRED_TOLERANCE_GRACE_SEC = 120;
const EXPIRED_TOLERANCE_NARROW_SEC = 10;
const EXPIRED_TOLERANCE_KID = "bench-expired-tolerance-key-1";
const EXPIRED_TOLERANCE_COVERED_COMPONENTS: string[] = [
  "@method",
  "@authority",
  "@path",
];
const BORN_EXPIRED_CREATED = EXPIRED_TOLERANCE_NOW + 100;
const BORN_EXPIRED_EXPIRES = EXPIRED_TOLERANCE_NOW;

/**
 * `verifyRequest` with `expiredToleranceSec` steady
 * state: the expiry-grace form a receiver uses to accept
 * a signature that expired moments ago (clock drift,
 * in-flight requests) — every measured call runs the
 * `now > expires + tolerance` expiry check with a
 * caller-pinned grace the plain verify rows above never
 * pay, because they rely on the default zero grace
 * against fixtures that have not expired. One measured
 * op verifies the one pinned expired fixture with
 * `expiredToleranceSec: 120` and re-pins that the result
 * is ok. Outside timing, the rejecting, boundary,
 * default and born-expired halves are pinned once: the
 * same fixture under a 10-second grace returns exactly
 * `{ ok: false, code: "EXPIRED" }` with the pinned
 * reason, at exactly the boundary
 * (`now === expires + tolerance`) the same fixture still
 * verifies because the comparison is strict `>`, with
 * no option passed the same fixture is rejected because
 * the default grace is zero, and a hand-built signature
 * whose `expires` precedes its `created` returns
 * exactly `INVALID_TIME_WINDOW` with the pinned reason
 * even inside the wide grace — the grace can extend a
 * lifetime, it cannot resurrect a signature that was
 * expired at birth. Zero network, zero randomness in
 * the measured assertions, no wall clock (every verify
 * instant is injected).
 */
function benchmarkVerifyExpiredTolerance(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: EXPIRED_TOLERANCE_KID,
    alg: "ed25519",
    key: privateKey,
    created: EXPIRED_TOLERANCE_CREATED,
    expires: EXPIRED_TOLERANCE_EXPIRES,
  });
  const verifyOpts = {
    key: publicKey,
    now: EXPIRED_TOLERANCE_NOW,
    expiredToleranceSec: EXPIRED_TOLERANCE_GRACE_SEC,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok)
      throw new Error(
        `benchmark self-check failed: verifyRequest with expiredToleranceSec (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the expired fixture verifies under
  // the wide grace.
  assertAccepted("outside timing");

  // Outside timing: under a narrow 10-second grace the
  // same fixture is rejected as expired, with the pinned
  // code and reason.
  const expired = verifyRequest(signed, {
    key: publicKey,
    now: EXPIRED_TOLERANCE_NOW,
    expiredToleranceSec: EXPIRED_TOLERANCE_NARROW_SEC,
  });
  if (
    expired.ok ||
    expired.code !== "EXPIRED" ||
    expired.reason !== "signature expired"
  )
    throw new Error(
      `benchmark self-check failed: narrow-grace result ${JSON.stringify(expired)} ` +
        `(expected EXPIRED)`,
    );

  // Outside timing: exactly at the boundary
  // (`now === expires + tolerance`) the same fixture
  // still verifies — the expiry check is a strict `>`.
  const boundary = verifyRequest(signed, {
    key: publicKey,
    now: EXPIRED_TOLERANCE_EXPIRES + EXPIRED_TOLERANCE_GRACE_SEC,
    expiredToleranceSec: EXPIRED_TOLERANCE_GRACE_SEC,
  });
  if (!boundary.ok)
    throw new Error(
      `benchmark self-check failed: boundary result ${JSON.stringify(boundary)}`,
    );

  // Outside timing: with no option passed the same
  // fixture is rejected — the default grace is zero, so
  // the default behaviour is unchanged.
  const defaulted = verifyRequest(signed, {
    key: publicKey,
    now: EXPIRED_TOLERANCE_NOW,
  });
  if (defaulted.ok || defaulted.code !== "EXPIRED")
    throw new Error(
      `benchmark self-check failed: default-grace result ${JSON.stringify(defaulted)}`,
    );

  // Outside timing: a hand-built signature whose
  // `expires` precedes its `created` is rejected with
  // INVALID_TIME_WINDOW even inside the wide grace.
  // `signRequest` refuses to mint such a signature, so
  // it is built by hand from the public signature-base
  // primitives, the shape a foreign signer would send.
  const bornReq: RequestLike = {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: {},
  };
  const bornParams: SignatureParams = {
    keyid: EXPIRED_TOLERANCE_KID,
    alg: "ed25519",
    created: BORN_EXPIRED_CREATED,
    expires: BORN_EXPIRED_EXPIRES,
  };
  const bornBase = buildSignatureBase(
    EXPIRED_TOLERANCE_COVERED_COMPONENTS,
    bornReq,
    bornParams,
  );
  const bornSig = edSign(null, Buffer.from(bornBase, "utf8"), privateKey);
  const bornExpired: SignedHttpRequest = {
    method: bornReq.method,
    url: bornReq.url,
    headers: {
      "signature-input": signatureInputValue(
        "sig1",
        EXPIRED_TOLERANCE_COVERED_COMPONENTS,
        bornParams,
      ),
      signature: `sig1=:${bornSig.toString("base64")}:`,
    },
  };
  const born = verifyRequest(bornExpired, {
    key: publicKey,
    now: EXPIRED_TOLERANCE_NOW + 50,
    expiredToleranceSec: EXPIRED_TOLERANCE_GRACE_SEC,
  });
  if (
    born.ok ||
    born.code !== "INVALID_TIME_WINDOW" ||
    born.reason !==
      `signature expires (${BORN_EXPIRED_EXPIRES}) is earlier than its created (${BORN_EXPIRED_CREATED}): the signature was already expired at birth`
  )
    throw new Error(
      `benchmark self-check failed: born-expired result ${JSON.stringify(born)} ` +
        `(expected INVALID_TIME_WINDOW)`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` expectedKeyId
 * benchmark: one ed25519 key pair (generated once, outside
 * timing), a fixture signed outside timing with `created`
 * pinned under a pinned keyid, and the verifier's injected
 * `now` at the `created` instant.
 */
const EXPECTED_KEY_ID_CREATED = 1_700_000_000;
const EXPECTED_KEY_ID_KID = "bench-expected-key-id-key-1";
const EXPECTED_KEY_ID_WRONG = "bench-expected-key-id-key-2";
const EXPECTED_KEY_ID_COVERED_COMPONENTS: string[] = [
  "@method",
  "@authority",
  "@path",
];

/**
 * `verifyRequest` with `expectedKeyId` steady state: the
 * key-id binding form a receiver uses to pin the expected
 * signer key (key-confusion defense) — every measured call
 * runs the post-cryptographic keyid comparison the plain
 * verify rows above never pay, because they pass no pin.
 * One measured op verifies the one pinned fixture with a
 * matching `expectedKeyId` and re-pins that the result is
 * ok and its returned `keyId` equals the pinned value.
 * Outside timing, the rejecting and default halves are
 * pinned once: a mismatched pin returns exactly
 * `{ ok: false, code: "KEYID_MISMATCH" }` with the pinned
 * reason, a hand-built signature carrying no `keyid`
 * (built with `buildSignatureBase` + `signatureInputValue`
 * + a raw ed25519 sign, the shape
 * `test/keyidBinding.test.ts` uses) returns the same code
 * with the `got no keyid` reason shape, and that same
 * no-keyid signature still verifies with the option unset,
 * because the pin is opt-in. Zero network, zero randomness
 * in the measured assertions, no wall clock (every verify
 * instant is injected).
 */
function benchmarkVerifyExpectedKeyId(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: EXPECTED_KEY_ID_KID,
    alg: "ed25519",
    key: privateKey,
    created: EXPECTED_KEY_ID_CREATED,
  });
  const verifyOpts = {
    key: publicKey,
    now: EXPECTED_KEY_ID_CREATED,
    expectedKeyId: EXPECTED_KEY_ID_KID,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok || r.keyId !== EXPECTED_KEY_ID_KID)
      throw new Error(
        `benchmark self-check failed: verifyRequest with expectedKeyId (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the pinned fixture verifies under the
  // matching pin.
  assertAccepted("outside timing");

  // Outside timing: a mismatched pin is rejected with the
  // pinned code and reason.
  const mismatched = verifyRequest(signed, {
    key: publicKey,
    now: EXPECTED_KEY_ID_CREATED,
    expectedKeyId: EXPECTED_KEY_ID_WRONG,
  });
  if (
    mismatched.ok ||
    mismatched.code !== "KEYID_MISMATCH" ||
    mismatched.reason !==
      `keyid mismatch: expected "${EXPECTED_KEY_ID_WRONG}", got "${EXPECTED_KEY_ID_KID}"` ||
    mismatched.keyId !== EXPECTED_KEY_ID_KID
  )
    throw new Error(
      `benchmark self-check failed: mismatched-pin result ${JSON.stringify(mismatched)} ` +
        `(expected KEYID_MISMATCH)`,
    );

  // Outside timing: a hand-built signature with no
  // `keyid` is rejected with the pinned code and the
  // `got no keyid` reason shape.
  const noKeyIdParams: SignatureParams = {
    alg: "ed25519",
    created: EXPECTED_KEY_ID_CREATED,
  };
  const noKeyIdRequest: RequestLike = {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: {},
  };
  const noKeyIdBase = buildSignatureBase(
    EXPECTED_KEY_ID_COVERED_COMPONENTS,
    noKeyIdRequest,
    noKeyIdParams,
  );
  const noKeyIdSig = edSign(
    null,
    Buffer.from(noKeyIdBase, "utf8"),
    privateKey,
  );
  const noKeyIdSigned: SignedHttpRequest = {
    method: noKeyIdRequest.method,
    url: noKeyIdRequest.url,
    headers: {
      "signature-input": signatureInputValue(
        "sig1",
        EXPECTED_KEY_ID_COVERED_COMPONENTS,
        noKeyIdParams,
      ),
      signature: `sig1=:${noKeyIdSig.toString("base64")}:`,
    },
  };
  const noKeyId = verifyRequest(noKeyIdSigned, {
    key: publicKey,
    now: EXPECTED_KEY_ID_CREATED,
    expectedKeyId: EXPECTED_KEY_ID_KID,
  });
  if (
    noKeyId.ok ||
    noKeyId.code !== "KEYID_MISMATCH" ||
    noKeyId.reason !==
      `keyid mismatch: expected "${EXPECTED_KEY_ID_KID}", got no keyid` ||
    noKeyId.keyId !== undefined
  )
    throw new Error(
      `benchmark self-check failed: no-keyid result ${JSON.stringify(noKeyId)} ` +
        `(expected KEYID_MISMATCH)`,
    );

  // Outside timing: without the option the same
  // no-keyid signature verifies — the pin is opt-in and
  // the default behaviour is unchanged.
  const defaulted = verifyRequest(noKeyIdSigned, {
    key: publicKey,
    now: EXPECTED_KEY_ID_CREATED,
  });
  if (!defaulted.ok)
    throw new Error(
      `benchmark self-check failed: no-keyid default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels` expectedKeyIds
 * benchmark: two ed25519 key pairs (generated once,
 * outside timing), a dual-label fixture signed outside
 * timing with `created` pinned under two pinned keyids
 * (merchant / gateway, the canonical multi-party labels),
 * and the verifier's injected `now` at the `created`
 * instant.
 */
const EXPECTED_KEY_IDS_CREATED = 1_700_000_000;
const EXPECTED_KEY_IDS_MERCHANT_KID =
  "bench-expected-key-ids-merchant-1";
const EXPECTED_KEY_IDS_GATEWAY_KID =
  "bench-expected-key-ids-gateway-7";
const EXPECTED_KEY_IDS_GATEWAY_WRONG =
  "bench-expected-key-ids-gateway-other";

/**
 * `verifyAllLabels` with `expectedKeyIds` steady state:
 * the per-label key-id binding form a multi-party
 * receiver uses to pin each signer's key independently
 * (key-confusion defense when the merchant and the
 * gateway use different key ids) — every measured call
 * runs the per-label pin resolution and the
 * post-cryptographic keyid comparison for both labels,
 * which the plain `verifyAllLabels` row above never
 * pays, because it passes no pins. One measured op
 * verifies the dual-label fixture with a fully matching
 * `expectedKeyIds` map and re-pins that both results
 * are ok, in wire order, and that each returned
 * `keyId` equals its label's pinned value. Outside
 * timing, the rejecting and fallback halves are pinned
 * once: one label pinned wrong returns exactly
 * `{ ok: false, code: "KEYID_MISMATCH" }` with the
 * pinned reason while the other label still verifies,
 * a label missing from the map falls back to the
 * global `expectedKeyId` (matching fallback verifies
 * both labels; an empty map makes the gateway label
 * fail against the merchant global pin with the
 * pinned code and reason), and an empty-string map
 * value throws the pinned configuration error. Zero
 * network, zero randomness in the measured assertions,
 * no wall clock (every verify instant is injected).
 */
function benchmarkVerifyAllExpectedKeyIds(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantSigned = signRequest(fixture, {
    keyId: EXPECTED_KEY_IDS_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: EXPECTED_KEY_IDS_CREATED,
  });
  const dual = addSignature(merchantSigned, {
    keyId: EXPECTED_KEY_IDS_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: EXPECTED_KEY_IDS_CREATED,
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: EXPECTED_KEY_IDS_CREATED,
    expectedKeyIds: {
      merchant: EXPECTED_KEY_IDS_MERCHANT_KID,
      gateway: EXPECTED_KEY_IDS_GATEWAY_KID,
    },
  };
  const assertAccepted = (where: string): void => {
    const results = verifyAllLabels(dual, verifyOpts);
    if (
      results.length !== 2 ||
      results[0]?.label !== "merchant" ||
      !results[0]?.ok ||
      results[0]?.keyId !== EXPECTED_KEY_IDS_MERCHANT_KID ||
      results[1]?.label !== "gateway" ||
      !results[1]?.ok ||
      results[1]?.keyId !== EXPECTED_KEY_IDS_GATEWAY_KID
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with expectedKeyIds (${where}) gave ${JSON.stringify(results)}`,
      );
  };

  // Outside timing: the pinned fixture verifies under
  // the fully matching per-label pins.
  assertAccepted("outside timing");

  // Outside timing: a wrong pin on the gateway label
  // rejects only that label with the pinned code and
  // reason; the merchant label still verifies.
  const mismatched = verifyAllLabels(dual, {
    keys,
    now: EXPECTED_KEY_IDS_CREATED,
    expectedKeyIds: {
      merchant: EXPECTED_KEY_IDS_MERCHANT_KID,
      gateway: EXPECTED_KEY_IDS_GATEWAY_WRONG,
    },
  });
  if (
    mismatched.length !== 2 ||
    mismatched[0]?.label !== "merchant" ||
    !mismatched[0]?.ok ||
    mismatched[1]?.label !== "gateway" ||
    mismatched[1]?.ok ||
    mismatched[1]?.code !== "KEYID_MISMATCH" ||
    mismatched[1]?.reason !==
      `keyid mismatch: expected "${EXPECTED_KEY_IDS_GATEWAY_WRONG}", got "${EXPECTED_KEY_IDS_GATEWAY_KID}"` ||
    mismatched[1]?.keyId !== EXPECTED_KEY_IDS_GATEWAY_KID
  )
    throw new Error(
      `benchmark self-check failed: mismatched-pin result ${JSON.stringify(mismatched)} ` +
        `(expected KEYID_MISMATCH on gateway only)`,
    );

  // Outside timing: a label missing from the map falls
  // back to the global `expectedKeyId` — here the
  // merchant label is unpinned per label and the
  // global pin matches it, so both labels verify.
  const fallbackOk = verifyAllLabels(dual, {
    keys,
    now: EXPECTED_KEY_IDS_CREATED,
    expectedKeyId: EXPECTED_KEY_IDS_MERCHANT_KID,
    expectedKeyIds: { gateway: EXPECTED_KEY_IDS_GATEWAY_KID },
  });
  if (
    fallbackOk.length !== 2 ||
    fallbackOk.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: global-fallback result ${JSON.stringify(fallbackOk)}`,
    );

  // Outside timing: with an empty map the same global
  // pin applies to every label, so the gateway label
  // fails it with the pinned code and reason while the
  // merchant label still verifies.
  const fallbackMismatch = verifyAllLabels(dual, {
    keys,
    now: EXPECTED_KEY_IDS_CREATED,
    expectedKeyId: EXPECTED_KEY_IDS_MERCHANT_KID,
    expectedKeyIds: {},
  });
  if (
    fallbackMismatch.length !== 2 ||
    !fallbackMismatch[0]?.ok ||
    fallbackMismatch[1]?.ok ||
    fallbackMismatch[1]?.code !== "KEYID_MISMATCH" ||
    fallbackMismatch[1]?.reason !==
      `keyid mismatch: expected "${EXPECTED_KEY_IDS_MERCHANT_KID}", got "${EXPECTED_KEY_IDS_GATEWAY_KID}"` ||
    fallbackMismatch[1]?.keyId !== EXPECTED_KEY_IDS_GATEWAY_KID
  )
    throw new Error(
      `benchmark self-check failed: global-fallback mismatch result ${JSON.stringify(fallbackMismatch)} ` +
        `(expected KEYID_MISMATCH on gateway only)`,
    );

  // Outside timing: an empty-string map value is a
  // caller configuration error with the pinned full
  // message, thrown before any verification runs.
  let configError: unknown;
  try {
    verifyAllLabels(dual, {
      keys,
      now: EXPECTED_KEY_IDS_CREATED,
      expectedKeyIds: { merchant: "" },
    });
  } catch (e) {
    configError = e;
  }
  if (
    !(configError instanceof Error) ||
    configError.message !==
      'verifyAllLabels: `expectedKeyIds["merchant"]` must be a non-empty string, got ""'
  )
    throw new Error(
      `benchmark self-check failed: empty-string pin gave ${String(configError)} ` +
        `(expected the pinned configuration error)`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels` keyResolvers
 * benchmark: two ed25519 key pairs (generated once,
 * outside timing) held in two separate pinned Map
 * keystores, a dual-label fixture signed outside
 * timing with `created` pinned under two pinned keyids
 * (merchant / gateway, each belonging to its own
 * resolver), and the verifier's injected `now` at the
 * `created` instant.
 */
const KEY_RESOLVERS_ALL_CREATED = 1_700_000_000;
const KEY_RESOLVERS_ALL_MERCHANT_KID =
  "bench-key-resolvers-merchant-1";
const KEY_RESOLVERS_ALL_GATEWAY_KID =
  "bench-key-resolvers-gateway-7";

/**
 * `verifyAllLabels` with `keyResolvers` steady state:
 * the per-label key-resolution form a multi-party
 * receiver uses when the merchant's and the gateway's
 * keyids live in separate keystores — every measured
 * call runs the per-label resolver lookup for both
 * labels, which the plain `verifyAllLabels` row above
 * never pays, because it passes static keys, and which
 * the single-label `verifyRequest keyResolver` row
 * pays for only one label. One measured op verifies
 * the dual-label fixture with a fully resolving
 * `keyResolvers` map and re-pins that both results
 * are ok, in wire order, and that each returned
 * `keyId` equals its label's pinned value. Outside
 * timing, the fail-closed, fallback and configuration
 * halves are pinned once: one label's resolver
 * returning `undefined` gives that label exactly
 * `{ ok: false, code: "KEY_RESOLUTION_FAILED" }`
 * with the pinned reason while the other label still
 * verifies, a label missing from the map falls back
 * to the global `keyResolver`, a non-function map
 * value throws the pinned configuration error, and
 * `keyResolvers` combined with `keys` throws the
 * pinned mutual-exclusion configuration error. Zero
 * network, zero randomness in the measured assertions,
 * no wall clock (every verify instant is injected).
 */
function benchmarkVerifyAllKeyResolvers(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantSigned = signRequest(fixture, {
    keyId: KEY_RESOLVERS_ALL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: KEY_RESOLVERS_ALL_CREATED,
  });
  const dual = addSignature(merchantSigned, {
    keyId: KEY_RESOLVERS_ALL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: KEY_RESOLVERS_ALL_CREATED,
  });
  const merchantStore = new Map<string, KeyObject>([
    [KEY_RESOLVERS_ALL_MERCHANT_KID, merchantPublic],
  ]);
  const gatewayStore = new Map<string, KeyObject>([
    [KEY_RESOLVERS_ALL_GATEWAY_KID, gatewayPublic],
  ]);
  const merchantResolver = (id: string) => merchantStore.get(id);
  const gatewayResolver = (id: string) => gatewayStore.get(id);
  const verifyOpts = {
    now: KEY_RESOLVERS_ALL_CREATED,
    keyResolvers: {
      merchant: merchantResolver,
      gateway: gatewayResolver,
    },
  };
  const assertAccepted = (where: string): void => {
    const results = verifyAllLabels(dual, verifyOpts);
    if (
      results.length !== 2 ||
      results[0]?.label !== "merchant" ||
      !results[0]?.ok ||
      results[0]?.keyId !== KEY_RESOLVERS_ALL_MERCHANT_KID ||
      results[1]?.label !== "gateway" ||
      !results[1]?.ok ||
      results[1]?.keyId !== KEY_RESOLVERS_ALL_GATEWAY_KID
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with keyResolvers (${where}) gave ${JSON.stringify(results)}`,
      );
  };

  // Outside timing: the pinned fixture verifies through
  // its two per-label resolvers.
  assertAccepted("outside timing");

  // Outside timing: the gateway resolver returning
  // `undefined` (its kid rotated out of that keystore)
  // fails only the gateway label closed, with the
  // pinned code and reason; the merchant label still
  // verifies through its own resolver.
  const unresolved = verifyAllLabels(dual, {
    now: KEY_RESOLVERS_ALL_CREATED,
    keyResolvers: {
      merchant: merchantResolver,
      gateway: () => undefined,
    },
  });
  if (
    unresolved.length !== 2 ||
    unresolved[0]?.label !== "merchant" ||
    !unresolved[0]?.ok ||
    unresolved[1]?.label !== "gateway" ||
    unresolved[1]?.ok ||
    unresolved[1]?.code !== "KEY_RESOLUTION_FAILED" ||
    unresolved[1]?.reason !==
      `keyid "${KEY_RESOLVERS_ALL_GATEWAY_KID}" could not be resolved to a key` ||
    unresolved[1]?.keyId !== KEY_RESOLVERS_ALL_GATEWAY_KID
  )
    throw new Error(
      `benchmark self-check failed: unresolved-resolver result ${JSON.stringify(unresolved)} ` +
        `(expected KEY_RESOLUTION_FAILED on gateway only)`,
    );

  // Outside timing: a label missing from the map falls
  // back to the global `keyResolver` — here the gateway
  // label is unmapped and the global resolver holds
  // only the gateway key, so both labels verify (the
  // merchant through its per-label resolver, the
  // gateway through the fallback).
  const globalStore = new Map<string, KeyObject>([
    [KEY_RESOLVERS_ALL_GATEWAY_KID, gatewayPublic],
  ]);
  const fallback = verifyAllLabels(dual, {
    now: KEY_RESOLVERS_ALL_CREATED,
    keyResolver: (id: string) => globalStore.get(id),
    keyResolvers: { merchant: merchantResolver },
  });
  if (
    fallback.length !== 2 ||
    fallback.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: global-fallback result ${JSON.stringify(fallback)}`,
    );

  // Outside timing: a non-function map value is a
  // caller configuration error with the pinned full
  // message, thrown before any verification runs.
  let configError: unknown;
  try {
    verifyAllLabels(dual, {
      now: KEY_RESOLVERS_ALL_CREATED,
      keyResolvers: {
        merchant: "not-a-function" as never,
      },
    });
  } catch (e) {
    configError = e;
  }
  if (
    !(configError instanceof Error) ||
    configError.message !==
      'verifyAllLabels: `keyResolvers["merchant"]` must be a function, got string'
  )
    throw new Error(
      `benchmark self-check failed: non-function resolver gave ${String(configError)} ` +
        `(expected the pinned configuration error)`,
    );

  // Outside timing: `keyResolvers` combined with
  // `keys` is a caller configuration error with the
  // pinned mutual-exclusion message.
  let conflictError: unknown;
  try {
    verifyAllLabels(dual, {
      now: KEY_RESOLVERS_ALL_CREATED,
      keys: { merchant: merchantPublic, gateway: gatewayPublic },
      keyResolvers: {
        merchant: merchantResolver,
        gateway: gatewayResolver,
      },
    });
  } catch (e) {
    conflictError = e;
  }
  if (
    !(conflictError instanceof Error) ||
    conflictError.message !==
      "verifyAllLabels: `keys`/`key` is mutually exclusive with `keyResolver`/`keyResolvers` — pass one or the other"
  )
    throw new Error(
      `benchmark self-check failed: keys+keyResolvers conflict gave ${String(conflictError)} ` +
        `(expected the pinned mutual-exclusion error)`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels` x `JwksKeyStore`
 * benchmark: the bench variant of the #724 test
 * combination. Two ed25519 key pairs (generated once,
 * outside timing), a dual-label fixture signed outside
 * timing with `created` pinned under two pinned keyids
 * (merchant / gateway), and each party's public key
 * held in its own offline-restored `JwksKeyStore`
 * (snapshot restore, fetch implementation throws if
 * ever called, zero network). The verifier's injected
 * `now` is at the `created` instant.
 */
const JWKS_ALL_CREATED = 1_700_000_000;
const JWKS_ALL_MERCHANT_KID = "bench-jwks-all-merchant-1";
const JWKS_ALL_GATEWAY_KID = "bench-jwks-all-gateway-1";
const JWKS_ALL_MERCHANT_ROTATED_KID = "bench-jwks-all-merchant-2";
const JWKS_ALL_MERCHANT_URL =
  "https://merchant.example.com/.well-known/jwks.json";
const JWKS_ALL_GATEWAY_URL =
  "https://gateway.example.com/.well-known/jwks.json";
const JWKS_ALL_ROTATED_REASON =
  `keyid "${JWKS_ALL_MERCHANT_KID}" could not be resolved to a key`;

/**
 * `verifyAllLabels` with per-label `JwksKeyStore`
 * resolvers steady state: the two-store form a gateway
 * verifier uses when the merchant's and the gateway's
 * keys rotate on separate JWKS endpoints — every
 * measured call runs the per-label store lookup for
 * both labels, which the plain `verifyAllLabels` row
 * above never pays, because it passes static keys,
 * and which the `verifyAllLabels keyResolvers` row
 * pays only against in-memory Maps, never against
 * store snapshots. One measured op verifies three
 * dual-label fixtures: the fresh dual (both labels
 * ok, each returned `keyId` equal to its pinned
 * value); the rotated dual, verified against a
 * merchant store whose snapshot holds only the
 * rotated kid (the merchant label exactly
 * `KEY_RESOLUTION_FAILED` with the pinned reason
 * while the gateway label still verifies, proving a
 * retired kid fails closed rather than falling back
 * to the new key); and the stale dual, verified
 * against a gateway store past its 300s TTL
 * (clock pinned 1000s past the snapshot fetch time,
 * `isStale()` re-pinned true on every pass) that
 * still resolves (both labels ok, proving stale
 * snapshots keep serving). Outside timing, the
 * cross-kid isolation half is pinned once: neither
 * store resolves the other party's kid. Zero network
 * (every store's fetch throws if called), zero
 * randomness in the measured assertions, no wall
 * clock (every verify instant and every store clock
 * is injected).
 */
function benchmarkVerifyAllJwksKeyStores(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const { publicKey: rotatedPublic } = generateEd25519KeyPair();
  const merchantSigned = signRequest(fixture, {
    keyId: JWKS_ALL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: JWKS_ALL_CREATED,
  });
  const dual = addSignature(merchantSigned, {
    keyId: JWKS_ALL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: JWKS_ALL_CREATED,
  });
  const offlineFetch: JwksFetchImpl = async () => {
    throw new Error("benchmark must not fetch (offline store)");
  };
  const merchantStore = JwksKeyStore.restore(
    {
      v: 1 as const,
      fetchedAtSec: JWKS_ALL_CREATED,
      keys: [
        { ...exportPublicKeyJwk(merchantPublic), kid: JWKS_ALL_MERCHANT_KID },
      ],
    },
    JWKS_ALL_MERCHANT_URL,
    { fetchImpl: offlineFetch, ttlSec: 300, now: () => JWKS_ALL_CREATED },
  );
  const gatewayStore = JwksKeyStore.restore(
    {
      v: 1 as const,
      fetchedAtSec: JWKS_ALL_CREATED,
      keys: [
        { ...exportPublicKeyJwk(gatewayPublic), kid: JWKS_ALL_GATEWAY_KID },
      ],
    },
    JWKS_ALL_GATEWAY_URL,
    { fetchImpl: offlineFetch, ttlSec: 300, now: () => JWKS_ALL_CREATED },
  );
  const rotatedMerchantStore = JwksKeyStore.restore(
    {
      v: 1 as const,
      fetchedAtSec: JWKS_ALL_CREATED,
      keys: [
        {
          ...exportPublicKeyJwk(rotatedPublic),
          kid: JWKS_ALL_MERCHANT_ROTATED_KID,
        },
      ],
    },
    JWKS_ALL_MERCHANT_URL,
    { fetchImpl: offlineFetch, ttlSec: 300, now: () => JWKS_ALL_CREATED },
  );
  const staleGatewayStore = JwksKeyStore.restore(
    {
      v: 1 as const,
      fetchedAtSec: JWKS_ALL_CREATED,
      keys: [
        { ...exportPublicKeyJwk(gatewayPublic), kid: JWKS_ALL_GATEWAY_KID },
      ],
    },
    JWKS_ALL_GATEWAY_URL,
    {
      fetchImpl: offlineFetch,
      ttlSec: 300,
      now: () => JWKS_ALL_CREATED + 1000,
    },
  );
  const verifyOpts = {
    now: JWKS_ALL_CREATED,
    keyResolvers: {
      merchant: merchantStore.resolve,
      gateway: gatewayStore.resolve,
    },
  };
  const assertAll = (where: string): void => {
    const fresh = verifyAllLabels(dual, verifyOpts);
    if (
      fresh.length !== 2 ||
      fresh[0]?.label !== "merchant" ||
      !fresh[0]?.ok ||
      fresh[0]?.keyId !== JWKS_ALL_MERCHANT_KID ||
      fresh[1]?.label !== "gateway" ||
      !fresh[1]?.ok ||
      fresh[1]?.keyId !== JWKS_ALL_GATEWAY_KID
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels x JwksKeyStore (${where}, fresh dual) gave ${JSON.stringify(fresh)}`,
      );
    const rotated = verifyAllLabels(dual, {
      now: JWKS_ALL_CREATED,
      keyResolvers: {
        merchant: rotatedMerchantStore.resolve,
        gateway: gatewayStore.resolve,
      },
    });
    if (
      rotated.length !== 2 ||
      rotated[0]?.label !== "merchant" ||
      rotated[0]?.ok ||
      rotated[0]?.code !== "KEY_RESOLUTION_FAILED" ||
      rotated[0]?.reason !== JWKS_ALL_ROTATED_REASON ||
      rotated[0]?.keyId !== JWKS_ALL_MERCHANT_KID ||
      rotated[1]?.label !== "gateway" ||
      !rotated[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels x JwksKeyStore (${where}, rotated dual) gave ${JSON.stringify(rotated)}`,
      );
    if (!staleGatewayStore.isStale())
      throw new Error(
        `benchmark self-check failed: verifyAllLabels x JwksKeyStore (${where}, stale gateway store) reported fresh at CREATED + 1000s past a 300s TTL`,
      );
    const stale = verifyAllLabels(dual, {
      now: JWKS_ALL_CREATED,
      keyResolvers: {
        merchant: merchantStore.resolve,
        gateway: staleGatewayStore.resolve,
      },
    });
    if (
      stale.length !== 2 ||
      stale[0]?.label !== "merchant" ||
      !stale[0]?.ok ||
      stale[1]?.label !== "gateway" ||
      !stale[1]?.ok ||
      stale[1]?.keyId !== JWKS_ALL_GATEWAY_KID
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels x JwksKeyStore (${where}, stale dual) gave ${JSON.stringify(stale)}`,
      );
  };

  // Outside timing: all three fixtures self-check
  // under their per-label stores before any timing
  // starts, and neither store resolves the other
  // party's kid.
  assertAll("outside timing");
  if (
    merchantStore.resolve(JWKS_ALL_GATEWAY_KID) !== undefined ||
    gatewayStore.resolve(JWKS_ALL_MERCHANT_KID) !== undefined
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabels x JwksKeyStore cross-kid isolation broken`,
    );

  return measure(() => {
    assertAll("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels` x `;key` x
 * `JwksKeyStore` benchmark: the bench variant of the
 * #817 test combination. Two ed25519 key pairs
 * (generated once, outside timing), a dual-label
 * dictionary fixture signed outside timing with
 * `created` pinned under two pinned keyids (merchant /
 * gateway), each label covering its own dictionary
 * member — merchant `x-dict;key="b"`, gateway
 * `x-dict;key="c"` (per-label selection, as #817
 * records: identical selection on both labels could
 * never fail on only one label) — and each party's
 * public key held in its own offline-restored
 * `JwksKeyStore` (snapshot restore, fetch
 * implementation throws if ever called, zero
 * network). The verifier's injected `now` is 60
 * seconds past `created`, as in #817, inside no
 * freshness cap.
 */
const JWKS_KEY_CREATED = 1_700_000_000;
const JWKS_KEY_NOW = JWKS_KEY_CREATED + 60;
const JWKS_KEY_MERCHANT_KID = "bench-jwks-key-merchant-1";
const JWKS_KEY_GATEWAY_KID = "bench-jwks-key-gateway-1";
const JWKS_KEY_MERCHANT_ROTATED_KID = "bench-jwks-key-merchant-2";
const JWKS_KEY_MERCHANT_URL =
  "https://merchant.example.com/.well-known/jwks.json";
const JWKS_KEY_GATEWAY_URL =
  "https://gateway.example.com/.well-known/jwks.json";
const JWKS_KEY_DICT = "a=1, b=2;x=1;y=2, c=(a b c), d";
const JWKS_KEY_ROTATED_REASON =
  `keyid "${JWKS_KEY_MERCHANT_KID}" could not be resolved to a key`;

/**
 * `verifyAllLabels` with per-label `JwksKeyStore`
 * resolvers plus per-label `;key` member coverage
 * steady state: the form a gateway verifier uses when
 * merchant and gateway each sign their own member of
 * one shared dictionary header and rotate on separate
 * JWKS endpoints — every measured call runs the
 * per-label store lookup, the per-label member
 * extraction, and the per-label crypto check for both
 * labels, which the `verifyAllLabels JwksKeyStore` row
 * above never pays (its fixture covers no `;key`
 * member) and which the single-label `;key` rows pay
 * only for one label against a static key, never
 * through a store. One measured op verifies the
 * fresh dual and re-pins that both results are ok, in
 * wire order, that each returned `keyId` equals its
 * label's pinned value, and that each label's covered
 * list includes its own `;key` member. Outside
 * timing, the two isolation dimensions are pinned
 * once, exactly as #817 pins them: tampering the
 * merchant's selected member (b) fails only the
 * merchant label with `SIGNATURE_MISMATCH` while the
 * gateway label still verifies (and symmetrically for
 * the gateway's member c), editing only unselected
 * members (a, d) still verifies both labels, and a
 * merchant store whose snapshot holds only the
 * rotated kid fails only the merchant label exactly
 * `KEY_RESOLUTION_FAILED` with the pinned reason
 * while the gateway label still verifies, proving a
 * retired kid fails closed rather than falling back
 * to the new key. Zero network, zero randomness in
 * the measured assertions, no wall clock (every
 * verify instant and every store clock is injected).
 */
function benchmarkVerifyAllJwksKeyComponents(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const { publicKey: rotatedPublic } = generateEd25519KeyPair();
  const dictFixture = {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: {
      "content-type": "application/json",
      "x-dict": JWKS_KEY_DICT,
    },
    body: '{"amount":100}',
  };
  const merchantSigned = signRequest(dictFixture, {
    keyId: JWKS_KEY_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: JWKS_KEY_CREATED,
    coveredComponents: ["@method", 'x-dict;key="b"'],
  });
  const dual = addSignature(merchantSigned, {
    keyId: JWKS_KEY_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: JWKS_KEY_CREATED,
    coveredComponents: ["@method", 'x-dict;key="c"'],
  });
  const offlineFetch: JwksFetchImpl = async () => {
    throw new Error("benchmark must not fetch (offline store)");
  };
  const merchantStore = JwksKeyStore.restore(
    {
      v: 1 as const,
      fetchedAtSec: JWKS_KEY_CREATED,
      keys: [
        { ...exportPublicKeyJwk(merchantPublic), kid: JWKS_KEY_MERCHANT_KID },
      ],
    },
    JWKS_KEY_MERCHANT_URL,
    { fetchImpl: offlineFetch, ttlSec: 300, now: () => JWKS_KEY_CREATED },
  );
  const gatewayStore = JwksKeyStore.restore(
    {
      v: 1 as const,
      fetchedAtSec: JWKS_KEY_CREATED,
      keys: [
        { ...exportPublicKeyJwk(gatewayPublic), kid: JWKS_KEY_GATEWAY_KID },
      ],
    },
    JWKS_KEY_GATEWAY_URL,
    { fetchImpl: offlineFetch, ttlSec: 300, now: () => JWKS_KEY_CREATED },
  );
  const rotatedMerchantStore = JwksKeyStore.restore(
    {
      v: 1 as const,
      fetchedAtSec: JWKS_KEY_CREATED,
      keys: [
        {
          ...exportPublicKeyJwk(rotatedPublic),
          kid: JWKS_KEY_MERCHANT_ROTATED_KID,
        },
      ],
    },
    JWKS_KEY_MERCHANT_URL,
    { fetchImpl: offlineFetch, ttlSec: 300, now: () => JWKS_KEY_CREATED },
  );
  const verifyOpts = {
    now: JWKS_KEY_NOW,
    keyResolvers: {
      merchant: merchantStore.resolve,
      gateway: gatewayStore.resolve,
    },
  };
  const assertDual = (where: string): void => {
    const results = verifyAllLabels(dual, verifyOpts);
    if (
      results.length !== 2 ||
      results[0]?.label !== "merchant" ||
      !results[0]?.ok ||
      results[0]?.keyId !== JWKS_KEY_MERCHANT_KID ||
      !results[0]?.coveredComponents?.includes('x-dict;key="b"') ||
      results[1]?.label !== "gateway" ||
      !results[1]?.ok ||
      results[1]?.keyId !== JWKS_KEY_GATEWAY_KID ||
      !results[1]?.coveredComponents?.includes('x-dict;key="c"')
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels x ;key x JwksKeyStore (${where}, fresh dual) gave ${JSON.stringify(results)}`,
      );
  };
  const withDict = (value: string) => ({
    ...dual,
    headers: { ...dual.headers, "x-dict": value },
  });

  // Outside timing: the fresh dual self-checks under
  // its per-label stores before any timing starts,
  // and neither store resolves the other party's kid.
  assertDual("outside timing");
  if (
    merchantStore.resolve(JWKS_KEY_GATEWAY_KID) !== undefined ||
    gatewayStore.resolve(JWKS_KEY_MERCHANT_KID) !== undefined
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabels x ;key x JwksKeyStore cross-kid isolation broken`,
    );
  const tamperedMerchant = verifyAllLabels(
    withDict("a=1, b=3;x=1;y=2, c=(a b c), d"),
    verifyOpts,
  );
  if (
    tamperedMerchant.length !== 2 ||
    tamperedMerchant[0]?.label !== "merchant" ||
    tamperedMerchant[0]?.ok ||
    tamperedMerchant[0]?.code !== "SIGNATURE_MISMATCH" ||
    tamperedMerchant[1]?.label !== "gateway" ||
    !tamperedMerchant[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabels x ;key x JwksKeyStore (outside timing, tampered merchant member) gave ${JSON.stringify(tamperedMerchant)}`,
    );
  const tamperedGateway = verifyAllLabels(
    withDict("a=1, b=2;x=1;y=2, c=(a b d), d"),
    verifyOpts,
  );
  if (
    tamperedGateway.length !== 2 ||
    tamperedGateway[0]?.label !== "merchant" ||
    !tamperedGateway[0]?.ok ||
    tamperedGateway[1]?.label !== "gateway" ||
    tamperedGateway[1]?.ok ||
    tamperedGateway[1]?.code !== "SIGNATURE_MISMATCH"
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabels x ;key x JwksKeyStore (outside timing, tampered gateway member) gave ${JSON.stringify(tamperedGateway)}`,
    );
  const editedUnselected = verifyAllLabels(
    withDict("a=99, b=2;x=1;y=2, c=(a b c), d=?0"),
    verifyOpts,
  );
  if (
    editedUnselected.length !== 2 ||
    !editedUnselected[0]?.ok ||
    !editedUnselected[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabels x ;key x JwksKeyStore (outside timing, edited unselected members) gave ${JSON.stringify(editedUnselected)}`,
    );
  const rotated = verifyAllLabels(dual, {
    now: JWKS_KEY_NOW,
    keyResolvers: {
      merchant: rotatedMerchantStore.resolve,
      gateway: gatewayStore.resolve,
    },
  });
  if (
    rotated.length !== 2 ||
    rotated[0]?.label !== "merchant" ||
    rotated[0]?.ok ||
    rotated[0]?.code !== "KEY_RESOLUTION_FAILED" ||
    rotated[0]?.reason !== JWKS_KEY_ROTATED_REASON ||
    rotated[0]?.keyId !== JWKS_KEY_MERCHANT_KID ||
    rotated[1]?.label !== "gateway" ||
    !rotated[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabels x ;key x JwksKeyStore (outside timing, rotated dual) gave ${JSON.stringify(rotated)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels` x content-digest
 * benchmark: the bench variant of the #730 test
 * combination. Two ed25519 key pairs (generated once,
 * outside timing), a dual-label fixture signed outside
 * timing with `created` pinned under two pinned keyids
 * (merchant / gateway), and the default covered list —
 * so both labels cover `content-digest` over the one
 * wire sha-512 digest header the first signature
 * minted (`addSignature` keeps that header, it mints
 * no second one). The verifier's injected `now` is 60
 * seconds past `created`, inside no freshness cap.
 */
const CONTENT_DIGEST_ALL_CREATED = 1_700_000_000;
const CONTENT_DIGEST_ALL_NOW = CONTENT_DIGEST_ALL_CREATED + 60;
const CONTENT_DIGEST_ALL_MERCHANT_KID =
  "bench-content-digest-merchant-1";
const CONTENT_DIGEST_ALL_GATEWAY_KID =
  "bench-content-digest-gateway-1";
const CONTENT_DIGEST_ALL_OTHER_BODY = JSON.stringify({
  amount: 2,
  currency: "USD",
});
const CONTENT_DIGEST_ALL_BODY_MISMATCH_REASON =
  "body does not match content-digest";
const CONTENT_DIGEST_ALL_SIGNATURE_MISMATCH_REASON =
  "signature mismatch";

/**
 * `verifyAllLabels` with both labels covering
 * `content-digest` steady state: the dual-signature
 * form a gateway receiver uses when merchant and
 * gateway each sign the same payment body — every
 * measured call runs the per-label crypto check plus
 * the body-vs-digest binding for both labels, which
 * the plain `verifyAllLabels` rows above never pay
 * in this combination, because their fixtures carry
 * no body binding to re-check per label. One measured
 * op verifies the dual-label fixture and re-pins that
 * both results are ok, in wire order, that each
 * returned `keyId` equals its label's pinned value,
 * and that both labels' covered lists include
 * `content-digest`. Outside timing, the two tamper
 * dimensions are pinned once, exactly as #730 pins
 * them: swapping the body (header untouched) fails
 * both labels exactly `BODY_DIGEST_MISMATCH` with the
 * pinned reason — the digest dimension is not masked
 * as a signature failure — and swapping the digest
 * header to another body's digest fails both labels
 * exactly `SIGNATURE_MISMATCH` with the pinned reason,
 * because the header value is part of both signature
 * bases and the crypto check runs before the body
 * binding. Zero network, zero randomness in the
 * measured assertions, no wall clock (every verify
 * instant is injected).
 */
function benchmarkVerifyAllContentDigest(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantSigned = signRequest(fixture, {
    keyId: CONTENT_DIGEST_ALL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: CONTENT_DIGEST_ALL_CREATED,
  });
  const dual = addSignature(merchantSigned, {
    keyId: CONTENT_DIGEST_ALL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: CONTENT_DIGEST_ALL_CREATED,
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = { keys, now: CONTENT_DIGEST_ALL_NOW };
  const assertAccepted = (where: string): void => {
    const results = verifyAllLabels(dual, verifyOpts);
    if (
      results.length !== 2 ||
      results[0]?.label !== "merchant" ||
      !results[0]?.ok ||
      results[0]?.keyId !== CONTENT_DIGEST_ALL_MERCHANT_KID ||
      !results[0]?.coveredComponents?.includes("content-digest") ||
      results[1]?.label !== "gateway" ||
      !results[1]?.ok ||
      results[1]?.keyId !== CONTENT_DIGEST_ALL_GATEWAY_KID ||
      !results[1]?.coveredComponents?.includes("content-digest")
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels x content-digest (${where}) gave ${JSON.stringify(results)}`,
      );
  };

  // Outside timing: the wire carries exactly one
  // digest header, minted by the first signature as
  // sha-512, and the appended second signature did
  // not mint a second one.
  if (
    !dual.headers["content-digest"]?.startsWith("sha-512=:") ||
    dual.headers["content-digest"] !==
      merchantSigned.headers["content-digest"]
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabels x content-digest wire digest is ${JSON.stringify(dual.headers["content-digest"])} (expected the merchant's single sha-512 line)`,
    );
  assertAccepted("outside timing");

  // Outside timing: swapping the body (header
  // untouched) fails both labels exactly
  // BODY_DIGEST_MISMATCH with the pinned reason.
  const bodySwapped = verifyAllLabels(
    { ...dual, body: CONTENT_DIGEST_ALL_OTHER_BODY },
    verifyOpts,
  );
  if (
    bodySwapped.length !== 2 ||
    bodySwapped.some(
      (r) =>
        r.ok ||
        r.code !== "BODY_DIGEST_MISMATCH" ||
        r.reason !== CONTENT_DIGEST_ALL_BODY_MISMATCH_REASON,
    )
  )
    throw new Error(
      `benchmark self-check failed: body-swapped result ${JSON.stringify(bodySwapped)} (expected BODY_DIGEST_MISMATCH on both labels)`,
    );

  // Outside timing: swapping the digest header to
  // another body's digest fails both labels exactly
  // SIGNATURE_MISMATCH with the pinned reason.
  const otherDigest = contentDigest(
    CONTENT_DIGEST_ALL_OTHER_BODY,
    "sha-512",
  );
  if (otherDigest === dual.headers["content-digest"])
    throw new Error(
      `benchmark self-check failed: verifyAllLabels x content-digest tamper digest equals the wire digest`,
    );
  const headerSwapped = verifyAllLabels(
    {
      ...dual,
      headers: { ...dual.headers, "content-digest": otherDigest },
    },
    verifyOpts,
  );
  if (
    headerSwapped.length !== 2 ||
    headerSwapped.some(
      (r) =>
        r.ok ||
        r.code !== "SIGNATURE_MISMATCH" ||
        r.reason !== CONTENT_DIGEST_ALL_SIGNATURE_MISMATCH_REASON,
    )
  )
    throw new Error(
      `benchmark self-check failed: header-swapped result ${JSON.stringify(headerSwapped)} (expected SIGNATURE_MISMATCH on both labels)`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels` structuredFieldTypesByLabel
 * benchmark: two ed25519 key pairs (generated once, outside timing),
 * one dual-label fixture signed outside timing with `created` pinned
 * under two pinned keyids (merchant / gateway, the canonical
 * multi-party labels), both labels covering `@method` and the
 * list-shaped `x-quota` header as `x-quota;sf` — the merchant side
 * signed with the field registered as `"list"`, the gateway side
 * signed with no registry (the default Dictionary → List → Item trial
 * order parses the list-shaped value as a List, so both signers build
 * the same base line), and the verifier's injected `now` 60 seconds
 * past `created`. The verifier maps only the merchant label to the
 * `"list"` registry; the gateway label is unmapped and falls back to
 * the trial order, so the measured pass exercises the per-label
 * registry lookup on one label and the default path on the other.
 */
const SF_TYPES_BY_LABEL_CREATED = 1_700_000_000;
const SF_TYPES_BY_LABEL_NOW = SF_TYPES_BY_LABEL_CREATED + 60;
const SF_TYPES_BY_LABEL_MERCHANT_KID =
  "bench-sf-types-by-label-merchant-1";
const SF_TYPES_BY_LABEL_GATEWAY_KID =
  "bench-sf-types-by-label-gateway-1";
const SF_TYPES_BY_LABEL_VALUE = '"a", "b"';
const SF_TYPES_BY_LABEL_TAMPERED_VALUE = '"a", "c"';
const SF_TYPES_BY_LABEL_SIGNATURE_MISMATCH_REASON =
  "signature mismatch";

/**
 * `verifyAllLabels` with `structuredFieldTypesByLabel` steady state:
 * the dual-signature form a multi-party receiver uses when the merchant
 * and the gateway disagree about one header's Structured Field type —
 * every measured call runs the per-label registry lookup plus the
 * crypto check for both labels, which the plain `verifyAllLabels` rows
 * above never pay in this combination, because their fixtures carry no
 * per-label registry to consult. One measured op verifies the
 * dual-label fixture and re-pins that both results are ok, in wire
 * order, that each returned `keyId` equals its label's pinned value,
 * and that both labels' covered lists include `x-quota;sf`. Outside
 * timing, the two registry-mutation halves are pinned once, exactly as
 * #911 pins them: a `"dictionary"` pin on the merchant fails exactly
 * that label with `SIGNATURE_BASE_BUILD_FAILED` — the list-shaped value
 * cannot rebuild a base as a Dictionary — while the gateway still
 * verifies, and the same pin on the gateway fails exactly the gateway
 * while the merchant still verifies, so a map entry binds only its own
 * label; a tampered header value fails both labels exactly
 * `SIGNATURE_MISMATCH` with the pinned reason, because the field value
 * is part of both signature bases. Zero network, zero randomness in the
 * measured assertions, no wall clock (every verify instant is injected).
 */
function benchmarkVerifyAllStructuredFieldTypesByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/charge",
      headers: { "x-quota": SF_TYPES_BY_LABEL_VALUE },
    },
    {
      keyId: SF_TYPES_BY_LABEL_MERCHANT_KID,
      alg: "ed25519",
      key: merchantPrivate,
      label: "merchant",
      created: SF_TYPES_BY_LABEL_CREATED,
      coveredComponents: ["@method", "x-quota;sf"],
      structuredFieldTypes: { "x-quota": "list" },
    },
  );
  const dual = addSignature(merchantSigned, {
    keyId: SF_TYPES_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: SF_TYPES_BY_LABEL_CREATED,
    coveredComponents: ["@method", "x-quota;sf"],
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts: VerifyAllOptions = {
    keys,
    now: SF_TYPES_BY_LABEL_NOW,
    structuredFieldTypesByLabel: { merchant: { "x-quota": "list" } },
  };
  const assertAccepted = (where: string): void => {
    const results = verifyAllLabels(dual, verifyOpts);
    if (
      results.length !== 2 ||
      results[0]?.label !== "merchant" ||
      !results[0]?.ok ||
      results[0]?.keyId !== SF_TYPES_BY_LABEL_MERCHANT_KID ||
      !results[0]?.coveredComponents?.includes("x-quota;sf") ||
      results[1]?.label !== "gateway" ||
      !results[1]?.ok ||
      results[1]?.keyId !== SF_TYPES_BY_LABEL_GATEWAY_KID ||
      !results[1]?.coveredComponents?.includes("x-quota;sf")
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels x structuredFieldTypesByLabel (${where}) gave ${JSON.stringify(results)}`,
      );
  };
  assertAccepted("outside timing");

  // Outside timing: a "dictionary" pin on the merchant fails exactly
  // that label with SIGNATURE_BASE_BUILD_FAILED — the list-shaped value
  // cannot rebuild a base as a Dictionary — while the gateway, unmapped
  // here, still verifies under the trial order.
  const merchantWrongType = verifyAllLabels(dual, {
    keys,
    now: SF_TYPES_BY_LABEL_NOW,
    structuredFieldTypesByLabel: { merchant: { "x-quota": "dictionary" } },
  });
  if (
    merchantWrongType.length !== 2 ||
    merchantWrongType[0]?.ok ||
    merchantWrongType[0]?.code !== "SIGNATURE_BASE_BUILD_FAILED" ||
    !merchantWrongType[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: merchant wrong-type registry gave ${JSON.stringify(merchantWrongType)} (expected merchant SIGNATURE_BASE_BUILD_FAILED, gateway ok)`,
    );

  // Outside timing: the same pin on the gateway fails exactly the
  // gateway while the merchant, unmapped here, still verifies under the
  // trial order — a map entry binds only its own label.
  const gatewayWrongType = verifyAllLabels(dual, {
    keys,
    now: SF_TYPES_BY_LABEL_NOW,
    structuredFieldTypesByLabel: { gateway: { "x-quota": "dictionary" } },
  });
  if (
    gatewayWrongType.length !== 2 ||
    !gatewayWrongType[0]?.ok ||
    gatewayWrongType[1]?.ok ||
    gatewayWrongType[1]?.code !== "SIGNATURE_BASE_BUILD_FAILED"
  )
    throw new Error(
      `benchmark self-check failed: gateway wrong-type registry gave ${JSON.stringify(gatewayWrongType)} (expected merchant ok, gateway SIGNATURE_BASE_BUILD_FAILED)`,
    );

  // Outside timing: swapping the field value fails both labels exactly
  // SIGNATURE_MISMATCH with the pinned reason.
  const valueSwapped = verifyAllLabels(
    {
      ...dual,
      headers: {
        ...dual.headers,
        "x-quota": SF_TYPES_BY_LABEL_TAMPERED_VALUE,
      },
    },
    verifyOpts,
  );
  if (
    valueSwapped.length !== 2 ||
    valueSwapped.some(
      (r) =>
        r.ok ||
        r.code !== "SIGNATURE_MISMATCH" ||
        r.reason !== SF_TYPES_BY_LABEL_SIGNATURE_MISMATCH_REASON,
    )
  )
    throw new Error(
      `benchmark self-check failed: value-swapped result ${JSON.stringify(valueSwapped)} (expected SIGNATURE_MISMATCH on both labels)`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels` requireNonceByLabel
 * benchmark: two ed25519 key pairs (generated once,
 * outside timing), two dual-label fixtures signed outside
 * timing with `created` pinned under two pinned keyids
 * (merchant / gateway, the canonical multi-party labels),
 * and the verifier's injected `now` at the `created`
 * instant. The merchant label is mapped `true` in
 * `requireNonceByLabel` and the global `requireNonce`
 * is left unset, so the gateway label — missing from
 * the map — falls back to no requirement.
 */
const REQUIRE_NONCE_BY_LABEL_CREATED = 1_700_000_000;
const REQUIRE_NONCE_BY_LABEL_MERCHANT_KID =
  "bench-require-nonce-by-label-merchant-1";
const REQUIRE_NONCE_BY_LABEL_GATEWAY_KID =
  "bench-require-nonce-by-label-gateway-1";
const REQUIRE_NONCE_BY_LABEL_VALUE = "bench-require-nonce-by-label-1";
const REQUIRE_NONCE_BY_LABEL_CODE = "MISSING_NONCE";
const REQUIRE_NONCE_BY_LABEL_REASON =
  "signature carries no `nonce` but requireNonce is set";

/**
 * `verifyAllLabels` with `requireNonceByLabel` steady
 * state: the per-label nonce-presence form a multi-party
 * receiver uses when only one signer must carry a nonce
 * (the merchant signature must carry one; the gateway
 * signature historically carries none) — every measured
 * call runs the per-label map resolution and the
 * post-cryptographic presence check for the mapped
 * label, which the plain `verifyAllLabels` row above
 * never pays, because it passes no requirement. One
 * measured op verifies two dual-label fixtures: the
 * nonce-carrying dual (both labels ok, merchant nonce
 * returned) and the nonce-less-merchant dual (merchant
 * exactly `MISSING_NONCE` with the pinned reason while
 * the unmapped gateway label still verifies, proving
 * the gateway falls back to the unset global rather
 * than inheriting the merchant's map entry). Outside
 * timing, the opt-in half is pinned once: the same
 * nonce-less dual verifies with no option passed, and
 * an explicit `merchant: false` map entry likewise
 * lets the nonce-less merchant label through. Zero
 * network, zero randomness in the measured assertions,
 * no wall clock (every verify instant is injected).
 */
function benchmarkVerifyAllRequireNonceByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantWithNonceSigned = signRequest(fixture, {
    keyId: REQUIRE_NONCE_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: REQUIRE_NONCE_BY_LABEL_CREATED,
    nonce: REQUIRE_NONCE_BY_LABEL_VALUE,
  });
  const dualWithNonce = addSignature(merchantWithNonceSigned, {
    keyId: REQUIRE_NONCE_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: REQUIRE_NONCE_BY_LABEL_CREATED,
  });
  const merchantWithoutNonceSigned = signRequest(fixture, {
    keyId: REQUIRE_NONCE_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: REQUIRE_NONCE_BY_LABEL_CREATED,
  });
  const dualWithoutNonce = addSignature(merchantWithoutNonceSigned, {
    keyId: REQUIRE_NONCE_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: REQUIRE_NONCE_BY_LABEL_CREATED,
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: REQUIRE_NONCE_BY_LABEL_CREATED,
    requireNonceByLabel: { merchant: true },
  };
  const assertDual = (where: string): void => {
    const accepted = verifyAllLabels(dualWithNonce, verifyOpts);
    if (
      accepted.length !== 2 ||
      accepted[0]?.label !== "merchant" ||
      !accepted[0]?.ok ||
      accepted[0]?.nonce !== REQUIRE_NONCE_BY_LABEL_VALUE ||
      accepted[1]?.label !== "gateway" ||
      !accepted[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireNonceByLabel (${where}, nonce-carrying dual) gave ${JSON.stringify(accepted)}`,
      );
    const rejected = verifyAllLabels(dualWithoutNonce, verifyOpts);
    if (
      rejected.length !== 2 ||
      rejected[0]?.label !== "merchant" ||
      rejected[0]?.ok ||
      rejected[0]?.code !== REQUIRE_NONCE_BY_LABEL_CODE ||
      rejected[0]?.reason !== REQUIRE_NONCE_BY_LABEL_REASON ||
      rejected[1]?.label !== "gateway" ||
      !rejected[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireNonceByLabel (${where}, nonce-less-merchant dual) gave ${JSON.stringify(rejected)}`,
      );
  };

  // Outside timing: both fixtures self-check under the
  // per-label requirement before any timing starts.
  assertDual("outside timing");

  // Outside timing: with no option the same nonce-less
  // dual verifies — the requirement is opt-in and the
  // default behaviour is unchanged.
  const defaulted = verifyAllLabels(dualWithoutNonce, {
    keys,
    now: REQUIRE_NONCE_BY_LABEL_CREATED,
  });
  if (defaulted.length !== 2 || defaulted.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: nonce-less default gave ${JSON.stringify(defaulted)}`,
    );

  // Outside timing: an explicit `merchant: false` map
  // entry likewise lets the nonce-less merchant label
  // through — the map entry, not the label name, drives
  // the check.
  const optedOut = verifyAllLabels(dualWithoutNonce, {
    keys,
    now: REQUIRE_NONCE_BY_LABEL_CREATED,
    requireNonceByLabel: { merchant: false },
  });
  if (optedOut.length !== 2 || optedOut.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: nonce-less merchant:false gave ${JSON.stringify(optedOut)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels` candidateKeysByLabel
 * benchmark: one fixed ed25519 key pair for the merchant
 * (generated once, outside timing), two 32-byte HMAC
 * secrets for the gateway rotation window (old + new,
 * fixed byte fills, no randomness), a third unrelated
 * ed25519 key pair whose public key stands in for a
 * swapped merchant list, and three dual-label fixtures
 * signed outside timing with `created` pinned under
 * two pinned keyids (merchant / gateway, the canonical
 * multi-party labels) and the verifier's injected
 * `now` at the `created` instant. The merchant label
 * is mapped to its single fixed key and the gateway
 * label to its `[old, new]` rotation list; no global
 * `candidateKeys` is set for the measured pass, so
 * every label resolves through the map alone.
 */
const CANDIDATE_KEYS_BY_LABEL_CREATED = 1_700_000_000;
const CANDIDATE_KEYS_BY_LABEL_MERCHANT_KID =
  "bench-candidate-keys-by-label-merchant-1";
const CANDIDATE_KEYS_BY_LABEL_GATEWAY_KID =
  "bench-candidate-keys-by-label-gateway-1";
const CANDIDATE_KEYS_BY_LABEL_MISMATCH_CODE = "SIGNATURE_MISMATCH";

/**
 * `verifyAllLabels` with `candidateKeysByLabel` steady
 * state: the per-label rotation form a multi-party
 * receiver uses when each signer rotates keys on its
 * own schedule (the merchant key is fixed while the
 * gateway rolls its HMAC secret, the Stripe-style
 * rollover scenario) — every measured call runs the
 * per-label map resolution and the ordered candidate
 * walk for both labels, which the plain
 * `verifyAllLabels` row above never pays, because it
 * passes a single fixed key per label. One measured
 * op verifies three dual-label fixtures: the
 * new-secret dual (both labels ok, the gateway found
 * at the second candidate, proving the walk actually
 * reaches past the stale entry); the old-secret dual
 * (both labels ok, proving the rotation window still
 * accepts the outgoing secret); and the
 * swapped-merchant-list dual (merchant exactly
 * `SIGNATURE_MISMATCH` while the gateway label still
 * verifies, proving each label tries only its own
 * candidate list — a pooled list would let the
 * merchant failure leak, or the gateway success
 * depend on the merchant's entry). Outside timing,
 * the fallback and configuration halves are pinned
 * once: the same new-secret dual verifies when the
 * gateway label is missing from the map and the
 * rotation list is passed as the global
 * `candidateKeys` instead, and combining
 * `candidateKeysByLabel` with `keys` throws the
 * pinned mutual-exclusion configuration error. Zero
 * network, zero randomness in the measured assertions,
 * no wall clock (every verify instant is injected).
 */
function benchmarkVerifyAllCandidateKeysByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: unrelatedPublic } = generateEd25519KeyPair();
  const gatewayOld = secretKey(Buffer.alloc(32, 0xaa));
  const gatewayNew = secretKey(Buffer.alloc(32, 0xbb));
  const merchantSigned = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: CANDIDATE_KEYS_BY_LABEL_CREATED,
  });
  const dualNew = addSignature(merchantSigned, {
    keyId: CANDIDATE_KEYS_BY_LABEL_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewayNew,
    label: "gateway",
    created: CANDIDATE_KEYS_BY_LABEL_CREATED,
  });
  const dualOld = addSignature(merchantSigned, {
    keyId: CANDIDATE_KEYS_BY_LABEL_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewayOld,
    label: "gateway",
    created: CANDIDATE_KEYS_BY_LABEL_CREATED,
  });
  const verifyOpts = {
    candidateKeysByLabel: {
      merchant: [merchantPublic],
      gateway: [gatewayOld, gatewayNew],
    },
    now: CANDIDATE_KEYS_BY_LABEL_CREATED,
  };
  const swappedOpts = {
    candidateKeysByLabel: {
      merchant: [unrelatedPublic],
      gateway: [gatewayOld, gatewayNew],
    },
    now: CANDIDATE_KEYS_BY_LABEL_CREATED,
  };
  const assertDual = (where: string): void => {
    const rotated = verifyAllLabels(dualNew, verifyOpts);
    if (
      rotated.length !== 2 ||
      rotated[0]?.label !== "merchant" ||
      !rotated[0]?.ok ||
      rotated[1]?.label !== "gateway" ||
      !rotated[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysByLabel (${where}, new-secret dual) gave ${JSON.stringify(rotated)}`,
      );
    const windowed = verifyAllLabels(dualOld, verifyOpts);
    if (
      windowed.length !== 2 ||
      windowed[0]?.label !== "merchant" ||
      !windowed[0]?.ok ||
      windowed[1]?.label !== "gateway" ||
      !windowed[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysByLabel (${where}, old-secret dual) gave ${JSON.stringify(windowed)}`,
      );
    const isolated = verifyAllLabels(dualNew, swappedOpts);
    if (
      isolated.length !== 2 ||
      isolated[0]?.label !== "merchant" ||
      isolated[0]?.ok ||
      isolated[0]?.code !== CANDIDATE_KEYS_BY_LABEL_MISMATCH_CODE ||
      isolated[1]?.label !== "gateway" ||
      !isolated[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysByLabel (${where}, swapped-merchant-list dual) gave ${JSON.stringify(isolated)}`,
      );
  };

  // Outside timing: all three fixtures self-check under
  // the per-label map before any timing starts.
  assertDual("outside timing");

  // Outside timing: a label missing from the map falls
  // back to the global `candidateKeys` — the gateway
  // verifies off the global rotation list while the
  // merchant still resolves through its map entry.
  const fallback = verifyAllLabels(dualNew, {
    candidateKeys: [gatewayOld, gatewayNew],
    candidateKeysByLabel: { merchant: [merchantPublic] },
    now: CANDIDATE_KEYS_BY_LABEL_CREATED,
  });
  if (fallback.length !== 2 || fallback.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: candidateKeysByLabel global fallback gave ${JSON.stringify(fallback)}`,
    );

  // Outside timing: combining `candidateKeysByLabel`
  // with `keys` throws the pinned mutual-exclusion
  // configuration error instead of silently picking
  // one key source.
  let exclusionError: unknown;
  try {
    verifyAllLabels(dualNew, {
      keys: { merchant: merchantPublic },
      candidateKeysByLabel: {
        merchant: [merchantPublic],
        gateway: [gatewayOld, gatewayNew],
      },
      now: CANDIDATE_KEYS_BY_LABEL_CREATED,
    });
  } catch (e) {
    exclusionError = e;
  }
  if (
    !(exclusionError instanceof Error) ||
    exclusionError.message !==
      "verifyAllLabels: `candidateKeysByLabel`/`candidateKeys` is mutually exclusive with `keys`/`key` and `keyResolver`/`keyResolvers` — pass one or the other"
  )
    throw new Error(
      `benchmark self-check failed: candidateKeysByLabel + keys did not throw the pinned error, got ${exclusionError instanceof Error ? JSON.stringify(exclusionError.message) : String(exclusionError)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels` requireTagByLabel
 * benchmark: two ed25519 key pairs (generated once,
 * outside timing), two dual-label fixtures signed outside
 * timing with `created` pinned under two pinned keyids
 * (merchant / gateway, the canonical multi-party labels),
 * and the verifier's injected `now` at the `created`
 * instant. The merchant label is mapped `true` in
 * `requireTagByLabel` and the global `requireTag`
 * is left unset, so the gateway label — missing from
 * the map — falls back to no requirement.
 */
const REQUIRE_TAG_BY_LABEL_CREATED = 1_700_000_000;
const REQUIRE_TAG_BY_LABEL_MERCHANT_KID =
  "bench-require-tag-by-label-merchant-1";
/**
 * Pinned shape of the `verifyAllLabels` candidateKeysByLabel x
 * expectedKeyIds benchmark: three ed25519 key pairs for the
 * merchant rotation (old / new / retired, generated once,
 * outside timing), one ed25519 pair for the static gateway,
 * dual-label fixtures signed outside timing with `created`
 * pinned (merchant new / old / retired keys, plus a
 * wrong-kid new-key variant), and the verifier's injected
 * `now` at the `created` instant. The merchant label is
 * mapped in `candidateKeysByLabel` to [old, new] and in
 * `expectedKeyIds` to the new key's keyid; the gateway
 * label resolves through `keys` and is pinned in
 * `expectedKeyIds` to its static keyid — the disjoint
 * per-label key sources the combination test (#627)
 * pins, so no mutual-exclusion error fires.
 */
const CANDIDATE_KEYS_EXPECTED_KEY_IDS_CREATED = 1_700_000_000;
const CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_OLD_KID =
  "bench-candidate-keys-expected-key-ids-merchant-old";
const CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_NEW_KID =
  "bench-candidate-keys-expected-key-ids-merchant-new";
const CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_RETIRED_KID =
  "bench-candidate-keys-expected-key-ids-merchant-retired";
const CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_WRONG_KID =
  "bench-candidate-keys-expected-key-ids-merchant-wrong";
const CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_KID =
  "bench-candidate-keys-expected-key-ids-gateway-1";
const CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_WRONG_KID =
  "bench-candidate-keys-expected-key-ids-gateway-wrong";
const CANDIDATE_KEYS_EXPECTED_KEY_IDS_KEYID_MISMATCH_CODE =
  "KEYID_MISMATCH";
const CANDIDATE_KEYS_EXPECTED_KEY_IDS_SIGNATURE_MISMATCH_CODE =
  "SIGNATURE_MISMATCH";

/**
 * `verifyAllLabels` with `candidateKeysByLabel` /
 * `expectedKeyIds` combined: the per-label rotation-plus-
 * pinning form a multi-party receiver uses when the
 * merchant rotates keys on its own schedule while each
 * label's keyid is pinned to the key that actually
 * signed (the merchant's new key and the gateway's
 * static key) — every measured call runs the per-label
 * map resolutions, the ordered candidate walk for the
 * merchant, and the post-cryptographic pin checks for
 * both labels, which neither single-map row above pays
 * in full, because each passes only one of the two
 * maps. One measured op verifies four dual-label
 * fixtures: the new-key dual (both labels ok, each
 * returned `keyId` echoing its pinned value, the
 * merchant found at the second candidate, proving the
 * walk actually reaches past the stale entry); the
 * old-key dual re-pinned to the old key's keyid (both
 * labels ok, proving list membership — not the pin
 * value — decides the crypto walk); the wrong-kid
 * dual (merchant exactly `KEYID_MISMATCH` with the
 * pinned reason while the gateway label still
 * verifies, proving the pin check, not the rotation
 * walk, fails it); and the retired-key dual re-pinned
 * to the retired key's keyid (merchant exactly
 * `SIGNATURE_MISMATCH` while the gateway label still
 * verifies, proving a pin cannot rescue a key the
 * rotation list no longer contains). Outside timing,
 * the opt-in and fallback halves are pinned once: the
 * new-key dual verifies with no pinning configured
 * (rotation alone does not pin); a gateway label
 * missing from the map falls back to the global
 * `expectedKeyId` (both labels ok, and a wrong global
 * fails only the gateway label); and combining
 * `candidateKeysByLabel` with `keys` on the same label
 * throws the pinned mutual-exclusion configuration
 * error instead of silently picking one key source.
 * Zero network, zero randomness in the measured
 * assertions, no wall clock (every verify instant is
 * injected).
 */
function benchmarkVerifyAllCandidateKeysExpectedKeyIds(): number {
  const { publicKey: merchantOldPublic, privateKey: merchantOldPrivate } =
    generateEd25519KeyPair();
  const { publicKey: merchantNewPublic, privateKey: merchantNewPrivate } =
    generateEd25519KeyPair();
  const { privateKey: merchantRetiredPrivate } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantNewSigned = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_NEW_KID,
    alg: "ed25519",
    key: merchantNewPrivate,
    label: "merchant",
    created: CANDIDATE_KEYS_EXPECTED_KEY_IDS_CREATED,
  });
  const merchantOldSigned = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_OLD_KID,
    alg: "ed25519",
    key: merchantOldPrivate,
    label: "merchant",
    created: CANDIDATE_KEYS_EXPECTED_KEY_IDS_CREATED,
  });
  const merchantRetiredSigned = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_RETIRED_KID,
    alg: "ed25519",
    key: merchantRetiredPrivate,
    label: "merchant",
    created: CANDIDATE_KEYS_EXPECTED_KEY_IDS_CREATED,
  });
  const merchantWrongKidSigned = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_WRONG_KID,
    alg: "ed25519",
    key: merchantNewPrivate,
    label: "merchant",
    created: CANDIDATE_KEYS_EXPECTED_KEY_IDS_CREATED,
  });
  const gatewaySigned = {
    keyId: CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_KID,
    alg: "ed25519" as const,
    key: gatewayPrivate,
    label: "gateway",
    created: CANDIDATE_KEYS_EXPECTED_KEY_IDS_CREATED,
  };
  const dualNew = addSignature(merchantNewSigned, gatewaySigned);
  const dualOld = addSignature(merchantOldSigned, gatewaySigned);
  const dualRetired = addSignature(merchantRetiredSigned, gatewaySigned);
  const dualWrongKid = addSignature(merchantWrongKidSigned, gatewaySigned);
  const verifyOpts = {
    candidateKeysByLabel: {
      merchant: [merchantOldPublic, merchantNewPublic],
    },
    keys: { gateway: gatewayPublic },
    expectedKeyIds: {
      merchant: CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_NEW_KID,
      gateway: CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_KID,
    },
    now: CANDIDATE_KEYS_EXPECTED_KEY_IDS_CREATED,
  };
  const rePinnedOldOpts = {
    ...verifyOpts,
    expectedKeyIds: {
      merchant: CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_OLD_KID,
      gateway: CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_KID,
    },
  };
  const rePinnedRetiredOpts = {
    ...verifyOpts,
    expectedKeyIds: {
      merchant: CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_RETIRED_KID,
      gateway: CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_KID,
    },
  };
  const assertDual = (where: string): void => {
    const rotated = verifyAllLabels(dualNew, verifyOpts);
    if (
      rotated.length !== 2 ||
      rotated[0]?.label !== "merchant" ||
      !rotated[0]?.ok ||
      rotated[0]?.keyId !==
        CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_NEW_KID ||
      rotated[1]?.label !== "gateway" ||
      !rotated[1]?.ok ||
      rotated[1]?.keyId !== CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_KID
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysExpectedKeyIds (${where}, new-key dual) gave ${JSON.stringify(rotated)}`,
      );
    const windowed = verifyAllLabels(dualOld, rePinnedOldOpts);
    if (
      windowed.length !== 2 ||
      windowed[0]?.label !== "merchant" ||
      !windowed[0]?.ok ||
      windowed[0]?.keyId !==
        CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_OLD_KID ||
      windowed[1]?.label !== "gateway" ||
      !windowed[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysExpectedKeyIds (${where}, old-key dual) gave ${JSON.stringify(windowed)}`,
      );
    const mismatched = verifyAllLabels(dualWrongKid, verifyOpts);
    if (
      mismatched.length !== 2 ||
      mismatched[0]?.label !== "merchant" ||
      mismatched[0]?.ok ||
      mismatched[0]?.code !==
        CANDIDATE_KEYS_EXPECTED_KEY_IDS_KEYID_MISMATCH_CODE ||
      mismatched[0]?.reason !==
        `keyid mismatch: expected "${CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_NEW_KID}", got "${CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_WRONG_KID}"` ||
      mismatched[0]?.keyId !==
        CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_WRONG_KID ||
      mismatched[1]?.label !== "gateway" ||
      !mismatched[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysExpectedKeyIds (${where}, wrong-kid dual) gave ${JSON.stringify(mismatched)}`,
      );
    const retired = verifyAllLabels(dualRetired, rePinnedRetiredOpts);
    if (
      retired.length !== 2 ||
      retired[0]?.label !== "merchant" ||
      retired[0]?.ok ||
      retired[0]?.code !==
        CANDIDATE_KEYS_EXPECTED_KEY_IDS_SIGNATURE_MISMATCH_CODE ||
      retired[1]?.label !== "gateway" ||
      !retired[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysExpectedKeyIds (${where}, retired-key dual) gave ${JSON.stringify(retired)}`,
      );
  };

  // Outside timing: all four fixtures self-check under
  // the combined maps before any timing starts.
  assertDual("outside timing");

  // Outside timing: with no pinning configured the
  // new-key dual verifies and the returned keyids echo
  // the signing keys — pinning is opt-in, rotation
  // alone does not pin.
  const unpinned = verifyAllLabels(dualNew, {
    candidateKeysByLabel: {
      merchant: [merchantOldPublic, merchantNewPublic],
    },
    keys: { gateway: gatewayPublic },
    now: CANDIDATE_KEYS_EXPECTED_KEY_IDS_CREATED,
  });
  if (
    unpinned.length !== 2 ||
    unpinned.some((r) => !r.ok) ||
    unpinned[0]?.keyId !==
      CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_NEW_KID ||
    unpinned[1]?.keyId !== CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_KID
  )
    throw new Error(
      `benchmark self-check failed: candidateKeysExpectedKeyIds no-pinning gave ${JSON.stringify(unpinned)}`,
    );

  // Outside timing: a gateway label missing from the
  // map falls back to the global `expectedKeyId` — the
  // merchant keeps its own pin and both labels verify.
  const fallbackOk = verifyAllLabels(dualNew, {
    candidateKeysByLabel: {
      merchant: [merchantOldPublic, merchantNewPublic],
    },
    keys: { gateway: gatewayPublic },
    expectedKeyId: CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_KID,
    expectedKeyIds: {
      merchant: CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_NEW_KID,
    },
    now: CANDIDATE_KEYS_EXPECTED_KEY_IDS_CREATED,
  });
  if (fallbackOk.length !== 2 || fallbackOk.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: candidateKeysExpectedKeyIds global fallback gave ${JSON.stringify(fallbackOk)}`,
    );

  // Outside timing: a wrong global pin fails only the
  // unpinned gateway label with the pinned code and
  // reason while the merchant label still verifies.
  const fallbackMismatch = verifyAllLabels(dualNew, {
    candidateKeysByLabel: {
      merchant: [merchantOldPublic, merchantNewPublic],
    },
    keys: { gateway: gatewayPublic },
    expectedKeyId: CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_WRONG_KID,
    expectedKeyIds: {
      merchant: CANDIDATE_KEYS_EXPECTED_KEY_IDS_MERCHANT_NEW_KID,
    },
    now: CANDIDATE_KEYS_EXPECTED_KEY_IDS_CREATED,
  });
  if (
    fallbackMismatch.length !== 2 ||
    !fallbackMismatch[0]?.ok ||
    fallbackMismatch[1]?.ok ||
    fallbackMismatch[1]?.code !==
      CANDIDATE_KEYS_EXPECTED_KEY_IDS_KEYID_MISMATCH_CODE ||
    fallbackMismatch[1]?.reason !==
      `keyid mismatch: expected "${CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_WRONG_KID}", got "${CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_KID}"` ||
    fallbackMismatch[1]?.keyId !==
      CANDIDATE_KEYS_EXPECTED_KEY_IDS_GATEWAY_KID
  )
    throw new Error(
      `benchmark self-check failed: candidateKeysExpectedKeyIds global-fallback mismatch gave ${JSON.stringify(fallbackMismatch)}`,
    );

  // Outside timing: combining `candidateKeysByLabel`
  // with `keys` on the same label throws the pinned
  // mutual-exclusion configuration error instead of
  // silently picking one key source.
  let exclusionError: unknown;
  try {
    verifyAllLabels(dualNew, {
      keys: { merchant: merchantNewPublic },
      candidateKeysByLabel: {
        merchant: [merchantOldPublic, merchantNewPublic],
      },
      now: CANDIDATE_KEYS_EXPECTED_KEY_IDS_CREATED,
    });
  } catch (e) {
    exclusionError = e;
  }
  if (
    !(exclusionError instanceof Error) ||
    exclusionError.message !==
      "verifyAllLabels: `candidateKeysByLabel`/`candidateKeys` is mutually exclusive with `keys`/`key` and `keyResolver`/`keyResolvers` — pass one or the other"
  )
    throw new Error(
      `benchmark self-check failed: candidateKeysExpectedKeyIds + keys did not throw the pinned error, got ${exclusionError instanceof Error ? JSON.stringify(exclusionError.message) : String(exclusionError)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

const REQUIRE_TAG_BY_LABEL_GATEWAY_KID =
  "bench-require-tag-by-label-gateway-1";
const REQUIRE_TAG_BY_LABEL_VALUE = "bench-require-tag-by-label-1";
const REQUIRE_TAG_BY_LABEL_OTHER_VALUE = "bench-require-tag-by-label-other";
const REQUIRE_TAG_BY_LABEL_CODE = "MISSING_TAG";
const REQUIRE_TAG_BY_LABEL_REASON =
  "signature carries no `tag` but requireTag is set";

/**
 * `verifyAllLabels` with `requireTagByLabel` steady
 * state: the per-label tag-presence form a multi-party
 * receiver uses when only one signer must bind its
 * signature to an application protocol (the merchant
 * signature must carry a tag; the gateway signature
 * historically carries none) — every measured call
 * runs the per-label map resolution and the
 * post-cryptographic presence check for the mapped
 * label, which the plain `verifyAllLabels` row above
 * never pays, because it passes no requirement. One
 * measured op verifies two dual-label fixtures: the
 * tag-carrying dual (both labels ok, merchant tag
 * returned, gateway without a tag still ok because
 * it falls back to the unset global) and the
 * tag-less-merchant dual (merchant exactly
 * `MISSING_TAG` with the pinned reason while the
 * unmapped gateway label still verifies, proving
 * the gateway falls back to the unset global rather
 * than inheriting the merchant's map entry). Outside
 * timing, the opt-in halves are pinned once: the same
 * tag-less dual verifies with no option passed, an
 * explicit `merchant: false` map entry likewise lets
 * the tag-less merchant label through, and a
 * differently-tagged merchant fixture still verifies
 * (requireTag checks presence, never value). Zero
 * network, zero randomness in the measured assertions,
 * no wall clock (every verify instant is injected).
 */
function benchmarkVerifyAllRequireTagByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantWithTagSigned = signRequest(fixture, {
    keyId: REQUIRE_TAG_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: REQUIRE_TAG_BY_LABEL_CREATED,
    tag: REQUIRE_TAG_BY_LABEL_VALUE,
  });
  const dualWithTag = addSignature(merchantWithTagSigned, {
    keyId: REQUIRE_TAG_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: REQUIRE_TAG_BY_LABEL_CREATED,
  });
  const merchantWithoutTagSigned = signRequest(fixture, {
    keyId: REQUIRE_TAG_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: REQUIRE_TAG_BY_LABEL_CREATED,
  });
  const dualWithoutTag = addSignature(merchantWithoutTagSigned, {
    keyId: REQUIRE_TAG_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: REQUIRE_TAG_BY_LABEL_CREATED,
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: REQUIRE_TAG_BY_LABEL_CREATED,
    requireTagByLabel: { merchant: true },
  };
  const assertDual = (where: string): void => {
    const accepted = verifyAllLabels(dualWithTag, verifyOpts);
    if (
      accepted.length !== 2 ||
      accepted[0]?.label !== "merchant" ||
      !accepted[0]?.ok ||
      accepted[0]?.tag !== REQUIRE_TAG_BY_LABEL_VALUE ||
      accepted[1]?.label !== "gateway" ||
      !accepted[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireTagByLabel (${where}, tag-carrying dual) gave ${JSON.stringify(accepted)}`,
      );
    const rejected = verifyAllLabels(dualWithoutTag, verifyOpts);
    if (
      rejected.length !== 2 ||
      rejected[0]?.label !== "merchant" ||
      rejected[0]?.ok ||
      rejected[0]?.code !== REQUIRE_TAG_BY_LABEL_CODE ||
      rejected[0]?.reason !== REQUIRE_TAG_BY_LABEL_REASON ||
      rejected[1]?.label !== "gateway" ||
      !rejected[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireTagByLabel (${where}, tag-less-merchant dual) gave ${JSON.stringify(rejected)}`,
      );
  };

  // Outside timing: both fixtures self-check under the
  // per-label requirement before any timing starts.
  assertDual("outside timing");

  // Outside timing: with no option the same tag-less
  // dual verifies — the requirement is opt-in and the
  // default behaviour is unchanged.
  const defaulted = verifyAllLabels(dualWithoutTag, {
    keys,
    now: REQUIRE_TAG_BY_LABEL_CREATED,
  });
  if (defaulted.length !== 2 || defaulted.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: tag-less default gave ${JSON.stringify(defaulted)}`,
    );

  // Outside timing: an explicit `merchant: false` map
  // entry likewise lets the tag-less merchant label
  // through — the map entry, not the label name, drives
  // the check.
  const optedOut = verifyAllLabels(dualWithoutTag, {
    keys,
    now: REQUIRE_TAG_BY_LABEL_CREATED,
    requireTagByLabel: { merchant: false },
  });
  if (optedOut.length !== 2 || optedOut.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: tag-less merchant:false gave ${JSON.stringify(optedOut)}`,
    );

  // Outside timing: requireTag checks presence, never
  // value — a differently-tagged merchant fixture still
  // verifies and echoes its own tag.
  const merchantOtherTagSigned = signRequest(fixture, {
    keyId: REQUIRE_TAG_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: REQUIRE_TAG_BY_LABEL_CREATED,
    tag: REQUIRE_TAG_BY_LABEL_OTHER_VALUE,
  });
  const dualOtherTag = addSignature(merchantOtherTagSigned, {
    keyId: REQUIRE_TAG_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: REQUIRE_TAG_BY_LABEL_CREATED,
  });
  const otherTagged = verifyAllLabels(dualOtherTag, verifyOpts);
  if (
    otherTagged.length !== 2 ||
    otherTagged[0]?.label !== "merchant" ||
    !otherTagged[0]?.ok ||
    otherTagged[0]?.tag !== REQUIRE_TAG_BY_LABEL_OTHER_VALUE ||
    otherTagged[1]?.label !== "gateway" ||
    !otherTagged[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: differently-tagged dual gave ${JSON.stringify(otherTagged)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels` expectedTags
 * benchmark: two ed25519 key pairs (generated once,
 * outside timing), two dual-label fixtures signed outside
 * timing with `created` pinned under two pinned keyids
 * (merchant / gateway, the canonical multi-party labels),
 * and the verifier's injected `now` at the `created`
 * instant. The merchant label is pinned to one
 * application protocol and the gateway label to another
 * in `expectedTags`, so each label's tag is checked
 * against its own expectation.
 */
const EXPECTED_TAGS_CREATED = 1_700_000_000;
const EXPECTED_TAGS_MERCHANT_KID = "bench-expected-tags-merchant-1";
const EXPECTED_TAGS_GATEWAY_KID = "bench-expected-tags-gateway-1";
const EXPECTED_TAGS_MERCHANT_VALUE = "bench-expected-tags-payment-v1";
const EXPECTED_TAGS_GATEWAY_VALUE = "bench-expected-tags-settlement-v1";
const EXPECTED_TAGS_GATEWAY_OTHER_VALUE = "bench-expected-tags-admin-v1";
const EXPECTED_TAGS_MISMATCH_CODE = "TAG_MISMATCH";

/**
 * `verifyAllLabels` with `expectedTags` steady
 * state: the per-label tag-pinning form a multi-party
 * receiver uses when each signer must bind its
 * signature to its own application protocol (the
 * merchant signature belongs to the payment protocol,
 * the gateway signature to the settlement protocol) —
 * every measured call runs the per-label map
 * resolution and the post-cryptographic
 * `tag === expectedTag` comparison for each label,
 * which the plain `verifyAllLabels` row above never
 * pays, because it passes no expectation. One
 * measured op verifies two dual-label fixtures: the
 * fully pinned dual (both labels ok, each tag echoed
 * at its pinned value) and the
 * differently-tagged-gateway dual (merchant still ok
 * while the gateway label is exactly `TAG_MISMATCH`
 * with the pinned reason and its carried tag echoed,
 * proving the failure is the tag value rather than a
 * signature error and that one label's failure never
 * blocks the other label's verdict). Outside timing,
 * the fallback halves are pinned once: a label
 * missing from the map falls back to the global
 * `expectedTag` (the matching fallback passes and the
 * mismatching fallback fails exactly on the merchant
 * label while the mapped gateway label still
 * verifies), and the same dual verifies with no
 * option passed — the pinning is opt-in and the
 * default behaviour is unchanged. Zero network, zero
 * randomness in the measured assertions, no wall
 * clock (every verify instant is injected).
 */
function benchmarkVerifyAllExpectedTags(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantSigned = signRequest(fixture, {
    keyId: EXPECTED_TAGS_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: EXPECTED_TAGS_CREATED,
    tag: EXPECTED_TAGS_MERCHANT_VALUE,
  });
  const dual = addSignature(merchantSigned, {
    keyId: EXPECTED_TAGS_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: EXPECTED_TAGS_CREATED,
    tag: EXPECTED_TAGS_GATEWAY_VALUE,
  });
  const gatewayOtherTagSigned = signRequest(fixture, {
    keyId: EXPECTED_TAGS_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: EXPECTED_TAGS_CREATED,
    tag: EXPECTED_TAGS_MERCHANT_VALUE,
  });
  const dualGatewayOtherTag = addSignature(gatewayOtherTagSigned, {
    keyId: EXPECTED_TAGS_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: EXPECTED_TAGS_CREATED,
    tag: EXPECTED_TAGS_GATEWAY_OTHER_VALUE,
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: EXPECTED_TAGS_CREATED,
    expectedTags: {
      merchant: EXPECTED_TAGS_MERCHANT_VALUE,
      gateway: EXPECTED_TAGS_GATEWAY_VALUE,
    },
  };
  const assertDual = (where: string): void => {
    const accepted = verifyAllLabels(dual, verifyOpts);
    if (
      accepted.length !== 2 ||
      accepted[0]?.label !== "merchant" ||
      !accepted[0]?.ok ||
      accepted[0]?.tag !== EXPECTED_TAGS_MERCHANT_VALUE ||
      accepted[1]?.label !== "gateway" ||
      !accepted[1]?.ok ||
      accepted[1]?.tag !== EXPECTED_TAGS_GATEWAY_VALUE
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with expectedTags (${where}, fully pinned dual) gave ${JSON.stringify(accepted)}`,
      );
    const mismatched = verifyAllLabels(dualGatewayOtherTag, verifyOpts);
    if (
      mismatched.length !== 2 ||
      mismatched[0]?.label !== "merchant" ||
      !mismatched[0]?.ok ||
      mismatched[0]?.tag !== EXPECTED_TAGS_MERCHANT_VALUE ||
      mismatched[1]?.label !== "gateway" ||
      mismatched[1]?.ok ||
      mismatched[1]?.code !== EXPECTED_TAGS_MISMATCH_CODE ||
      mismatched[1]?.reason !==
        `tag mismatch: expected "${EXPECTED_TAGS_GATEWAY_VALUE}", got "${EXPECTED_TAGS_GATEWAY_OTHER_VALUE}"` ||
      mismatched[1]?.tag !== EXPECTED_TAGS_GATEWAY_OTHER_VALUE
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with expectedTags (${where}, differently-tagged-gateway dual) gave ${JSON.stringify(mismatched)}`,
      );
  };

  // Outside timing: both fixtures self-check under the
  // per-label pinning before any timing starts.
  assertDual("outside timing");

  // Outside timing: a label missing from the map falls
  // back to the global `expectedTag` — the matching
  // fallback passes on both labels.
  const fallbackMatch = verifyAllLabels(dual, {
    keys,
    now: EXPECTED_TAGS_CREATED,
    expectedTags: { gateway: EXPECTED_TAGS_GATEWAY_VALUE },
    expectedTag: EXPECTED_TAGS_MERCHANT_VALUE,
  });
  if (
    fallbackMatch.length !== 2 ||
    fallbackMatch.some((r) => !r.ok) ||
    fallbackMatch[0]?.tag !== EXPECTED_TAGS_MERCHANT_VALUE ||
    fallbackMatch[1]?.tag !== EXPECTED_TAGS_GATEWAY_VALUE
  )
    throw new Error(
      `benchmark self-check failed: unmapped-label global fallback (match) gave ${JSON.stringify(fallbackMatch)}`,
    );

  // Outside timing: the same fallback with a global
  // expectation the merchant tag does not meet fails
  // exactly on the merchant label while the mapped
  // gateway label still verifies.
  const fallbackMismatch = verifyAllLabels(dual, {
    keys,
    now: EXPECTED_TAGS_CREATED,
    expectedTags: { gateway: EXPECTED_TAGS_GATEWAY_VALUE },
    expectedTag: EXPECTED_TAGS_GATEWAY_OTHER_VALUE,
  });
  if (
    fallbackMismatch.length !== 2 ||
    fallbackMismatch[0]?.label !== "merchant" ||
    fallbackMismatch[0]?.ok ||
    fallbackMismatch[0]?.code !== EXPECTED_TAGS_MISMATCH_CODE ||
    fallbackMismatch[1]?.label !== "gateway" ||
    !fallbackMismatch[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: unmapped-label global fallback (mismatch) gave ${JSON.stringify(fallbackMismatch)}`,
    );

  // Outside timing: with no option the same dual
  // verifies — the pinning is opt-in and the default
  // behaviour is unchanged.
  const defaulted = verifyAllLabels(dual, {
    keys,
    now: EXPECTED_TAGS_CREATED,
  });
  if (defaulted.length !== 2 || defaulted.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: pinned dual default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels`
 * maxSignatureAgeSecByLabel benchmark: two ed25519 key
 * pairs (generated once, outside timing), one dual-label
 * fixture signed outside timing with `created` pinned
 * 120s before the verifier's injected `now` under two
 * pinned keyids (merchant / gateway, the canonical
 * multi-party labels), and per-label freshness windows
 * (merchant 60s, gateway 3600s) in
 * `maxSignatureAgeSecByLabel`, so the same-age
 * signatures split: the merchant signature is stale
 * under its own window while the gateway signature is
 * fresh under its own.
 */
const MAX_AGE_BY_LABEL_CREATED = 1_700_000_000;
const MAX_AGE_BY_LABEL_NOW = MAX_AGE_BY_LABEL_CREATED + 120;
const MAX_AGE_BY_LABEL_MERCHANT_KID = "bench-max-age-by-label-merchant-1";
const MAX_AGE_BY_LABEL_GATEWAY_KID = "bench-max-age-by-label-gateway-1";
const MAX_AGE_BY_LABEL_MERCHANT_WINDOW = 60;
const MAX_AGE_BY_LABEL_GATEWAY_WINDOW = 3600;
const MAX_AGE_BY_LABEL_MISMATCH_CODE = "SIGNATURE_TOO_OLD";

/**
 * `verifyAllLabels` with `maxSignatureAgeSecByLabel`
 * steady state: the per-label freshness-window form a
 * multi-party receiver uses when each signer must bound
 * its own signature differently (the merchant signature
 * is only trusted for a minute, the gateway signature
 * for an hour) — every measured call runs the
 * per-label map resolution and the post-cryptographic
 * age comparison for each label, which the plain
 * `verifyAllLabels` row above never pays, because it
 * passes no window. One measured op verifies the split
 * dual: the merchant label is exactly
 * `SIGNATURE_TOO_OLD` with the pinned reason and the
 * gateway label still verifies, proving one label's
 * staleness never blocks the other label's verdict.
 * Outside timing, the fallback halves are pinned once:
 * a label missing from the map falls back to the global
 * `maxSignatureAgeSec` (the matching fallback passes on
 * both labels and the mismatching fallback fails
 * exactly on the unmapped gateway label while the
 * mapped merchant label still verifies), and the same
 * dual verifies with no option passed — the window is
 * opt-in and the default behaviour is unchanged. Zero
 * network, zero randomness in the measured assertions,
 * no wall clock (every verify instant is injected).
 */
function benchmarkVerifyAllMaxSignatureAgeSecByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantSigned = signRequest(fixture, {
    keyId: MAX_AGE_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: MAX_AGE_BY_LABEL_CREATED,
  });
  const dual = addSignature(merchantSigned, {
    keyId: MAX_AGE_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: MAX_AGE_BY_LABEL_CREATED,
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: MAX_AGE_BY_LABEL_NOW,
    maxSignatureAgeSecByLabel: {
      merchant: MAX_AGE_BY_LABEL_MERCHANT_WINDOW,
      gateway: MAX_AGE_BY_LABEL_GATEWAY_WINDOW,
    },
  };
  const assertDual = (where: string): void => {
    const split = verifyAllLabels(dual, verifyOpts);
    if (
      split.length !== 2 ||
      split[0]?.label !== "merchant" ||
      split[0]?.ok ||
      split[0]?.code !== MAX_AGE_BY_LABEL_MISMATCH_CODE ||
      split[0]?.reason !==
        `signature is too old: created 120s ago, older than maxSignatureAgeSec=${MAX_AGE_BY_LABEL_MERCHANT_WINDOW}` ||
      split[1]?.label !== "gateway" ||
      !split[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with maxSignatureAgeSecByLabel (${where}, split dual) gave ${JSON.stringify(split)}`,
      );
  };

  // Outside timing: the split dual self-checks under the
  // per-label windows before any timing starts.
  assertDual("outside timing");

  // Outside timing: a label missing from the map falls
  // back to the global `maxSignatureAgeSec` — the
  // matching fallback passes on both labels.
  const fallbackMatch = verifyAllLabels(dual, {
    keys,
    now: MAX_AGE_BY_LABEL_NOW,
    maxSignatureAgeSecByLabel: {
      merchant: MAX_AGE_BY_LABEL_GATEWAY_WINDOW,
    },
    maxSignatureAgeSec: MAX_AGE_BY_LABEL_GATEWAY_WINDOW,
  });
  if (
    fallbackMatch.length !== 2 ||
    fallbackMatch.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: unmapped-label global fallback (match) gave ${JSON.stringify(fallbackMatch)}`,
    );

  // Outside timing: the same fallback with a global
  // window the gateway age does not meet fails exactly
  // on the unmapped gateway label while the mapped
  // merchant label still verifies.
  const fallbackMismatch = verifyAllLabels(dual, {
    keys,
    now: MAX_AGE_BY_LABEL_NOW,
    maxSignatureAgeSecByLabel: {
      merchant: MAX_AGE_BY_LABEL_GATEWAY_WINDOW,
    },
    maxSignatureAgeSec: MAX_AGE_BY_LABEL_MERCHANT_WINDOW,
  });
  if (
    fallbackMismatch.length !== 2 ||
    fallbackMismatch[0]?.label !== "merchant" ||
    !fallbackMismatch[0]?.ok ||
    fallbackMismatch[1]?.label !== "gateway" ||
    fallbackMismatch[1]?.ok ||
    fallbackMismatch[1]?.code !== MAX_AGE_BY_LABEL_MISMATCH_CODE ||
    fallbackMismatch[1]?.reason !==
      `signature is too old: created 120s ago, older than maxSignatureAgeSec=${MAX_AGE_BY_LABEL_MERCHANT_WINDOW}`
  )
    throw new Error(
      `benchmark self-check failed: unmapped-label global fallback (mismatch) gave ${JSON.stringify(fallbackMismatch)}`,
    );

  // Outside timing: with no option the same dual
  // verifies — the window is opt-in and the default
  // behaviour is unchanged.
  const defaulted = verifyAllLabels(dual, {
    keys,
    now: MAX_AGE_BY_LABEL_NOW,
  });
  if (defaulted.length !== 2 || defaulted.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: split dual default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels`
 * requireNonceByLabel x maxSignatureAgeSecByLabel benchmark: two
 * ed25519 key pairs (generated once, outside timing), two dual-label
 * fixtures signed outside timing with `created` pinned under two
 * pinned keyids (merchant / gateway, the canonical multi-party
 * labels) — the merchant label signed once with a pinned nonce and
 * once without one, the gateway label signed without a nonce in
 * both — and per-label options that combine both maps (merchant
 * window 60s, gateway window 3600s in
 * `maxSignatureAgeSecByLabel`; merchant nonce required in
 * `requireNonceByLabel`, gateway mapped to neither), so the same
 * merchant signature can fail on either dimension while the
 * gateway label still verifies.
 */
const REQUIRE_NONCE_MAX_AGE_BY_LABEL_CREATED = 1_700_000_000;
const REQUIRE_NONCE_MAX_AGE_BY_LABEL_FRESH_NOW =
  REQUIRE_NONCE_MAX_AGE_BY_LABEL_CREATED + 30;
const REQUIRE_NONCE_MAX_AGE_BY_LABEL_OLD_NOW =
  REQUIRE_NONCE_MAX_AGE_BY_LABEL_CREATED + 300;
const REQUIRE_NONCE_MAX_AGE_BY_LABEL_MERCHANT_KID =
  "bench-require-nonce-max-age-by-label-merchant-1";
const REQUIRE_NONCE_MAX_AGE_BY_LABEL_GATEWAY_KID =
  "bench-require-nonce-max-age-by-label-gateway-1";
const REQUIRE_NONCE_MAX_AGE_BY_LABEL_VALUE =
  "bench-require-nonce-max-age-by-label-1";
const REQUIRE_NONCE_MAX_AGE_BY_LABEL_MERCHANT_WINDOW = 60;
const REQUIRE_NONCE_MAX_AGE_BY_LABEL_GATEWAY_WINDOW = 3600;
const REQUIRE_NONCE_MAX_AGE_BY_LABEL_MISSING_NONCE_CODE = "MISSING_NONCE";
const REQUIRE_NONCE_MAX_AGE_BY_LABEL_MISSING_NONCE_REASON =
  "signature carries no `nonce` but requireNonce is set";
const REQUIRE_NONCE_MAX_AGE_BY_LABEL_TOO_OLD_CODE = "SIGNATURE_TOO_OLD";
const REQUIRE_NONCE_MAX_AGE_BY_LABEL_TOO_OLD_REASON =
  `signature is too old: created 300s ago, older than maxSignatureAgeSec=${REQUIRE_NONCE_MAX_AGE_BY_LABEL_MERCHANT_WINDOW}`;

/**
 * `verifyAllLabels` with `requireNonceByLabel` plus
 * `maxSignatureAgeSecByLabel` steady state: the combined
 * per-label form a multi-party receiver uses when one signer
 * must both carry a nonce and stay fresh (the merchant
 * signature is only trusted for a minute and only with a
 * nonce; the gateway signature carries neither requirement)
 * — every measured call runs both per-label map resolutions
 * and both post-cryptographic checks for each label, which
 * neither single-map row above ever pays together. One
 * measured op verifies four duals: the fresh nonce-carrying
 * dual (both labels ok, merchant nonce returned); the fresh
 * nonce-less-merchant dual (merchant exactly `MISSING_NONCE`
 * with the pinned reason while the gateway still verifies,
 * proving the nonce check fires only inside the window);
 * the old nonce-carrying dual (merchant exactly
 * `SIGNATURE_TOO_OLD` with the pinned reason while the
 * gateway still verifies, proving the window check fires
 * even when a nonce is present); and the old
 * nonce-less-merchant dual (merchant exactly
 * `SIGNATURE_TOO_OLD`, pinning that the age check precedes
 * the nonce-presence check — the precedence backlog #642
 * tested — while the gateway still verifies). Outside
 * timing, the opt-in halves are pinned once: the same old
 * nonce-less dual verifies with no option passed, and an
 * explicit `merchant: false` map entry lets the fresh
 * nonce-less merchant label through. Zero network, zero
 * randomness in the measured assertions, no wall clock
 * (every verify instant is injected).
 */
function benchmarkVerifyAllRequireNonceMaxAgeByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantWithNonceSigned = signRequest(fixture, {
    keyId: REQUIRE_NONCE_MAX_AGE_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: REQUIRE_NONCE_MAX_AGE_BY_LABEL_CREATED,
    nonce: REQUIRE_NONCE_MAX_AGE_BY_LABEL_VALUE,
  });
  const dualWithNonce = addSignature(merchantWithNonceSigned, {
    keyId: REQUIRE_NONCE_MAX_AGE_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: REQUIRE_NONCE_MAX_AGE_BY_LABEL_CREATED,
  });
  const merchantWithoutNonceSigned = signRequest(fixture, {
    keyId: REQUIRE_NONCE_MAX_AGE_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: REQUIRE_NONCE_MAX_AGE_BY_LABEL_CREATED,
  });
  const dualWithoutNonce = addSignature(merchantWithoutNonceSigned, {
    keyId: REQUIRE_NONCE_MAX_AGE_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: REQUIRE_NONCE_MAX_AGE_BY_LABEL_CREATED,
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = (now: number) => ({
    keys,
    now,
    maxSignatureAgeSecByLabel: {
      merchant: REQUIRE_NONCE_MAX_AGE_BY_LABEL_MERCHANT_WINDOW,
      gateway: REQUIRE_NONCE_MAX_AGE_BY_LABEL_GATEWAY_WINDOW,
    },
    requireNonceByLabel: { merchant: true },
  });
  const assertAll = (where: string): void => {
    const freshAccepted = verifyAllLabels(
      dualWithNonce,
      verifyOpts(REQUIRE_NONCE_MAX_AGE_BY_LABEL_FRESH_NOW),
    );
    if (
      freshAccepted.length !== 2 ||
      freshAccepted[0]?.label !== "merchant" ||
      !freshAccepted[0]?.ok ||
      freshAccepted[0]?.nonce !== REQUIRE_NONCE_MAX_AGE_BY_LABEL_VALUE ||
      freshAccepted[1]?.label !== "gateway" ||
      !freshAccepted[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireNonceByLabel x maxSignatureAgeSecByLabel (${where}, fresh nonce-carrying dual) gave ${JSON.stringify(freshAccepted)}`,
      );
    const freshRejected = verifyAllLabels(
      dualWithoutNonce,
      verifyOpts(REQUIRE_NONCE_MAX_AGE_BY_LABEL_FRESH_NOW),
    );
    if (
      freshRejected.length !== 2 ||
      freshRejected[0]?.label !== "merchant" ||
      freshRejected[0]?.ok ||
      freshRejected[0]?.code !==
        REQUIRE_NONCE_MAX_AGE_BY_LABEL_MISSING_NONCE_CODE ||
      freshRejected[0]?.reason !==
        REQUIRE_NONCE_MAX_AGE_BY_LABEL_MISSING_NONCE_REASON ||
      freshRejected[1]?.label !== "gateway" ||
      !freshRejected[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireNonceByLabel x maxSignatureAgeSecByLabel (${where}, fresh nonce-less-merchant dual) gave ${JSON.stringify(freshRejected)}`,
      );
    const oldWithNonce = verifyAllLabels(
      dualWithNonce,
      verifyOpts(REQUIRE_NONCE_MAX_AGE_BY_LABEL_OLD_NOW),
    );
    if (
      oldWithNonce.length !== 2 ||
      oldWithNonce[0]?.label !== "merchant" ||
      oldWithNonce[0]?.ok ||
      oldWithNonce[0]?.code !==
        REQUIRE_NONCE_MAX_AGE_BY_LABEL_TOO_OLD_CODE ||
      oldWithNonce[0]?.reason !==
        REQUIRE_NONCE_MAX_AGE_BY_LABEL_TOO_OLD_REASON ||
      oldWithNonce[1]?.label !== "gateway" ||
      !oldWithNonce[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireNonceByLabel x maxSignatureAgeSecByLabel (${where}, old nonce-carrying dual) gave ${JSON.stringify(oldWithNonce)}`,
      );
    const oldWithoutNonce = verifyAllLabels(
      dualWithoutNonce,
      verifyOpts(REQUIRE_NONCE_MAX_AGE_BY_LABEL_OLD_NOW),
    );
    if (
      oldWithoutNonce.length !== 2 ||
      oldWithoutNonce[0]?.label !== "merchant" ||
      oldWithoutNonce[0]?.ok ||
      oldWithoutNonce[0]?.code !==
        REQUIRE_NONCE_MAX_AGE_BY_LABEL_TOO_OLD_CODE ||
      oldWithoutNonce[0]?.reason !==
        REQUIRE_NONCE_MAX_AGE_BY_LABEL_TOO_OLD_REASON ||
      oldWithoutNonce[1]?.label !== "gateway" ||
      !oldWithoutNonce[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireNonceByLabel x maxSignatureAgeSecByLabel (${where}, old nonce-less-merchant dual) gave ${JSON.stringify(oldWithoutNonce)}`,
      );
  };

  // Outside timing: all four duals self-check under the combined
  // per-label options before any timing starts.
  assertAll("outside timing");

  // Outside timing: with no option the same old nonce-less dual
  // verifies — both requirements are opt-in and the default
  // behaviour is unchanged.
  const defaulted = verifyAllLabels(dualWithoutNonce, {
    keys,
    now: REQUIRE_NONCE_MAX_AGE_BY_LABEL_OLD_NOW,
  });
  if (defaulted.length !== 2 || defaulted.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: old nonce-less dual default gave ${JSON.stringify(defaulted)}`,
    );

  // Outside timing: an explicit `merchant: false` map entry
  // likewise lets the fresh nonce-less merchant label through
  // — the map entry, not the label name, drives the check.
  const optedOut = verifyAllLabels(dualWithoutNonce, {
    keys,
    now: REQUIRE_NONCE_MAX_AGE_BY_LABEL_FRESH_NOW,
    maxSignatureAgeSecByLabel: {
      merchant: REQUIRE_NONCE_MAX_AGE_BY_LABEL_MERCHANT_WINDOW,
      gateway: REQUIRE_NONCE_MAX_AGE_BY_LABEL_GATEWAY_WINDOW,
    },
    requireNonceByLabel: { merchant: false },
  });
  if (optedOut.length !== 2 || optedOut.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: fresh nonce-less merchant:false gave ${JSON.stringify(optedOut)}`,
    );

  return measure(() => {
    assertAll("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels`
 * candidateKeysByLabel x requireTagByLabel benchmark: four ed25519
 * key pairs (merchant old / new / retired plus a static gateway,
 * generated once, outside timing), four dual-label fixtures signed
 * outside timing with `created` pinned under four pinned keyids
 * (merchant old / new / retired, gateway static — the canonical
 * multi-party labels), and the verifier's injected `now` at the
 * `created` instant. The merchant label is mapped in
 * `candidateKeysByLabel` to [old, new] (the retired key is
 * deliberately absent) and the gateway label resolves through the
 * disjoint `keys` map — the disjoint per-label key sources the
 * combination test (#618) pins, so no mutual-exclusion error
 * fires. The tag requirement is global (`requireTag: true`) with
 * an explicit per-label opt-out for the gateway
 * (`requireTagByLabel: { gateway: false }`), the tag-less
 * legacy gateway shape, so the same merchant signature can fail
 * on either dimension while the gateway label still verifies.
 */
const CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_CREATED = 1_700_000_000;
const CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MERCHANT_OLD_KID =
  "bench-candidate-keys-require-tag-merchant-old";
const CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MERCHANT_NEW_KID =
  "bench-candidate-keys-require-tag-merchant-new";
const CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MERCHANT_RETIRED_KID =
  "bench-candidate-keys-require-tag-merchant-retired";
const CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_GATEWAY_KID =
  "bench-candidate-keys-require-tag-gateway-1";
const CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_TAG_VALUE =
  "bench-candidate-keys-require-tag-v1";
const CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MISSING_TAG_CODE =
  "MISSING_TAG";
const CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MISSING_TAG_REASON =
  "signature carries no `tag` but requireTag is set";
const CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_SIGNATURE_MISMATCH_CODE =
  "SIGNATURE_MISMATCH";

/**
 * `verifyAllLabels` with `candidateKeysByLabel` plus
 * `requireTag` / `requireTagByLabel` steady state: the combined
 * per-label form a multi-party receiver uses when the merchant
 * rotates keys on its own schedule while each signature must
 * carry a tag, except a tag-less legacy gateway that keeps
 * verifying through its explicit opt-out — every measured call
 * runs the per-label map resolutions, the ordered candidate walk
 * for the merchant, and the post-cryptographic tag-presence check
 * for both labels, which neither single-map row above pays
 * together. One measured op verifies four duals: the new-key
 * tagged dual (both labels ok, merchant tag returned, merchant
 * keyId echoing the new keyid, the merchant found at the second
 * candidate, proving the walk actually reaches past the stale
 * entry); the old-key tagged dual (both labels ok, merchant
 * keyId echoing the old keyid, proving the rotation window still
 * accepts the outgoing key); the new-key tag-less-merchant dual
 * (merchant exactly `MISSING_TAG` with the pinned reason while
 * the gateway still verifies, proving the tag check fires only
 * after the crypto walk passes — a valid rotated key with no tag
 * fails on the tag, not the key); and the retired-key tagged
 * dual (merchant exactly `SIGNATURE_MISMATCH` while the gateway
 * still verifies, proving a tag cannot rescue a key the rotation
 * list no longer contains). Outside timing, the opt-in halves
 * are pinned once: the same tag-less dual verifies with no tag
 * option passed, an explicit `merchant: false` map entry lets
 * the tag-less merchant through, and dropping the gateway
 * opt-out makes the global flag reject the tag-less gateway
 * (merchant still ok) — proving the gateway pass above is the
 * opt-out, not the global flag ignoring the gateway. Zero
 * network, zero randomness in the measured assertions, no wall
 * clock (every verify instant is injected).
 */
function benchmarkVerifyAllCandidateKeysRequireTagByLabel(): number {
  const {
    publicKey: merchantOldPublic,
    privateKey: merchantOldPrivate,
  } = generateEd25519KeyPair();
  const {
    publicKey: merchantNewPublic,
    privateKey: merchantNewPrivate,
  } = generateEd25519KeyPair();
  const { privateKey: merchantRetiredPrivate } =
    generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantNewTaggedSigned = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MERCHANT_NEW_KID,
    alg: "ed25519",
    key: merchantNewPrivate,
    label: "merchant",
    created: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_CREATED,
    tag: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_TAG_VALUE,
  });
  const dualNewTagged = addSignature(merchantNewTaggedSigned, {
    keyId: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_CREATED,
  });
  const merchantOldTaggedSigned = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MERCHANT_OLD_KID,
    alg: "ed25519",
    key: merchantOldPrivate,
    label: "merchant",
    created: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_CREATED,
    tag: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_TAG_VALUE,
  });
  const dualOldTagged = addSignature(merchantOldTaggedSigned, {
    keyId: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_CREATED,
  });
  const merchantNewUntaggedSigned = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MERCHANT_NEW_KID,
    alg: "ed25519",
    key: merchantNewPrivate,
    label: "merchant",
    created: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_CREATED,
  });
  const dualNewUntagged = addSignature(merchantNewUntaggedSigned, {
    keyId: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_CREATED,
  });
  const merchantRetiredTaggedSigned = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MERCHANT_RETIRED_KID,
    alg: "ed25519",
    key: merchantRetiredPrivate,
    label: "merchant",
    created: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_CREATED,
    tag: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_TAG_VALUE,
  });
  const dualRetiredTagged = addSignature(merchantRetiredTaggedSigned, {
    keyId: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_CREATED,
  });
  const verifyOpts = {
    now: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_CREATED,
    candidateKeysByLabel: {
      merchant: [merchantOldPublic, merchantNewPublic],
    },
    keys: { gateway: gatewayPublic },
    requireTag: true,
    requireTagByLabel: { gateway: false },
  };
  const assertAll = (where: string): void => {
    const newTagged = verifyAllLabels(dualNewTagged, verifyOpts);
    if (
      newTagged.length !== 2 ||
      newTagged[0]?.label !== "merchant" ||
      !newTagged[0]?.ok ||
      newTagged[0]?.tag !==
        CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_TAG_VALUE ||
      newTagged[0]?.keyId !==
        CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MERCHANT_NEW_KID ||
      newTagged[1]?.label !== "gateway" ||
      !newTagged[1]?.ok ||
      newTagged[1]?.tag !== undefined
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysByLabel x requireTagByLabel (${where}, new-key tagged dual) gave ${JSON.stringify(newTagged)}`,
      );
    const oldTagged = verifyAllLabels(dualOldTagged, verifyOpts);
    if (
      oldTagged.length !== 2 ||
      oldTagged[0]?.label !== "merchant" ||
      !oldTagged[0]?.ok ||
      oldTagged[0]?.keyId !==
        CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MERCHANT_OLD_KID ||
      oldTagged[1]?.label !== "gateway" ||
      !oldTagged[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysByLabel x requireTagByLabel (${where}, old-key tagged dual) gave ${JSON.stringify(oldTagged)}`,
      );
    const newUntagged = verifyAllLabels(dualNewUntagged, verifyOpts);
    if (
      newUntagged.length !== 2 ||
      newUntagged[0]?.label !== "merchant" ||
      newUntagged[0]?.ok ||
      newUntagged[0]?.code !==
        CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MISSING_TAG_CODE ||
      newUntagged[0]?.reason !==
        CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MISSING_TAG_REASON ||
      newUntagged[1]?.label !== "gateway" ||
      !newUntagged[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysByLabel x requireTagByLabel (${where}, new-key tag-less-merchant dual) gave ${JSON.stringify(newUntagged)}`,
      );
    const retiredTagged = verifyAllLabels(dualRetiredTagged, verifyOpts);
    if (
      retiredTagged.length !== 2 ||
      retiredTagged[0]?.label !== "merchant" ||
      retiredTagged[0]?.ok ||
      retiredTagged[0]?.code !==
        CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_SIGNATURE_MISMATCH_CODE ||
      retiredTagged[1]?.label !== "gateway" ||
      !retiredTagged[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysByLabel x requireTagByLabel (${where}, retired-key tagged dual) gave ${JSON.stringify(retiredTagged)}`,
      );
  };

  // Outside timing: all four duals self-check under the combined
  // per-label options before any timing starts.
  assertAll("outside timing");

  // Outside timing: with no tag option the same tag-less dual
  // verifies — both the global requirement and the per-label
  // opt-out are opt-in and the default behaviour is unchanged.
  const defaulted = verifyAllLabels(dualNewUntagged, {
    now: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_CREATED,
    candidateKeysByLabel: {
      merchant: [merchantOldPublic, merchantNewPublic],
    },
    keys: { gateway: gatewayPublic },
  });
  if (defaulted.length !== 2 || defaulted.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: tag-less dual default gave ${JSON.stringify(defaulted)}`,
    );

  // Outside timing: an explicit `merchant: false` map entry
  // likewise lets the tag-less merchant label through — the
  // map entry, not the label name, drives the check.
  const optedOut = verifyAllLabels(dualNewUntagged, {
    ...verifyOpts,
    requireTagByLabel: { merchant: false, gateway: false },
  });
  if (optedOut.length !== 2 || optedOut.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: tag-less merchant:false gave ${JSON.stringify(optedOut)}`,
    );

  // Outside timing: without the gateway opt-out, the global
  // flag rejects the tag-less gateway too — the gateway pass
  // in the measured duals is the opt-out, not the global flag
  // ignoring the gateway.
  const noOptOut = verifyAllLabels(dualNewTagged, {
    now: CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_CREATED,
    candidateKeysByLabel: {
      merchant: [merchantOldPublic, merchantNewPublic],
    },
    keys: { gateway: gatewayPublic },
    requireTag: true,
  });
  if (
    noOptOut.length !== 2 ||
    noOptOut[0]?.label !== "merchant" ||
    !noOptOut[0]?.ok ||
    noOptOut[1]?.label !== "gateway" ||
    noOptOut[1]?.ok ||
    noOptOut[1]?.code !==
      CANDIDATE_KEYS_REQUIRE_TAG_BY_LABEL_MISSING_TAG_CODE
  )
    throw new Error(
      `benchmark self-check failed: tagged dual without gateway opt-out gave ${JSON.stringify(noOptOut)}`,
    );

  return measure(() => {
    assertAll("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels`
 * clockSkewToleranceSecByLabel benchmark: two ed25519 key
 * pairs (generated once, outside timing), one dual-label
 * fixture signed outside timing with `created` pinned
 * 120s ahead of the verifier's injected `now` under two
 * pinned keyids (merchant / gateway, the canonical
 * multi-party labels), and per-label clock-skew
 * tolerances (merchant 5s, gateway 300s) in
 * `clockSkewToleranceSecByLabel`, so the same-ahead
 * signatures split: the merchant signature is too far
 * in the future under its own tolerance while the
 * gateway signature is within its own.
 */
const CLOCK_SKEW_BY_LABEL_NOW = 1_700_000_000;
const CLOCK_SKEW_BY_LABEL_CREATED = CLOCK_SKEW_BY_LABEL_NOW + 120;
const CLOCK_SKEW_BY_LABEL_MERCHANT_KID =
  "bench-clock-skew-by-label-merchant-1";
const CLOCK_SKEW_BY_LABEL_GATEWAY_KID =
  "bench-clock-skew-by-label-gateway-1";
const CLOCK_SKEW_BY_LABEL_MERCHANT_TOLERANCE = 5;
const CLOCK_SKEW_BY_LABEL_GATEWAY_TOLERANCE = 300;
const CLOCK_SKEW_BY_LABEL_MISMATCH_CODE = "CREATED_IN_FUTURE";
const CLOCK_SKEW_BY_LABEL_MISMATCH_REASON =
  "signature created in the future (clock skew)";

/**
 * `verifyAllLabels` with `clockSkewToleranceSecByLabel`
 * steady state: the per-label clock-skew form a
 * multi-party receiver uses when each signer clock may
 * run ahead by a different amount (the merchant clock
 * is trusted to stay within seconds, the gateway clock
 * may drift minutes) — every measured call runs the
 * per-label map resolution and the post-cryptographic
 * future-created comparison for each label, which the
 * plain `verifyAllLabels` row above never pays, because
 * it passes no tolerance map. One measured op verifies
 * the split dual: the merchant label is exactly
 * `CREATED_IN_FUTURE` with the pinned reason and the
 * gateway label still verifies, proving one label's
 * clock discipline never blocks the other label's
 * verdict. Outside timing, the fallback halves are
 * pinned once: a label missing from the map falls back
 * to the global `clockSkewToleranceSec` (the
 * merchant-only map under a wide global passes the
 * unmapped gateway while failing the mapped merchant,
 * and the gateway-only map under a narrow global fails
 * the unmapped merchant while passing the mapped
 * gateway), and the same dual under no option fails
 * on both labels — the 60s default is narrower than
 * the 120s skew, so the tolerance map is opt-in in
 * effect even though the default itself is non-zero.
 * Zero network, zero randomness in the measured
 * assertions, no wall clock (every verify instant is
 * injected).
 */
function benchmarkVerifyAllClockSkewToleranceSecByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantSigned = signRequest(fixture, {
    keyId: CLOCK_SKEW_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: CLOCK_SKEW_BY_LABEL_CREATED,
  });
  const dual = addSignature(merchantSigned, {
    keyId: CLOCK_SKEW_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: CLOCK_SKEW_BY_LABEL_CREATED,
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: CLOCK_SKEW_BY_LABEL_NOW,
    clockSkewToleranceSecByLabel: {
      merchant: CLOCK_SKEW_BY_LABEL_MERCHANT_TOLERANCE,
      gateway: CLOCK_SKEW_BY_LABEL_GATEWAY_TOLERANCE,
    },
  };
  const assertDual = (where: string): void => {
    const split = verifyAllLabels(dual, verifyOpts);
    if (
      split.length !== 2 ||
      split[0]?.label !== "merchant" ||
      split[0]?.ok ||
      split[0]?.code !== CLOCK_SKEW_BY_LABEL_MISMATCH_CODE ||
      split[0]?.reason !== CLOCK_SKEW_BY_LABEL_MISMATCH_REASON ||
      split[1]?.label !== "gateway" ||
      !split[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with clockSkewToleranceSecByLabel (${where}, split dual) gave ${JSON.stringify(split)}`,
      );
  };

  // Outside timing: the split dual self-checks under the
  // per-label tolerances before any timing starts.
  assertDual("outside timing");

  // Outside timing: a label missing from the map falls
  // back to the global `clockSkewToleranceSec` — the
  // merchant-only map under a wide global fails exactly
  // on the mapped merchant while the unmapped gateway
  // passes on the global tolerance.
  const fallbackMerchantOnly = verifyAllLabels(dual, {
    keys,
    now: CLOCK_SKEW_BY_LABEL_NOW,
    clockSkewToleranceSecByLabel: {
      merchant: CLOCK_SKEW_BY_LABEL_MERCHANT_TOLERANCE,
    },
    clockSkewToleranceSec: CLOCK_SKEW_BY_LABEL_GATEWAY_TOLERANCE,
  });
  if (
    fallbackMerchantOnly.length !== 2 ||
    fallbackMerchantOnly[0]?.label !== "merchant" ||
    fallbackMerchantOnly[0]?.ok ||
    fallbackMerchantOnly[0]?.code !==
      CLOCK_SKEW_BY_LABEL_MISMATCH_CODE ||
    fallbackMerchantOnly[0]?.reason !==
      CLOCK_SKEW_BY_LABEL_MISMATCH_REASON ||
    fallbackMerchantOnly[1]?.label !== "gateway" ||
    !fallbackMerchantOnly[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: unmapped-label global fallback (merchant-only map) gave ${JSON.stringify(fallbackMerchantOnly)}`,
    );

  // Outside timing: the same fallback in the other
  // direction — the gateway-only map under a narrow
  // global fails exactly on the unmapped merchant while
  // the mapped gateway passes on its own tolerance.
  const fallbackGatewayOnly = verifyAllLabels(dual, {
    keys,
    now: CLOCK_SKEW_BY_LABEL_NOW,
    clockSkewToleranceSecByLabel: {
      gateway: CLOCK_SKEW_BY_LABEL_GATEWAY_TOLERANCE,
    },
    clockSkewToleranceSec: CLOCK_SKEW_BY_LABEL_MERCHANT_TOLERANCE,
  });
  if (
    fallbackGatewayOnly.length !== 2 ||
    fallbackGatewayOnly[0]?.label !== "merchant" ||
    fallbackGatewayOnly[0]?.ok ||
    fallbackGatewayOnly[0]?.code !==
      CLOCK_SKEW_BY_LABEL_MISMATCH_CODE ||
    fallbackGatewayOnly[0]?.reason !==
      CLOCK_SKEW_BY_LABEL_MISMATCH_REASON ||
    fallbackGatewayOnly[1]?.label !== "gateway" ||
    !fallbackGatewayOnly[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: unmapped-label global fallback (gateway-only map) gave ${JSON.stringify(fallbackGatewayOnly)}`,
    );

  // Outside timing: with no option the same dual fails
  // on both labels — the 60s default tolerance covers
  // neither 120s-ahead signature.
  const defaulted = verifyAllLabels(dual, {
    keys,
    now: CLOCK_SKEW_BY_LABEL_NOW,
  });
  if (
    defaulted.length !== 2 ||
    defaulted.some((r) => r.ok) ||
    defaulted.some((r) => r.code !== CLOCK_SKEW_BY_LABEL_MISMATCH_CODE)
  )
    throw new Error(
      `benchmark self-check failed: split dual default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels`
 * expiredToleranceSecByLabel benchmark: two ed25519 key
 * pairs (generated once, outside timing), one dual-label
 * fixture signed outside timing with `created` pinned
 * 3600s before the verifier's injected `now` and
 * `expires` pinned 60s before it under two pinned
 * keyids (merchant / gateway, the canonical multi-party
 * labels), and per-label expiry-grace tolerances
 * (merchant 0s, gateway 120s) in
 * `expiredToleranceSecByLabel`, so the same-expired
 * signatures split: the merchant signature is already
 * past `expires` under its own tolerance while the
 * gateway signature is still within its own grace.
 */
const EXPIRED_TOLERANCE_BY_LABEL_NOW = 1_700_000_000;
const EXPIRED_TOLERANCE_BY_LABEL_CREATED =
  EXPIRED_TOLERANCE_BY_LABEL_NOW - 3600;
const EXPIRED_TOLERANCE_BY_LABEL_EXPIRES =
  EXPIRED_TOLERANCE_BY_LABEL_NOW - 60;
const EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_KID =
  "bench-expired-tolerance-by-label-merchant-1";
const EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_KID =
  "bench-expired-tolerance-by-label-gateway-1";
const EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_TOLERANCE = 0;
const EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_TOLERANCE = 120;
const EXPIRED_TOLERANCE_BY_LABEL_MISMATCH_CODE = "EXPIRED";
const EXPIRED_TOLERANCE_BY_LABEL_MISMATCH_REASON = "signature expired";

/**
 * `verifyAllLabels` with `expiredToleranceSecByLabel`
 * steady state: the per-label expiry-grace form a
 * multi-party receiver uses when each signer must be
 * granted a different grace window past `expires`
 * (the merchant grace is zero — an expired merchant
 * signature is dead at once — while the gateway grace
 * absorbs clock lag and retries) — every measured call
 * runs the per-label map resolution and the
 * post-cryptographic expiry comparison for each label,
 * which the plain `verifyAllLabels` row above never
 * pays, because it passes no tolerance map. One
 * measured op verifies the split dual: the merchant
 * label is exactly `EXPIRED` with the pinned reason
 * and the gateway label still verifies, proving one
 * label's expiry never blocks the other label's
 * verdict. Outside timing, the boundary and fallback
 * halves are pinned once: both labels at exactly 60s
 * tolerance pass (the expiry check is strict-greater,
 * so `now` equal to `expires + tolerance` is still
 * live); a label missing from the map falls back to
 * the global `expiredToleranceSec` (the merchant-only
 * map under a wide global passes the unmapped gateway
 * while failing the mapped merchant, and the
 * gateway-only map under a narrow global fails the
 * unmapped merchant while passing the mapped gateway);
 * and the same dual under no option fails on both
 * labels — the 0s default grace covers neither
 * 60s-expired signature. Zero network, zero randomness
 * in the measured assertions, no wall clock (every
 * verify instant is injected).
 */
function benchmarkVerifyAllExpiredToleranceSecByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantSigned = signRequest(fixture, {
    keyId: EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: EXPIRED_TOLERANCE_BY_LABEL_CREATED,
    expires: EXPIRED_TOLERANCE_BY_LABEL_EXPIRES,
  });
  const dual = addSignature(merchantSigned, {
    keyId: EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: EXPIRED_TOLERANCE_BY_LABEL_CREATED,
    expires: EXPIRED_TOLERANCE_BY_LABEL_EXPIRES,
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: EXPIRED_TOLERANCE_BY_LABEL_NOW,
    expiredToleranceSecByLabel: {
      merchant: EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_TOLERANCE,
      gateway: EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_TOLERANCE,
    },
  };
  const assertDual = (where: string): void => {
    const split = verifyAllLabels(dual, verifyOpts);
    if (
      split.length !== 2 ||
      split[0]?.label !== "merchant" ||
      split[0]?.ok ||
      split[0]?.code !== EXPIRED_TOLERANCE_BY_LABEL_MISMATCH_CODE ||
      split[0]?.reason !== EXPIRED_TOLERANCE_BY_LABEL_MISMATCH_REASON ||
      split[1]?.label !== "gateway" ||
      !split[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with expiredToleranceSecByLabel (${where}, split dual) gave ${JSON.stringify(split)}`,
      );
  };

  // Outside timing: the split dual self-checks under the
  // per-label tolerances before any timing starts.
  assertDual("outside timing");

  // Outside timing: expiry exactly at the tolerance
  // still passes — the check is strict-greater, so
  // `now` equal to `expires + tolerance` is live.
  const boundary = verifyAllLabels(dual, {
    keys,
    now: EXPIRED_TOLERANCE_BY_LABEL_NOW,
    expiredToleranceSecByLabel: { merchant: 60, gateway: 60 },
  });
  if (
    boundary.length !== 2 ||
    boundary.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: exact-tolerance boundary gave ${JSON.stringify(boundary)}`,
    );

  // Outside timing: a label missing from the map falls
  // back to the global `expiredToleranceSec` — the
  // merchant-only map under a wide global fails exactly
  // on the mapped merchant while the unmapped gateway
  // passes on the global tolerance.
  const fallbackMerchantOnly = verifyAllLabels(dual, {
    keys,
    now: EXPIRED_TOLERANCE_BY_LABEL_NOW,
    expiredToleranceSecByLabel: {
      merchant: EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_TOLERANCE,
    },
    expiredToleranceSec: EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_TOLERANCE,
  });
  if (
    fallbackMerchantOnly.length !== 2 ||
    fallbackMerchantOnly[0]?.label !== "merchant" ||
    fallbackMerchantOnly[0]?.ok ||
    fallbackMerchantOnly[0]?.code !==
      EXPIRED_TOLERANCE_BY_LABEL_MISMATCH_CODE ||
    fallbackMerchantOnly[0]?.reason !==
      EXPIRED_TOLERANCE_BY_LABEL_MISMATCH_REASON ||
    fallbackMerchantOnly[1]?.label !== "gateway" ||
    !fallbackMerchantOnly[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: unmapped-label global fallback (merchant-only map) gave ${JSON.stringify(fallbackMerchantOnly)}`,
    );

  // Outside timing: the same fallback in the other
  // direction — the gateway-only map under a narrow
  // global fails exactly on the unmapped merchant while
  // the mapped gateway passes on its own tolerance.
  const fallbackGatewayOnly = verifyAllLabels(dual, {
    keys,
    now: EXPIRED_TOLERANCE_BY_LABEL_NOW,
    expiredToleranceSecByLabel: {
      gateway: EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_TOLERANCE,
    },
    expiredToleranceSec: EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_TOLERANCE,
  });
  if (
    fallbackGatewayOnly.length !== 2 ||
    fallbackGatewayOnly[0]?.label !== "merchant" ||
    fallbackGatewayOnly[0]?.ok ||
    fallbackGatewayOnly[0]?.code !==
      EXPIRED_TOLERANCE_BY_LABEL_MISMATCH_CODE ||
    fallbackGatewayOnly[0]?.reason !==
      EXPIRED_TOLERANCE_BY_LABEL_MISMATCH_REASON ||
    fallbackGatewayOnly[1]?.label !== "gateway" ||
    !fallbackGatewayOnly[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: unmapped-label global fallback (gateway-only map) gave ${JSON.stringify(fallbackGatewayOnly)}`,
    );

  // Outside timing: with no option the same dual fails
  // on both labels — the 0s default grace covers
  // neither 60s-expired signature.
  const defaulted = verifyAllLabels(dual, {
    keys,
    now: EXPIRED_TOLERANCE_BY_LABEL_NOW,
  });
  if (
    defaulted.length !== 2 ||
    defaulted.some((r) => r.ok) ||
    defaulted.some((r) => r.code !== EXPIRED_TOLERANCE_BY_LABEL_MISMATCH_CODE)
  )
    throw new Error(
      `benchmark self-check failed: split dual default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels`
 * requiredComponentsByLabel benchmark: two ed25519 key
 * pairs (generated once, outside timing), one request
 * with a query string (`?ref=abc`, so `@query` resolves
 * to a non-empty value), and a per-label component
 * list (merchant must cover `content-digest`, gateway
 * must cover `@query`) in
 * `requiredComponentsByLabel`, so the same dual-label
 * fixture splits: the merchant signature covering only
 * `@method` and `@path` fails its own list while the
 * gateway signature covering `@method`, `@path` and
 * `@query` still verifies. The request and both
 * signatures are built outside timing with `created`
 * pinned, and every verify instant is injected, so the
 * measured op is pure per-label coverage policy plus
 * verification — no wall clock, no network.
 */
const REQUIRED_COMPONENTS_BY_LABEL_CREATED = 1_700_000_000;
const REQUIRED_COMPONENTS_BY_LABEL_NOW = 1_700_000_000;
const REQUIRED_COMPONENTS_BY_LABEL_REQUEST = {
  ...fixture,
  url: "https://api.example.com/v1/payments?ref=abc",
};
const REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_KID =
  "bench-required-components-by-label-merchant-1";
const REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_KID =
  "bench-required-components-by-label-gateway-1";
const REQUIRED_COMPONENTS_BY_LABEL_MAP = {
  merchant: ["content-digest"],
  gateway: ["@query"],
};
const REQUIRED_COMPONENTS_BY_LABEL_MISMATCH_CODE =
  "MISSING_REQUIRED_COMPONENT";
const REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_REASON =
  'signature does not cover required component: "content-digest"';
const REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_REASON =
  'signature does not cover required component: "@query"';

/**
 * `verifyAllLabels` with `requiredComponentsByLabel`
 * steady state: the per-label component-coverage form
 * a multi-party receiver uses when each signer must
 * bind a different part of the request (the merchant
 * must bind the body digest, the gateway must bind
 * the query string) — every measured call runs the
 * per-label map resolution and the pre-cryptographic
 * coverage check for each label, which the plain
 * `verifyRequest requiredComponents` row never pays,
 * because it checks one signature against one global
 * list. One measured op verifies the split dual: the
 * merchant label is exactly
 * `MISSING_REQUIRED_COMPONENT` with the pinned reason
 * and the gateway label still verifies, proving one
 * label's missing coverage never blocks the other
 * label's verdict. Outside timing, the reverse split
 * (merchant covering the digest, gateway missing
 * `@query`), the replace-not-union half (a mapped
 * list replaces the global list, so the merchant
 * mapped to `["@method"]` passes under a global
 * `content-digest` requirement while the unmapped
 * gateway falls back to that global list and fails),
 * the empty-list half (a mapped `[]` disables the
 * check for that label even under the same global
 * list, while the unmapped gateway still fails on
 * it), the gateway-only-map fallback in the other
 * direction, and the no-option default (both labels
 * verify, since the coverage check is opt-in) are
 * pinned once. Zero network, zero randomness in the
 * measured assertions, no wall clock (every verify
 * instant is injected).
 */
function benchmarkVerifyAllRequiredComponentsByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantSigned = signRequest(
    REQUIRED_COMPONENTS_BY_LABEL_REQUEST,
    {
      keyId: REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_KID,
      alg: "ed25519",
      key: merchantPrivate,
      label: "merchant",
      created: REQUIRED_COMPONENTS_BY_LABEL_CREATED,
      coveredComponents: ["@method", "@path"],
    },
  );
  const dual = addSignature(merchantSigned, {
    keyId: REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: REQUIRED_COMPONENTS_BY_LABEL_CREATED,
    coveredComponents: ["@method", "@path", "@query"],
  });
  const merchantCoveredSigned = signRequest(
    REQUIRED_COMPONENTS_BY_LABEL_REQUEST,
    {
      keyId: REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_KID,
      alg: "ed25519",
      key: merchantPrivate,
      label: "merchant",
      created: REQUIRED_COMPONENTS_BY_LABEL_CREATED,
      coveredComponents: ["@method", "@path", "content-digest"],
    },
  );
  const reverseDual = addSignature(merchantCoveredSigned, {
    keyId: REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: REQUIRED_COMPONENTS_BY_LABEL_CREATED,
    coveredComponents: ["@method", "@path"],
  });
  const neitherCoveredSigned = signRequest(
    REQUIRED_COMPONENTS_BY_LABEL_REQUEST,
    {
      keyId: REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_KID,
      alg: "ed25519",
      key: merchantPrivate,
      label: "merchant",
      created: REQUIRED_COMPONENTS_BY_LABEL_CREATED,
      coveredComponents: ["@method", "@path"],
    },
  );
  const neitherCoveredDual = addSignature(neitherCoveredSigned, {
    keyId: REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: REQUIRED_COMPONENTS_BY_LABEL_CREATED,
    coveredComponents: ["@method", "@path"],
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: REQUIRED_COMPONENTS_BY_LABEL_NOW,
    requiredComponentsByLabel: REQUIRED_COMPONENTS_BY_LABEL_MAP,
  };
  const assertDual = (where: string): void => {
    const split = verifyAllLabels(dual, verifyOpts);
    if (
      split.length !== 2 ||
      split[0]?.label !== "merchant" ||
      split[0]?.ok ||
      split[0]?.code !==
        REQUIRED_COMPONENTS_BY_LABEL_MISMATCH_CODE ||
      split[0]?.reason !==
        REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_REASON ||
      split[1]?.label !== "gateway" ||
      !split[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requiredComponentsByLabel (${where}, split dual) gave ${JSON.stringify(split)}`,
      );
  };

  // Outside timing: the split dual self-checks under the
  // per-label lists before any timing starts.
  assertDual("outside timing");

  // Outside timing: the reverse split — the merchant
  // covering the digest passes while the gateway
  // missing `@query` fails exactly on its own list.
  const reversed = verifyAllLabels(reverseDual, verifyOpts);
  if (
    reversed.length !== 2 ||
    reversed[0]?.label !== "merchant" ||
    !reversed[0]?.ok ||
    reversed[1]?.label !== "gateway" ||
    reversed[1]?.ok ||
    reversed[1]?.code !==
      REQUIRED_COMPONENTS_BY_LABEL_MISMATCH_CODE ||
    reversed[1]?.reason !==
      REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_REASON
  )
    throw new Error(
      `benchmark self-check failed: reverse split gave ${JSON.stringify(reversed)}`,
    );

  // Outside timing: a mapped list replaces the global
  // list rather than unioning with it — the merchant
  // mapped to `["@method"]` passes even though the
  // global list demands `content-digest`, which it
  // does not cover, while the unmapped gateway falls
  // back to the global list and fails on it.
  const replaced = verifyAllLabels(neitherCoveredDual, {
    keys,
    now: REQUIRED_COMPONENTS_BY_LABEL_NOW,
    requiredComponents: ["content-digest"],
    requiredComponentsByLabel: { merchant: ["@method"] },
  });
  if (
    replaced.length !== 2 ||
    replaced[0]?.label !== "merchant" ||
    !replaced[0]?.ok ||
    replaced[1]?.label !== "gateway" ||
    replaced[1]?.ok ||
    replaced[1]?.code !==
      REQUIRED_COMPONENTS_BY_LABEL_MISMATCH_CODE ||
    replaced[1]?.reason !==
      REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_REASON
  )
    throw new Error(
      `benchmark self-check failed: mapped-list-replaces-global gave ${JSON.stringify(replaced)}`,
    );

  // Outside timing: a mapped `[]` disables the check
  // for that label outright — the merchant passes
  // under the same global `content-digest` requirement
  // while the unmapped gateway still falls back to it
  // and fails.
  const emptied = verifyAllLabels(neitherCoveredDual, {
    keys,
    now: REQUIRED_COMPONENTS_BY_LABEL_NOW,
    requiredComponents: ["content-digest"],
    requiredComponentsByLabel: { merchant: [] },
  });
  if (
    emptied.length !== 2 ||
    emptied[0]?.label !== "merchant" ||
    !emptied[0]?.ok ||
    emptied[1]?.label !== "gateway" ||
    emptied[1]?.ok ||
    emptied[1]?.code !==
      REQUIRED_COMPONENTS_BY_LABEL_MISMATCH_CODE ||
    emptied[1]?.reason !==
      REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_REASON
  )
    throw new Error(
      `benchmark self-check failed: mapped-empty-list gave ${JSON.stringify(emptied)}`,
    );

  // Outside timing: the same fallback in the other
  // direction — the gateway-only map under a global
  // `content-digest` requirement passes the mapped
  // gateway (it covers `@query`) while the unmapped
  // merchant falls back to the global list and fails
  // on the digest it does not cover.
  const fallbackGatewayOnly = verifyAllLabels(dual, {
    keys,
    now: REQUIRED_COMPONENTS_BY_LABEL_NOW,
    requiredComponents: ["content-digest"],
    requiredComponentsByLabel: { gateway: ["@query"] },
  });
  if (
    fallbackGatewayOnly.length !== 2 ||
    fallbackGatewayOnly[0]?.label !== "merchant" ||
    fallbackGatewayOnly[0]?.ok ||
    fallbackGatewayOnly[0]?.code !==
      REQUIRED_COMPONENTS_BY_LABEL_MISMATCH_CODE ||
    fallbackGatewayOnly[0]?.reason !==
      REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_REASON ||
    fallbackGatewayOnly[1]?.label !== "gateway" ||
    !fallbackGatewayOnly[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: unmapped-label global fallback (gateway-only map) gave ${JSON.stringify(fallbackGatewayOnly)}`,
    );

  // Outside timing: with no option the same split dual
  // verifies on both labels — the coverage check is
  // opt-in and the default behaviour is unchanged.
  const defaulted = verifyAllLabels(dual, {
    keys,
    now: REQUIRED_COMPONENTS_BY_LABEL_NOW,
  });
  if (
    defaulted.length !== 2 ||
    defaulted.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: split dual default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels`
 * algFallbackByLabel benchmark: a P-256 merchant key
 * pair and an HMAC gateway secret (generated once,
 * outside timing), one request, and a per-label
 * algorithm-fallback map (merchant `"infer"`,
 * gateway `false`) in `algFallbackByLabel`, so the
 * same dual-label fixture splits: the merchant
 * signature carries no `alg` parameter (a foreign
 * signer, same shape as `test/algFallbackByLabel.test.ts`)
 * and passes only because its label infers
 * `ecdsa-p256-sha256` from the P-256 key, while the
 * gateway signature (also no `alg`) fails under its
 * strict label because the legacy default means
 * `ed25519`, which the crypto layer rejects against
 * a secret key. Both signatures are built outside
 * timing with `created` pinned, and every verify
 * instant is injected, so the measured op is pure
 * per-label fallback resolution plus verification —
 * no wall clock, no network.
 */
const ALG_FALLBACK_BY_LABEL_CREATED = 1_700_000_000;
const ALG_FALLBACK_BY_LABEL_NOW = 1_700_000_000;
const ALG_FALLBACK_BY_LABEL_COVERED_COMPONENTS: string[] = [
  "@method",
  "@authority",
  "@path",
  "content-digest",
];
const ALG_FALLBACK_BY_LABEL_MERCHANT_KID =
  "bench-alg-fallback-by-label-merchant-1";
const ALG_FALLBACK_BY_LABEL_GATEWAY_KID =
  "bench-alg-fallback-by-label-gateway-1";
const ALG_FALLBACK_BY_LABEL_MAP: Record<string, "infer" | false> = {
  merchant: "infer",
  gateway: false,
};
const ALG_FALLBACK_BY_LABEL_GATEWAY_CODE = "VERIFICATION_ERROR";
const ALG_FALLBACK_BY_LABEL_MERCHANT_ALG = "ecdsa-p256-sha256";
const ALG_FALLBACK_BY_LABEL_GATEWAY_ALG = "hmac-sha256";
const ALG_FALLBACK_BY_LABEL_STRICT_MERCHANT_CODE = "SIGNATURE_MISMATCH";

/**
 * `verifyAllLabels` with `algFallbackByLabel` steady
 * state: the per-label algorithm-inference form a
 * multi-party receiver uses when each foreign signer
 * omits the optional `alg` parameter and only one of
 * them may be inferred (the merchant's P-256 key
 * implies its algorithm; the gateway's HMAC key must
 * stay strict so a missing `alg` never silently
 * resolves) — every measured call runs the per-label
 * map resolution and the key-shape inference for
 * each label, which the plain `verifyRequest
 * algFallback` row never pays, because it infers one
 * signature under one global strategy. One measured
 * op verifies the split dual: the merchant label
 * verifies with the inferred `ecdsa-p256-sha256`
 * algorithm while the gateway label is exactly
 * `VERIFICATION_ERROR`, proving one label's strict
 * rejection never blocks the other label's verdict.
 * Outside timing, the reversed split (merchant
 * strict, gateway inferred — the P-256 merchant is
 * exactly `SIGNATURE_MISMATCH` under the legacy
 * `ed25519` default while the gateway verifies as
 * `hmac-sha256`), the mapped-`false`-overrides-global
 * half (both labels mapped `false` under a global
 * `"infer"` still fail with exactly the strict
 * codes, since `??` only falls back on a missing
 * entry, never on `false`), the unmapped-label
 * global-fallback halves (a merchant-only strict
 * map under a global `"infer"` lets the unmapped
 * gateway infer, and a merchant-only infer map with
 * no global leaves the unmapped gateway on the
 * legacy default), and the no-option default (both
 * labels fail, since neither infers) are pinned once.
 * Zero network, zero randomness in the measured
 * assertions, no wall clock (every verify instant is
 * injected).
 */
function benchmarkVerifyAllAlgFallbackByLabel(): number {
  const { publicKey: merchantPublic, privateKey: merchantPrivate } =
    generateP256KeyPair();
  const gatewaySecret = secretKey(Buffer.alloc(32, 0x47));
  const requestWithDigest = {
    ...fixture,
    headers: {
      ...fixture.headers,
      "content-digest": contentDigest(fixture.body),
    },
  };
  const buildLabel = (
    keyId: string,
    label: string,
    key: KeyObject,
  ): SignedHttpRequest => {
    const params = {
      created: ALG_FALLBACK_BY_LABEL_CREATED,
      keyid: keyId,
    }; // no alg, ever — the foreign-signer shape
    const base = buildSignatureBase(
      ALG_FALLBACK_BY_LABEL_COVERED_COMPONENTS,
      requestWithDigest,
      params,
    );
    // A spec-conformant foreign P-256 signer emits the
    // raw r||s value RFC 9421 §3.3.4 defines
    // (node:crypto's ieee-p1363 encoding), never DER.
    const sig =
      key.type === "secret"
        ? createHmac("sha256", key).update(base, "utf8").digest()
        : createSign("sha256")
            .update(base, "utf8")
            .sign({ key, dsaEncoding: "ieee-p1363" });
    return {
      method: fixture.method,
      url: fixture.url,
      body: fixture.body,
      headers: {
        // The covered `content-digest` component must be
        // present on the wire, not just in the base.
        ...requestWithDigest.headers,
        "signature-input": signatureInputValue(
          label,
          ALG_FALLBACK_BY_LABEL_COVERED_COMPONENTS,
          params,
        ),
        signature: `${label}=:${sig.toString("base64")}:`,
      },
    };
  };
  const merchantSigned = buildLabel(
    ALG_FALLBACK_BY_LABEL_MERCHANT_KID,
    "merchant",
    merchantPrivate,
  );
  const gatewaySigned = buildLabel(
    ALG_FALLBACK_BY_LABEL_GATEWAY_KID,
    "gateway",
    gatewaySecret,
  );
  const dual = {
    ...merchantSigned,
    headers: {
      ...merchantSigned.headers,
      "signature-input": `${merchantSigned.headers["signature-input"]}, ${gatewaySigned.headers["signature-input"]}`,
      signature: `${merchantSigned.headers["signature"]}, ${gatewaySigned.headers["signature"]}`,
    },
  };
  const keys = { merchant: merchantPublic, gateway: gatewaySecret };
  const verifyOpts = {
    keys,
    now: ALG_FALLBACK_BY_LABEL_NOW,
    algFallbackByLabel: ALG_FALLBACK_BY_LABEL_MAP,
  };
  const assertDual = (where: string): void => {
    const split = verifyAllLabels(dual, verifyOpts);
    if (
      split.length !== 2 ||
      split[0]?.label !== "merchant" ||
      !split[0]?.ok ||
      split[0]?.alg !== ALG_FALLBACK_BY_LABEL_MERCHANT_ALG ||
      split[1]?.label !== "gateway" ||
      split[1]?.ok ||
      split[1]?.code !== ALG_FALLBACK_BY_LABEL_GATEWAY_CODE
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with algFallbackByLabel (${where}, split dual) gave ${JSON.stringify(split)}`,
      );
  };

  // Outside timing: the split dual self-checks under
  // the per-label map before any timing starts.
  assertDual("outside timing");

  // Outside timing: the reversed split — the merchant
  // strict under the legacy default fails as a plain
  // mismatch (the crypto layer returns false for the
  // wrong key type) while the gateway infers
  // `hmac-sha256` and verifies.
  const reversed = verifyAllLabels(dual, {
    keys,
    now: ALG_FALLBACK_BY_LABEL_NOW,
    algFallbackByLabel: { merchant: false, gateway: "infer" },
  });
  if (
    reversed.length !== 2 ||
    reversed[0]?.label !== "merchant" ||
    reversed[0]?.ok ||
    reversed[0]?.code !==
      ALG_FALLBACK_BY_LABEL_STRICT_MERCHANT_CODE ||
    reversed[1]?.label !== "gateway" ||
    !reversed[1]?.ok ||
    reversed[1]?.alg !== ALG_FALLBACK_BY_LABEL_GATEWAY_ALG
  )
    throw new Error(
      `benchmark self-check failed: reversed split gave ${JSON.stringify(reversed)}`,
    );

  // Outside timing: a mapped `false` overrides a
  // global `"infer"` — `??` falls back only on a
  // missing entry, never on `false` — so both labels
  // still fail with exactly the strict codes.
  const strict = verifyAllLabels(dual, {
    keys,
    now: ALG_FALLBACK_BY_LABEL_NOW,
    algFallback: "infer",
    algFallbackByLabel: { merchant: false, gateway: false },
  });
  if (
    strict.length !== 2 ||
    strict[0]?.label !== "merchant" ||
    strict[0]?.ok ||
    strict[0]?.code !==
      ALG_FALLBACK_BY_LABEL_STRICT_MERCHANT_CODE ||
    strict[1]?.label !== "gateway" ||
    strict[1]?.ok ||
    strict[1]?.code !== ALG_FALLBACK_BY_LABEL_GATEWAY_CODE
  )
    throw new Error(
      `benchmark self-check failed: mapped-false-overrides-global gave ${JSON.stringify(strict)}`,
    );

  // Outside timing: an unmapped label falls back to
  // the global strategy — a merchant-only strict map
  // under a global `"infer"` lets the unmapped
  // gateway infer and verify.
  const gatewayFallback = verifyAllLabels(dual, {
    keys,
    now: ALG_FALLBACK_BY_LABEL_NOW,
    algFallback: "infer",
    algFallbackByLabel: { merchant: false },
  });
  if (
    gatewayFallback.length !== 2 ||
    gatewayFallback[0]?.label !== "merchant" ||
    gatewayFallback[0]?.ok ||
    gatewayFallback[0]?.code !==
      ALG_FALLBACK_BY_LABEL_STRICT_MERCHANT_CODE ||
    gatewayFallback[1]?.label !== "gateway" ||
    !gatewayFallback[1]?.ok ||
    gatewayFallback[1]?.alg !== ALG_FALLBACK_BY_LABEL_GATEWAY_ALG
  )
    throw new Error(
      `benchmark self-check failed: unmapped-gateway global fallback gave ${JSON.stringify(gatewayFallback)}`,
    );

  // Outside timing: the same fallback in the other
  // direction — a merchant-only infer map with no
  // global leaves the unmapped gateway on the legacy
  // default, so it fails exactly as the strict label
  // does while the merchant verifies.
  const merchantFallback = verifyAllLabels(dual, {
    keys,
    now: ALG_FALLBACK_BY_LABEL_NOW,
    algFallbackByLabel: { merchant: "infer" },
  });
  if (
    merchantFallback.length !== 2 ||
    merchantFallback[0]?.label !== "merchant" ||
    !merchantFallback[0]?.ok ||
    merchantFallback[0]?.alg !==
      ALG_FALLBACK_BY_LABEL_MERCHANT_ALG ||
    merchantFallback[1]?.label !== "gateway" ||
    merchantFallback[1]?.ok ||
    merchantFallback[1]?.code !== ALG_FALLBACK_BY_LABEL_GATEWAY_CODE
  )
    throw new Error(
      `benchmark self-check failed: unmapped-merchant global fallback gave ${JSON.stringify(merchantFallback)}`,
    );

  // Outside timing: with no option the same split
  // dual fails on both labels — neither infers under
  // the legacy default.
  const defaulted = verifyAllLabels(dual, {
    keys,
    now: ALG_FALLBACK_BY_LABEL_NOW,
  });
  if (
    defaulted.length !== 2 ||
    defaulted[0]?.label !== "merchant" ||
    defaulted[0]?.ok ||
    defaulted[0]?.code !==
      ALG_FALLBACK_BY_LABEL_STRICT_MERCHANT_CODE ||
    defaulted[1]?.label !== "gateway" ||
    defaulted[1]?.ok ||
    defaulted[1]?.code !== ALG_FALLBACK_BY_LABEL_GATEWAY_CODE
  )
    throw new Error(
      `benchmark self-check failed: split dual default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

const REPLAY_CACHE_BY_LABEL_CREATED = 1_700_000_000;
const REPLAY_CACHE_BY_LABEL_MERCHANT_KID =
  "bench-replay-cache-by-label-merchant-1";
const REPLAY_CACHE_BY_LABEL_GATEWAY_KID =
  "bench-replay-cache-by-label-gateway-1";
const REPLAY_CACHE_BY_LABEL_NONCE = "bench-replay-cache-by-label-1";
const REPLAY_CACHE_BY_LABEL_CODE = "NONCE_REPLAY";
const REPLAY_CACHE_BY_LABEL_REASON =
  `nonce replay detected: "${REPLAY_CACHE_BY_LABEL_NONCE}" was already seen`;

/**
 * `verifyAllLabels` with `replayCacheByLabel` steady
 * state: the per-label replay-defense form a multi-party
 * receiver runs when each signer mints nonces in its own
 * namespace — the same bare nonce string in both labels
 * must pass on first presentation and replay-reject on
 * second presentation in each label's own store, which
 * the single shared `replayCache` row above never pays,
 * because it consults one store for every label. One
 * measured op verifies the dual twice against fresh
 * per-label caches: the first call records the nonce in
 * each store (both labels ok), the second call is
 * replay-rejected in both stores with exactly the pinned
 * `NONCE_REPLAY` code and reason — the cryptographic
 * check runs before the cache consultation, so the
 * second call still pays full verification per label
 * plus the cache lookup, exactly the path a receiver
 * runs to refuse a replayed multi-party request.
 * Outside timing, the shared-store contrast is pinned
 * once: the same dual under one global `replayCache`
 * passes both labels on first presentation and
 * replay-rejects both on second — since backlog #1412
 * the nonce is scoped by wire keyid, so distinct keyids
 * sharing a bare nonce no longer collide (the pre-#1412
 * #643 contract holds only within one keyid scope);
 * the unmapped-label fallback is pinned
 * once (a merchant-only map over a global cache passes
 * both labels first and replay-rejects both second,
 * the gateway via the global store); and the no-cache
 * default is pinned once (both labels verify twice,
 * replay defense is opt-in). Zero network, zero
 * randomness in the measured assertions, no wall clock
 * (every verify instant is injected; each cache's own
 * clock is that same pinned instant).
 */
function benchmarkVerifyAllReplayCacheByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantSigned = signRequest(fixture, {
    keyId: REPLAY_CACHE_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: REPLAY_CACHE_BY_LABEL_CREATED,
    nonce: REPLAY_CACHE_BY_LABEL_NONCE,
  });
  const dual = addSignature(merchantSigned, {
    keyId: REPLAY_CACHE_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: REPLAY_CACHE_BY_LABEL_CREATED,
    nonce: REPLAY_CACHE_BY_LABEL_NONCE,
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: REPLAY_CACHE_BY_LABEL_CREATED,
    maxSignatureAgeSec: REPLAY_CACHE_BENCH_MAX_AGE_SEC,
  };
  const assertPair = (where: string): void => {
    const merchantCache = new ReplayCache({
      now: () => REPLAY_CACHE_BY_LABEL_CREATED,
    });
    const gatewayCache = new ReplayCache({
      now: () => REPLAY_CACHE_BY_LABEL_CREATED,
    });
    const first = verifyAllLabels(dual, {
      ...verifyOpts,
      replayCacheByLabel: { merchant: merchantCache, gateway: gatewayCache },
    });
    if (
      first.length !== 2 ||
      first[0]?.label !== "merchant" ||
      !first[0]?.ok ||
      first[1]?.label !== "gateway" ||
      !first[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with replayCacheByLabel (${where}, first presentation) gave ${JSON.stringify(first)}`,
      );
    const second = verifyAllLabels(dual, {
      ...verifyOpts,
      replayCacheByLabel: { merchant: merchantCache, gateway: gatewayCache },
    });
    if (
      second.length !== 2 ||
      second[0]?.label !== "merchant" ||
      second[0]?.ok ||
      second[0]?.code !== REPLAY_CACHE_BY_LABEL_CODE ||
      second[0]?.reason !== REPLAY_CACHE_BY_LABEL_REASON ||
      second[1]?.label !== "gateway" ||
      second[1]?.ok ||
      second[1]?.code !== REPLAY_CACHE_BY_LABEL_CODE ||
      second[1]?.reason !== REPLAY_CACHE_BY_LABEL_REASON
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with replayCacheByLabel (${where}, second presentation) gave ${JSON.stringify(second)}`,
      );
  };

  // Outside timing: the per-label pair self-checks
  // before any timing starts.
  assertPair("outside timing");

  // Outside timing: the shared-store contrast — since
  // backlog #1412 the nonce is scoped by wire keyid,
  // so one global cache CAN serve two signers sharing
  // a bare nonce when their keyids differ: both labels
  // pass on first presentation (each under its own
  // scope) and both replay-reject on second
  // presentation. The pre-#1412 contract (one
  // bare-nonce namespace cannot serve two signers) now
  // holds only within one keyid scope.
  const sharedCache = new ReplayCache({
    now: () => REPLAY_CACHE_BY_LABEL_CREATED,
  });
  const shared = verifyAllLabels(dual, {
    ...verifyOpts,
    replayCache: sharedCache,
  });
  if (
    shared.length !== 2 ||
    shared[0]?.label !== "merchant" ||
    !shared[0]?.ok ||
    shared[1]?.label !== "gateway" ||
    !shared[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: shared-cache contrast gave ${JSON.stringify(shared)}`,
    );
  const sharedSecond = verifyAllLabels(dual, {
    ...verifyOpts,
    replayCache: sharedCache,
  });
  if (
    sharedSecond.length !== 2 ||
    sharedSecond[0]?.label !== "merchant" ||
    sharedSecond[0]?.ok ||
    sharedSecond[0]?.code !== REPLAY_CACHE_BY_LABEL_CODE ||
    sharedSecond[0]?.reason !== REPLAY_CACHE_BY_LABEL_REASON ||
    sharedSecond[1]?.label !== "gateway" ||
    sharedSecond[1]?.ok ||
    sharedSecond[1]?.code !== REPLAY_CACHE_BY_LABEL_CODE ||
    sharedSecond[1]?.reason !== REPLAY_CACHE_BY_LABEL_REASON
  )
    throw new Error(
      `benchmark self-check failed: shared-cache contrast second presentation gave ${JSON.stringify(sharedSecond)}`,
    );

  // Outside timing: an unmapped label falls back to
  // the global cache — a merchant-only map over a
  // global store passes both labels first and
  // replay-rejects both second (the gateway via the
  // global store).
  const merchantOnlyCache = new ReplayCache({
    now: () => REPLAY_CACHE_BY_LABEL_CREATED,
  });
  const globalCache = new ReplayCache({
    now: () => REPLAY_CACHE_BY_LABEL_CREATED,
  });
  const fallbackFirst = verifyAllLabels(dual, {
    ...verifyOpts,
    replayCache: globalCache,
    replayCacheByLabel: { merchant: merchantOnlyCache },
  });
  const fallbackSecond = verifyAllLabels(dual, {
    ...verifyOpts,
    replayCache: globalCache,
    replayCacheByLabel: { merchant: merchantOnlyCache },
  });
  if (
    fallbackFirst.length !== 2 ||
    fallbackFirst.some((r) => !r.ok) ||
    fallbackSecond.length !== 2 ||
    fallbackSecond.some(
      (r) =>
        r.ok ||
        r.code !== REPLAY_CACHE_BY_LABEL_CODE ||
        r.reason !== REPLAY_CACHE_BY_LABEL_REASON,
    )
  )
    throw new Error(
      `benchmark self-check failed: unmapped-label global fallback gave ${JSON.stringify(fallbackFirst)} / ${JSON.stringify(fallbackSecond)}`,
    );

  // Outside timing: with no cache the same dual
  // verifies twice — replay defense is opt-in and the
  // default behaviour is unchanged.
  const defaultFirst = verifyAllLabels(dual, verifyOpts);
  const defaultSecond = verifyAllLabels(dual, verifyOpts);
  if (
    defaultFirst.length !== 2 ||
    defaultFirst.some((r) => !r.ok) ||
    defaultSecond.length !== 2 ||
    defaultSecond.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: no-cache default gave ${JSON.stringify(defaultFirst)} / ${JSON.stringify(defaultSecond)}`,
    );

  return measure(() => {
    assertPair("measured pass");
  }, ITERATIONS);
}

const JWKS_REPLAY_ALL_CREATED = 1_700_000_000;
const JWKS_REPLAY_ALL_MERCHANT_KID = "bench-jwks-replay-merchant-1";
const JWKS_REPLAY_ALL_GATEWAY_KID = "bench-jwks-replay-gateway-1";
const JWKS_REPLAY_ALL_MERCHANT_ROTATED_KID =
  "bench-jwks-replay-merchant-2";
const JWKS_REPLAY_ALL_MERCHANT_URL =
  "https://merchant.example.com/.well-known/jwks.json";
const JWKS_REPLAY_ALL_GATEWAY_URL =
  "https://gateway.example.com/.well-known/jwks.json";
const JWKS_REPLAY_ALL_NONCE = "bench-jwks-replay-1";
const JWKS_REPLAY_ALL_FRESH_NONCE = "bench-jwks-replay-fresh-1";
const JWKS_REPLAY_ALL_CODE = "NONCE_REPLAY";
const JWKS_REPLAY_ALL_REASON =
  `nonce replay detected: "${JWKS_REPLAY_ALL_NONCE}" was already seen`;
const JWKS_REPLAY_ALL_ROTATED_REASON =
  `keyid "${JWKS_REPLAY_ALL_MERCHANT_KID}" could not be resolved to a key`;

/**
 * `verifyAllLabels` with per-label `JwksKeyStore`
 * resolvers plus per-label replay caches steady state:
 * the bench variant of the #742 test combination, and
 * the three-way counterpart of the `JwksKeyStore` row
 * above (per-label store resolution, no replay check)
 * and the `replayCacheByLabel` row above (per-label
 * replay stores over static keys). Two ed25519 key
 * pairs (generated once, outside timing), a dual-label
 * fixture signed outside timing with `created` pinned
 * under two pinned keyids (merchant / gateway) and the
 * same bare nonce in both labels, each party's public
 * key held in its own offline-restored `JwksKeyStore`
 * (snapshot restore, fetch implementation throws if
 * ever called, zero network), and each label checked
 * against its own `ReplayCache` (injected clock at
 * the `created` instant). One measured op verifies
 * the dual twice against fresh per-label caches: the
 * first call records the nonce in each store (both
 * labels ok, each returned `keyId` equal to its pinned
 * value, each cache holding exactly one entry), the
 * second call is replay-rejected in both stores with
 * exactly the pinned `NONCE_REPLAY` code and reason
 * and neither cache growing — the cryptographic check
 * and the per-label store lookup run before the cache
 * consultation, so the second presentation still pays
 * full verification per label plus the cache lookup,
 * exactly the path a gateway receiver runs to refuse
 * a replayed multi-party request whose keys rotate on
 * separate JWKS endpoints. Outside timing, the two
 * isolation halves are pinned once: a second dual
 * whose merchant signature reuses the recorded nonce
 * while the gateway signature carries a fresh nonce
 * replay-rejects only the merchant label (the fresh
 * gateway label still verifies, proving one label's
 * replay never drags the other label's verdict), and
 * the dual verified against a merchant store whose
 * snapshot holds only the rotated kid fails only the
 * merchant label exactly `KEY_RESOLUTION_FAILED` with
 * the pinned reason while the gateway label still
 * verifies (proving a retired kid fails closed rather
 * than falling back to the new key); neither store
 * resolves the other party's kid. Zero network, zero
 * randomness in the measured assertions, no wall
 * clock (every verify instant, every store clock and
 * every cache clock is injected).
 */
function benchmarkVerifyAllJwksReplayCacheByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const { publicKey: rotatedPublic } = generateEd25519KeyPair();
  const merchantSigned = signRequest(fixture, {
    keyId: JWKS_REPLAY_ALL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: JWKS_REPLAY_ALL_CREATED,
    nonce: JWKS_REPLAY_ALL_NONCE,
  });
  const dual = addSignature(merchantSigned, {
    keyId: JWKS_REPLAY_ALL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: JWKS_REPLAY_ALL_CREATED,
    nonce: JWKS_REPLAY_ALL_NONCE,
  });
  const dualFreshGateway = addSignature(merchantSigned, {
    keyId: JWKS_REPLAY_ALL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: JWKS_REPLAY_ALL_CREATED,
    nonce: JWKS_REPLAY_ALL_FRESH_NONCE,
  });
  const offlineFetch: JwksFetchImpl = async () => {
    throw new Error("benchmark must not fetch (offline store)");
  };
  const merchantStore = JwksKeyStore.restore(
    {
      v: 1 as const,
      fetchedAtSec: JWKS_REPLAY_ALL_CREATED,
      keys: [
        {
          ...exportPublicKeyJwk(merchantPublic),
          kid: JWKS_REPLAY_ALL_MERCHANT_KID,
        },
      ],
    },
    JWKS_REPLAY_ALL_MERCHANT_URL,
    {
      fetchImpl: offlineFetch,
      ttlSec: 300,
      now: () => JWKS_REPLAY_ALL_CREATED,
    },
  );
  const gatewayStore = JwksKeyStore.restore(
    {
      v: 1 as const,
      fetchedAtSec: JWKS_REPLAY_ALL_CREATED,
      keys: [
        {
          ...exportPublicKeyJwk(gatewayPublic),
          kid: JWKS_REPLAY_ALL_GATEWAY_KID,
        },
      ],
    },
    JWKS_REPLAY_ALL_GATEWAY_URL,
    {
      fetchImpl: offlineFetch,
      ttlSec: 300,
      now: () => JWKS_REPLAY_ALL_CREATED,
    },
  );
  const rotatedMerchantStore = JwksKeyStore.restore(
    {
      v: 1 as const,
      fetchedAtSec: JWKS_REPLAY_ALL_CREATED,
      keys: [
        {
          ...exportPublicKeyJwk(rotatedPublic),
          kid: JWKS_REPLAY_ALL_MERCHANT_ROTATED_KID,
        },
      ],
    },
    JWKS_REPLAY_ALL_MERCHANT_URL,
    {
      fetchImpl: offlineFetch,
      ttlSec: 300,
      now: () => JWKS_REPLAY_ALL_CREATED,
    },
  );
  const assertPair = (where: string): void => {
    const merchantCache = new ReplayCache({
      now: () => JWKS_REPLAY_ALL_CREATED,
    });
    const gatewayCache = new ReplayCache({
      now: () => JWKS_REPLAY_ALL_CREATED,
    });
    const first = verifyAllLabels(dual, {
      now: JWKS_REPLAY_ALL_CREATED,
      maxSignatureAgeSec: REPLAY_CACHE_BENCH_MAX_AGE_SEC,
      keyResolvers: {
        merchant: merchantStore.resolve,
        gateway: gatewayStore.resolve,
      },
      replayCacheByLabel: {
        merchant: merchantCache,
        gateway: gatewayCache,
      },
    });
    if (
      first.length !== 2 ||
      first[0]?.label !== "merchant" ||
      !first[0]?.ok ||
      first[0]?.keyId !== JWKS_REPLAY_ALL_MERCHANT_KID ||
      first[1]?.label !== "gateway" ||
      !first[1]?.ok ||
      first[1]?.keyId !== JWKS_REPLAY_ALL_GATEWAY_KID ||
      merchantCache.size !== 1 ||
      gatewayCache.size !== 1
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels x JwksKeyStore x replayCacheByLabel (${where}, first presentation) gave ${JSON.stringify(first)} (cache sizes ${merchantCache.size}/${gatewayCache.size})`,
      );
    const second = verifyAllLabels(dual, {
      now: JWKS_REPLAY_ALL_CREATED,
      maxSignatureAgeSec: REPLAY_CACHE_BENCH_MAX_AGE_SEC,
      keyResolvers: {
        merchant: merchantStore.resolve,
        gateway: gatewayStore.resolve,
      },
      replayCacheByLabel: {
        merchant: merchantCache,
        gateway: gatewayCache,
      },
    });
    if (
      second.length !== 2 ||
      second[0]?.label !== "merchant" ||
      second[0]?.ok ||
      second[0]?.code !== JWKS_REPLAY_ALL_CODE ||
      second[0]?.reason !== JWKS_REPLAY_ALL_REASON ||
      second[1]?.label !== "gateway" ||
      second[1]?.ok ||
      second[1]?.code !== JWKS_REPLAY_ALL_CODE ||
      second[1]?.reason !== JWKS_REPLAY_ALL_REASON ||
      merchantCache.size !== 1 ||
      gatewayCache.size !== 1
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels x JwksKeyStore x replayCacheByLabel (${where}, second presentation) gave ${JSON.stringify(second)} (cache sizes ${merchantCache.size}/${gatewayCache.size})`,
      );
  };

  // Outside timing: the per-label pair self-checks
  // before any timing starts, and neither store
  // resolves the other party's kid.
  assertPair("outside timing");
  if (
    merchantStore.resolve(JWKS_REPLAY_ALL_GATEWAY_KID) !== undefined ||
    gatewayStore.resolve(JWKS_REPLAY_ALL_MERCHANT_KID) !== undefined
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabels x JwksKeyStore x replayCacheByLabel cross-kid isolation broken`,
    );

  // Outside timing: one label's replay never drags
  // the other label — the merchant nonce is already
  // recorded in its own store while the gateway
  // signature carries a fresh nonce.
  const replayMerchantCache = new ReplayCache({
    now: () => JWKS_REPLAY_ALL_CREATED,
  });
  const replayGatewayCache = new ReplayCache({
    now: () => JWKS_REPLAY_ALL_CREATED,
  });
  const replayOpts = {
    now: JWKS_REPLAY_ALL_CREATED,
    maxSignatureAgeSec: REPLAY_CACHE_BENCH_MAX_AGE_SEC,
    keyResolvers: {
      merchant: merchantStore.resolve,
      gateway: gatewayStore.resolve,
    },
    replayCacheByLabel: {
      merchant: replayMerchantCache,
      gateway: replayGatewayCache,
    },
  };
  const recorded = verifyAllLabels(dual, replayOpts);
  if (recorded.length !== 2 || recorded.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: verifyAllLabels x JwksKeyStore x replayCacheByLabel replay-isolation setup gave ${JSON.stringify(recorded)}`,
    );
  const split = verifyAllLabels(dualFreshGateway, replayOpts);
  if (
    split.length !== 2 ||
    split[0]?.label !== "merchant" ||
    split[0]?.ok ||
    split[0]?.code !== JWKS_REPLAY_ALL_CODE ||
    split[0]?.reason !== JWKS_REPLAY_ALL_REASON ||
    split[1]?.label !== "gateway" ||
    !split[1]?.ok ||
    split[1]?.keyId !== JWKS_REPLAY_ALL_GATEWAY_KID
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabels x JwksKeyStore x replayCacheByLabel replay-isolation split gave ${JSON.stringify(split)}`,
    );

  // Outside timing: a merchant key rotated out of
  // its store fails only that label, exactly
  // KEY_RESOLUTION_FAILED, while the gateway label
  // still verifies.
  const rotated = verifyAllLabels(dual, {
    now: JWKS_REPLAY_ALL_CREATED,
    keyResolvers: {
      merchant: rotatedMerchantStore.resolve,
      gateway: gatewayStore.resolve,
    },
  });
  if (
    rotated.length !== 2 ||
    rotated[0]?.label !== "merchant" ||
    rotated[0]?.ok ||
    rotated[0]?.code !== "KEY_RESOLUTION_FAILED" ||
    rotated[0]?.reason !== JWKS_REPLAY_ALL_ROTATED_REASON ||
    rotated[0]?.keyId !== JWKS_REPLAY_ALL_MERCHANT_KID ||
    rotated[1]?.label !== "gateway" ||
    !rotated[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: verifyAllLabels x JwksKeyStore x replayCacheByLabel rotated dual gave ${JSON.stringify(rotated)}`,
    );

  return measure(() => {
    assertPair("measured pass");
  }, ITERATIONS);
}

const EXPECTED_KEY_IDS_REQUIRE_TAG_CREATED = 1_700_000_000;
const EXPECTED_KEY_IDS_REQUIRE_TAG_MERCHANT_KID =
  "bench-expected-keyids-require-tag-merchant-1";
const EXPECTED_KEY_IDS_REQUIRE_TAG_GATEWAY_KID =
  "bench-expected-keyids-require-tag-gateway-1";
const EXPECTED_KEY_IDS_REQUIRE_TAG_GATEWAY_WRONG =
  "bench-expected-keyids-require-tag-gateway-wrong";
const EXPECTED_KEY_IDS_REQUIRE_TAG_VALUE =
  "bench-expected-keyids-require-tag-1";
const EXPECTED_KEY_IDS_REQUIRE_TAG_MISSING_CODE = "MISSING_TAG";
const EXPECTED_KEY_IDS_REQUIRE_TAG_MISSING_REASON =
  "signature carries no `tag` but requireTag is set";

/**
 * `verifyAllLabels` with `expectedKeyIds` plus the global
 * `requireTag` steady state: the combined keyid-pinning
 * and application-tag form a multi-party receiver uses
 * when every signer must both be the expected key and
 * bind its signature to the application protocol — the
 * merchant and gateway labels are each pinned to their
 * own keyid and the global tag requirement applies to
 * both labels (there is no per-label tag map here, so
 * the gateway cannot slip through untagged the way it
 * does under `requireTagByLabel: { merchant: true }`).
 * Every measured call runs both the per-label keyid
 * resolution and the post-cryptographic tag-presence
 * check for each label, which neither the plain
 * `expectedKeyIds` row (no tag requirement) nor the
 * `requireTagByLabel` row (gateway unmapped) ever
 * pays. One measured op verifies three dual-label
 * fixtures signed outside timing with `created`
 * pinned: the fully tagged dual (both labels ok, each
 * returned `keyId` equal to its pinned value and each
 * tag echoed); the merchant-untagged dual (merchant
 * exactly `MISSING_TAG` with the pinned reason and
 * its keyid still echoed — the failure is the missing
 * tag, not a keyid error — while the tagged gateway
 * label still verifies); and the wrong-gateway-keyid
 * dual (gateway exactly `KEYID_MISMATCH` with the
 * pinned reason while the merchant label still
 * verifies, proving the pin reads the carried keyid).
 * Outside timing, the opt-in halves are pinned once:
 * the merchant-untagged dual verifies with no option
 * passed, an explicit global `requireTag: false`
 * likewise lets it through, and the wrong-keyid dual
 * verifies when no keyid pins are configured. Zero
 * network, zero randomness in the measured assertions,
 * no wall clock (every verify instant is injected).
 */
function benchmarkVerifyAllExpectedKeyIdsRequireTag(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantTaggedSigned = signRequest(fixture, {
    keyId: EXPECTED_KEY_IDS_REQUIRE_TAG_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: EXPECTED_KEY_IDS_REQUIRE_TAG_CREATED,
    tag: EXPECTED_KEY_IDS_REQUIRE_TAG_VALUE,
  });
  const dualWithTag = addSignature(merchantTaggedSigned, {
    keyId: EXPECTED_KEY_IDS_REQUIRE_TAG_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: EXPECTED_KEY_IDS_REQUIRE_TAG_CREATED,
    tag: EXPECTED_KEY_IDS_REQUIRE_TAG_VALUE,
  });
  const merchantUntaggedSigned = signRequest(fixture, {
    keyId: EXPECTED_KEY_IDS_REQUIRE_TAG_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: EXPECTED_KEY_IDS_REQUIRE_TAG_CREATED,
  });
  const dualMerchantUntagged = addSignature(merchantUntaggedSigned, {
    keyId: EXPECTED_KEY_IDS_REQUIRE_TAG_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: EXPECTED_KEY_IDS_REQUIRE_TAG_CREATED,
    tag: EXPECTED_KEY_IDS_REQUIRE_TAG_VALUE,
  });
  const merchantTaggedForWrongKid = signRequest(fixture, {
    keyId: EXPECTED_KEY_IDS_REQUIRE_TAG_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: EXPECTED_KEY_IDS_REQUIRE_TAG_CREATED,
    tag: EXPECTED_KEY_IDS_REQUIRE_TAG_VALUE,
  });
  const dualWrongGatewayKid = addSignature(merchantTaggedForWrongKid, {
    keyId: EXPECTED_KEY_IDS_REQUIRE_TAG_GATEWAY_WRONG,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: EXPECTED_KEY_IDS_REQUIRE_TAG_CREATED,
    tag: EXPECTED_KEY_IDS_REQUIRE_TAG_VALUE,
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: EXPECTED_KEY_IDS_REQUIRE_TAG_CREATED,
    expectedKeyIds: {
      merchant: EXPECTED_KEY_IDS_REQUIRE_TAG_MERCHANT_KID,
      gateway: EXPECTED_KEY_IDS_REQUIRE_TAG_GATEWAY_KID,
    },
    requireTag: true,
  };
  const assertTriple = (where: string): void => {
    const accepted = verifyAllLabels(dualWithTag, verifyOpts);
    if (
      accepted.length !== 2 ||
      accepted[0]?.label !== "merchant" ||
      !accepted[0]?.ok ||
      accepted[0]?.keyId !==
        EXPECTED_KEY_IDS_REQUIRE_TAG_MERCHANT_KID ||
      accepted[0]?.tag !== EXPECTED_KEY_IDS_REQUIRE_TAG_VALUE ||
      accepted[1]?.label !== "gateway" ||
      !accepted[1]?.ok ||
      accepted[1]?.keyId !== EXPECTED_KEY_IDS_REQUIRE_TAG_GATEWAY_KID ||
      accepted[1]?.tag !== EXPECTED_KEY_IDS_REQUIRE_TAG_VALUE
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with expectedKeyIds + requireTag (${where}, tagged dual) gave ${JSON.stringify(accepted)}`,
      );
    const untagged = verifyAllLabels(dualMerchantUntagged, verifyOpts);
    if (
      untagged.length !== 2 ||
      untagged[0]?.label !== "merchant" ||
      untagged[0]?.ok ||
      untagged[0]?.code !== EXPECTED_KEY_IDS_REQUIRE_TAG_MISSING_CODE ||
      untagged[0]?.reason !== EXPECTED_KEY_IDS_REQUIRE_TAG_MISSING_REASON ||
      untagged[0]?.keyId !==
        EXPECTED_KEY_IDS_REQUIRE_TAG_MERCHANT_KID ||
      untagged[1]?.label !== "gateway" ||
      !untagged[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with expectedKeyIds + requireTag (${where}, merchant-untagged dual) gave ${JSON.stringify(untagged)}`,
      );
    const mismatched = verifyAllLabels(dualWrongGatewayKid, verifyOpts);
    if (
      mismatched.length !== 2 ||
      mismatched[0]?.label !== "merchant" ||
      !mismatched[0]?.ok ||
      mismatched[1]?.label !== "gateway" ||
      mismatched[1]?.ok ||
      mismatched[1]?.code !== "KEYID_MISMATCH" ||
      mismatched[1]?.reason !==
        `keyid mismatch: expected "${EXPECTED_KEY_IDS_REQUIRE_TAG_GATEWAY_KID}", got "${EXPECTED_KEY_IDS_REQUIRE_TAG_GATEWAY_WRONG}"` ||
      mismatched[1]?.keyId !== EXPECTED_KEY_IDS_REQUIRE_TAG_GATEWAY_WRONG
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with expectedKeyIds + requireTag (${where}, wrong-gateway-keyid dual) gave ${JSON.stringify(mismatched)}`,
      );
  };

  // Outside timing: all three fixtures self-check under
  // the combined options before any timing starts.
  assertTriple("outside timing");

  // Outside timing: with no option the same
  // merchant-untagged dual verifies — the global tag
  // requirement is opt-in and the default behaviour is
  // unchanged.
  const defaulted = verifyAllLabels(dualMerchantUntagged, {
    keys,
    now: EXPECTED_KEY_IDS_REQUIRE_TAG_CREATED,
  });
  if (defaulted.length !== 2 || defaulted.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: merchant-untagged default gave ${JSON.stringify(defaulted)}`,
    );

  // Outside timing: an explicit global `requireTag:
  // false` likewise lets the merchant-untagged dual
  // through — the flag, not the label name, drives the
  // check.
  const optedOut = verifyAllLabels(dualMerchantUntagged, {
    keys,
    now: EXPECTED_KEY_IDS_REQUIRE_TAG_CREATED,
    requireTag: false,
  });
  if (optedOut.length !== 2 || optedOut.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: merchant-untagged requireTag:false gave ${JSON.stringify(optedOut)}`,
    );

  // Outside timing: with no keyid pins configured the
  // wrong-gateway-keyid dual verifies under the global
  // tag requirement (both labels carry a tag) — keyid
  // pinning is opt-in, and the tag check alone does not
  // reject a merely unexpected keyid.
  const unpinned = verifyAllLabels(dualWrongGatewayKid, {
    keys,
    now: EXPECTED_KEY_IDS_REQUIRE_TAG_CREATED,
    requireTag: true,
  });
  if (unpinned.length !== 2 || unpinned.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: wrong-keyid unpinned gave ${JSON.stringify(unpinned)}`,
    );

  return measure(() => {
    assertTriple("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels` requireFreshnessByLabel
 * benchmark: two ed25519 key pairs (generated once,
 * outside timing), hand-built dual-label fixtures (built
 * with `buildSignatureBase` + `signatureInputValue` + a
 * raw ed25519 sign, the shape `test/requireFreshness.test.ts`
 * uses, because `signRequest` always emits both timestamps),
 * and the verifier's injected `now` at the `created`
 * instant. The merchant label is mapped `true` in
 * `requireCreatedByLabel` and the gateway label is mapped
 * `true` in `requireExpiresByLabel`, and both globals are
 * left unset, so each map entry drives only its own label.
 */
const REQUIRE_FRESHNESS_BY_LABEL_CREATED = 1_700_000_000;
const REQUIRE_FRESHNESS_BY_LABEL_EXPIRES =
  REQUIRE_FRESHNESS_BY_LABEL_CREATED + 600;
const REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_KID =
  "bench-require-freshness-by-label-merchant-1";
const REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_KID =
  "bench-require-freshness-by-label-gateway-1";
const REQUIRE_FRESHNESS_BY_LABEL_COVERED_COMPONENTS: string[] = [
  "@method",
  "@authority",
  "@path",
];
const REQUIRE_FRESHNESS_BY_LABEL_MISSING_CREATED_CODE = "MISSING_CREATED";
const REQUIRE_FRESHNESS_BY_LABEL_MISSING_CREATED_REASON =
  "signature carries no `created` timestamp but requireCreated is set";
const REQUIRE_FRESHNESS_BY_LABEL_MISSING_EXPIRES_CODE = "MISSING_EXPIRES";
const REQUIRE_FRESHNESS_BY_LABEL_MISSING_EXPIRES_REASON =
  "signature carries no `expires` timestamp but requireExpires is set";

/**
 * `verifyAllLabels` with `requireCreatedByLabel` /
 * `requireExpiresByLabel` steady state: the per-label
 * freshness-existence form a multi-party receiver uses
 * when each signer must bound its own signature differently
 * (the merchant signature must carry a `created` timestamp
 * so its age is auditable; the gateway signature must carry
 * an `expires` timestamp so its lifetime is bounded) —
 * every measured call runs the per-label map resolution and
 * the post-cryptographic presence check for each mapped
 * label, which the plain `verifyAllLabels` row above never
 * pays, because it passes no requirement. One measured op
 * verifies three dual-label fixtures: the fully dated dual
 * (both labels ok); the no-created-merchant dual (merchant
 * exactly `MISSING_CREATED` with the pinned reason while the
 * fully dated gateway label still verifies, proving the
 * merchant's map entry does not leak into the gateway); and
 * the no-expires-gateway dual (gateway exactly
 * `MISSING_EXPIRES` with the pinned reason while the fully
 * dated merchant label still verifies, proving the
 * gateway's map entry does not leak into the merchant).
 * Outside timing, the opt-in halves are pinned once: both
 * undated duals verify with no option passed, and explicit
 * `merchant: false` / `gateway: false` map entries likewise
 * let them through — the map entries, not the label names,
 * drive the checks. Zero network, zero randomness in the
 * measured assertions, no wall clock (every verify instant
 * is injected).
 */
function benchmarkVerifyAllRequireFreshnessByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const buildLabel = (
    params: SignatureParams,
    label: string,
    privateKey: KeyObject,
  ): SignedHttpRequest => {
    const base = buildSignatureBase(
      REQUIRE_FRESHNESS_BY_LABEL_COVERED_COMPONENTS,
      fixture,
      params,
    );
    const sig = edSign(null, Buffer.from(base, "utf8"), privateKey);
    return {
      method: fixture.method,
      url: fixture.url,
      headers: {
        "signature-input": signatureInputValue(
          label,
          REQUIRE_FRESHNESS_BY_LABEL_COVERED_COMPONENTS,
          params,
        ),
        signature: `${label}=:${sig.toString("base64")}:`,
      },
    };
  };
  const merge = (
    a: SignedHttpRequest,
    b: SignedHttpRequest,
  ): SignedHttpRequest => ({
    ...a,
    headers: {
      ...a.headers,
      "signature-input": `${a.headers["signature-input"]}, ${b.headers["signature-input"]}`,
      signature: `${a.headers["signature"]}, ${b.headers["signature"]}`,
    },
  });
  const merchantDated = buildLabel(
    {
      keyid: REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_KID,
      alg: "ed25519",
      created: REQUIRE_FRESHNESS_BY_LABEL_CREATED,
      expires: REQUIRE_FRESHNESS_BY_LABEL_EXPIRES,
    },
    "merchant",
    merchantPrivate,
  );
  const gatewayDated = buildLabel(
    {
      keyid: REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_KID,
      alg: "ed25519",
      created: REQUIRE_FRESHNESS_BY_LABEL_CREATED,
      expires: REQUIRE_FRESHNESS_BY_LABEL_EXPIRES,
    },
    "gateway",
    gatewayPrivate,
  );
  const merchantNoCreated = buildLabel(
    {
      keyid: REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_KID,
      alg: "ed25519",
      expires: REQUIRE_FRESHNESS_BY_LABEL_EXPIRES,
    },
    "merchant",
    merchantPrivate,
  );
  const gatewayNoExpires = buildLabel(
    {
      keyid: REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_KID,
      alg: "ed25519",
      created: REQUIRE_FRESHNESS_BY_LABEL_CREATED,
    },
    "gateway",
    gatewayPrivate,
  );
  const dualDated = merge(merchantDated, gatewayDated);
  const dualNoCreated = merge(merchantNoCreated, gatewayDated);
  const dualNoExpires = merge(merchantDated, gatewayNoExpires);
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: REQUIRE_FRESHNESS_BY_LABEL_CREATED,
    requireCreatedByLabel: { merchant: true },
    requireExpiresByLabel: { gateway: true },
  };
  const assertDual = (where: string): void => {
    const dated = verifyAllLabels(dualDated, verifyOpts);
    if (
      dated.length !== 2 ||
      dated[0]?.label !== "merchant" ||
      !dated[0]?.ok ||
      dated[1]?.label !== "gateway" ||
      !dated[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireFreshnessByLabel (${where}, dated dual) gave ${JSON.stringify(dated)}`,
      );
    const noCreated = verifyAllLabels(dualNoCreated, verifyOpts);
    if (
      noCreated.length !== 2 ||
      noCreated[0]?.label !== "merchant" ||
      noCreated[0]?.ok ||
      noCreated[0]?.code !==
        REQUIRE_FRESHNESS_BY_LABEL_MISSING_CREATED_CODE ||
      noCreated[0]?.reason !==
        REQUIRE_FRESHNESS_BY_LABEL_MISSING_CREATED_REASON ||
      noCreated[1]?.label !== "gateway" ||
      !noCreated[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireFreshnessByLabel (${where}, no-created-merchant dual) gave ${JSON.stringify(noCreated)}`,
      );
    const noExpires = verifyAllLabels(dualNoExpires, verifyOpts);
    if (
      noExpires.length !== 2 ||
      noExpires[0]?.label !== "merchant" ||
      !noExpires[0]?.ok ||
      noExpires[1]?.label !== "gateway" ||
      noExpires[1]?.ok ||
      noExpires[1]?.code !==
        REQUIRE_FRESHNESS_BY_LABEL_MISSING_EXPIRES_CODE ||
      noExpires[1]?.reason !==
        REQUIRE_FRESHNESS_BY_LABEL_MISSING_EXPIRES_REASON
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireFreshnessByLabel (${where}, no-expires-gateway dual) gave ${JSON.stringify(noExpires)}`,
      );
  };

  // Outside timing: all three fixtures self-check under
  // the per-label requirements before any timing starts.
  assertDual("outside timing");

  // Outside timing: with no option both undated duals
  // verify — the requirements are opt-in and the default
  // behaviour is unchanged.
  const defaultedNoCreated = verifyAllLabels(dualNoCreated, {
    keys,
    now: REQUIRE_FRESHNESS_BY_LABEL_CREATED,
  });
  if (
    defaultedNoCreated.length !== 2 ||
    defaultedNoCreated.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: no-created default gave ${JSON.stringify(defaultedNoCreated)}`,
    );
  const defaultedNoExpires = verifyAllLabels(dualNoExpires, {
    keys,
    now: REQUIRE_FRESHNESS_BY_LABEL_CREATED,
  });
  if (
    defaultedNoExpires.length !== 2 ||
    defaultedNoExpires.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: no-expires default gave ${JSON.stringify(defaultedNoExpires)}`,
    );

  // Outside timing: explicit `false` map entries likewise
  // let both undated duals through — the map entries, not
  // the label names, drive the checks.
  const optedOutNoCreated = verifyAllLabels(dualNoCreated, {
    keys,
    now: REQUIRE_FRESHNESS_BY_LABEL_CREATED,
    requireCreatedByLabel: { merchant: false },
  });
  if (
    optedOutNoCreated.length !== 2 ||
    optedOutNoCreated.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: no-created merchant:false gave ${JSON.stringify(optedOutNoCreated)}`,
    );
  const optedOutNoExpires = verifyAllLabels(dualNoExpires, {
    keys,
    now: REQUIRE_FRESHNESS_BY_LABEL_CREATED,
    requireExpiresByLabel: { gateway: false },
  });
  if (
    optedOutNoExpires.length !== 2 ||
    optedOutNoExpires.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: no-expires gateway:false gave ${JSON.stringify(optedOutNoExpires)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels` requireCreatedExpiresByLabel
 * benchmark: two ed25519 key pairs (generated once,
 * outside timing), hand-built dual-label fixtures (built
 * with `buildSignatureBase` + `signatureInputValue` + a
 * raw ed25519 sign, the shape `test/requireFreshness.test.ts`
 * uses, because `signRequest` always emits both timestamps),
 * and the verifier's injected `now` at the `created`
 * instant. The merchant label is mapped `true` in both
 * `requireCreatedByLabel` and `requireExpiresByLabel` and
 * the gateway label is mapped in neither, and both globals
 * are left unset, so the merchant must carry both
 * timestamps while the gateway must carry neither.
 */
const REQUIRE_CREATED_EXPIRES_BY_LABEL_CREATED = 1_700_000_000;
const REQUIRE_CREATED_EXPIRES_BY_LABEL_EXPIRES =
  REQUIRE_CREATED_EXPIRES_BY_LABEL_CREATED + 600;
const REQUIRE_CREATED_EXPIRES_BY_LABEL_MERCHANT_KID =
  "bench-require-created-expires-by-label-merchant-1";
const REQUIRE_CREATED_EXPIRES_BY_LABEL_GATEWAY_KID =
  "bench-require-created-expires-by-label-gateway-1";
const REQUIRE_CREATED_EXPIRES_BY_LABEL_COVERED_COMPONENTS: string[] = [
  "@method",
  "@authority",
  "@path",
];
const REQUIRE_CREATED_EXPIRES_BY_LABEL_MISSING_CREATED_CODE =
  "MISSING_CREATED";
const REQUIRE_CREATED_EXPIRES_BY_LABEL_MISSING_CREATED_REASON =
  "signature carries no `created` timestamp but requireCreated is set";
const REQUIRE_CREATED_EXPIRES_BY_LABEL_MISSING_EXPIRES_CODE =
  "MISSING_EXPIRES";
const REQUIRE_CREATED_EXPIRES_BY_LABEL_MISSING_EXPIRES_REASON =
  "signature carries no `expires` timestamp but requireExpires is set";

/**
 * `verifyAllLabels` with `requireCreatedByLabel` /
 * `requireExpiresByLabel` both mapped on one label: the
 * per-label dual-required freshness-existence form a
 * multi-party receiver uses when one signer must carry
 * both timestamps while the other carries neither (the
 * merchant signature must carry `created` so its age is
 * auditable and `expires` so its lifetime is bounded; the
 * gateway signature is under no presence requirement) —
 * every measured call runs the per-label map resolution
 * and the post-cryptographic presence checks for the
 * mapped label, which the plain `verifyAllLabels` row
 * above never pays, because it passes no requirement.
 * One measured op verifies four dual-label fixtures: the
 * fully dated dual (both labels ok); the
 * no-created-merchant dual (merchant exactly
 * `MISSING_CREATED` with the pinned reason while the
 * fully dated gateway label still verifies, proving the
 * merchant's created map entry does not leak into the
 * gateway); the no-expires-merchant dual (merchant
 * exactly `MISSING_EXPIRES` with the pinned reason while
 * the fully dated gateway label still verifies, proving
 * the merchant's expires map entry does not leak into
 * the gateway); and the undated-gateway dual (both
 * labels ok, proving the gateway's unmapped state passes
 * under the same options). Outside timing, the opt-in
 * halves are pinned once: a both-missing merchant dual
 * reports `MISSING_CREATED` first (the created check
 * runs before the expires check, so the two dimensions
 * cannot be violated at once); all undated duals verify
 * with no option passed; and explicit `false` map entries
 * likewise let them through — the map entries, not the
 * label names, drive the checks. Zero network, zero
 * randomness in the measured assertions, no wall clock
 * (every verify instant is injected).
 */
function benchmarkVerifyAllRequireCreatedExpiresByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const buildLabel = (
    params: SignatureParams,
    label: string,
    privateKey: KeyObject,
  ): SignedHttpRequest => {
    const base = buildSignatureBase(
      REQUIRE_CREATED_EXPIRES_BY_LABEL_COVERED_COMPONENTS,
      fixture,
      params,
    );
    const sig = edSign(null, Buffer.from(base, "utf8"), privateKey);
    return {
      method: fixture.method,
      url: fixture.url,
      headers: {
        "signature-input": signatureInputValue(
          label,
          REQUIRE_CREATED_EXPIRES_BY_LABEL_COVERED_COMPONENTS,
          params,
        ),
        signature: `${label}=:${sig.toString("base64")}:`,
      },
    };
  };
  const merge = (
    a: SignedHttpRequest,
    b: SignedHttpRequest,
  ): SignedHttpRequest => ({
    ...a,
    headers: {
      ...a.headers,
      "signature-input": `${a.headers["signature-input"]}, ${b.headers["signature-input"]}`,
      signature: `${a.headers["signature"]}, ${b.headers["signature"]}`,
    },
  });
  const merchantDated = buildLabel(
    {
      keyid: REQUIRE_CREATED_EXPIRES_BY_LABEL_MERCHANT_KID,
      alg: "ed25519",
      created: REQUIRE_CREATED_EXPIRES_BY_LABEL_CREATED,
      expires: REQUIRE_CREATED_EXPIRES_BY_LABEL_EXPIRES,
    },
    "merchant",
    merchantPrivate,
  );
  const gatewayDated = buildLabel(
    {
      keyid: REQUIRE_CREATED_EXPIRES_BY_LABEL_GATEWAY_KID,
      alg: "ed25519",
      created: REQUIRE_CREATED_EXPIRES_BY_LABEL_CREATED,
      expires: REQUIRE_CREATED_EXPIRES_BY_LABEL_EXPIRES,
    },
    "gateway",
    gatewayPrivate,
  );
  const merchantNoCreated = buildLabel(
    {
      keyid: REQUIRE_CREATED_EXPIRES_BY_LABEL_MERCHANT_KID,
      alg: "ed25519",
      expires: REQUIRE_CREATED_EXPIRES_BY_LABEL_EXPIRES,
    },
    "merchant",
    merchantPrivate,
  );
  const merchantNoExpires = buildLabel(
    {
      keyid: REQUIRE_CREATED_EXPIRES_BY_LABEL_MERCHANT_KID,
      alg: "ed25519",
      created: REQUIRE_CREATED_EXPIRES_BY_LABEL_CREATED,
    },
    "merchant",
    merchantPrivate,
  );
  const merchantUndated = buildLabel(
    {
      keyid: REQUIRE_CREATED_EXPIRES_BY_LABEL_MERCHANT_KID,
      alg: "ed25519",
    },
    "merchant",
    merchantPrivate,
  );
  const gatewayUndated = buildLabel(
    {
      keyid: REQUIRE_CREATED_EXPIRES_BY_LABEL_GATEWAY_KID,
      alg: "ed25519",
    },
    "gateway",
    gatewayPrivate,
  );
  const dualDated = merge(merchantDated, gatewayDated);
  const dualNoCreated = merge(merchantNoCreated, gatewayDated);
  const dualNoExpires = merge(merchantNoExpires, gatewayDated);
  const dualMerchantUndated = merge(merchantUndated, gatewayDated);
  const dualGatewayUndated = merge(merchantDated, gatewayUndated);
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: REQUIRE_CREATED_EXPIRES_BY_LABEL_CREATED,
    requireCreatedByLabel: { merchant: true },
    requireExpiresByLabel: { merchant: true },
  };
  const assertDual = (where: string): void => {
    const dated = verifyAllLabels(dualDated, verifyOpts);
    if (
      dated.length !== 2 ||
      dated[0]?.label !== "merchant" ||
      !dated[0]?.ok ||
      dated[1]?.label !== "gateway" ||
      !dated[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireCreatedExpiresByLabel (${where}, dated dual) gave ${JSON.stringify(dated)}`,
      );
    const noCreated = verifyAllLabels(dualNoCreated, verifyOpts);
    if (
      noCreated.length !== 2 ||
      noCreated[0]?.label !== "merchant" ||
      noCreated[0]?.ok ||
      noCreated[0]?.code !==
        REQUIRE_CREATED_EXPIRES_BY_LABEL_MISSING_CREATED_CODE ||
      noCreated[0]?.reason !==
        REQUIRE_CREATED_EXPIRES_BY_LABEL_MISSING_CREATED_REASON ||
      noCreated[1]?.label !== "gateway" ||
      !noCreated[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireCreatedExpiresByLabel (${where}, no-created-merchant dual) gave ${JSON.stringify(noCreated)}`,
      );
    const noExpires = verifyAllLabels(dualNoExpires, verifyOpts);
    if (
      noExpires.length !== 2 ||
      noExpires[0]?.label !== "merchant" ||
      noExpires[0]?.ok ||
      noExpires[0]?.code !==
        REQUIRE_CREATED_EXPIRES_BY_LABEL_MISSING_EXPIRES_CODE ||
      noExpires[0]?.reason !==
        REQUIRE_CREATED_EXPIRES_BY_LABEL_MISSING_EXPIRES_REASON ||
      noExpires[1]?.label !== "gateway" ||
      !noExpires[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireCreatedExpiresByLabel (${where}, no-expires-merchant dual) gave ${JSON.stringify(noExpires)}`,
      );
    const gatewayUndated = verifyAllLabels(dualGatewayUndated, verifyOpts);
    if (
      gatewayUndated.length !== 2 ||
      gatewayUndated[0]?.label !== "merchant" ||
      !gatewayUndated[0]?.ok ||
      gatewayUndated[1]?.label !== "gateway" ||
      !gatewayUndated[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with requireCreatedExpiresByLabel (${where}, undated-gateway dual) gave ${JSON.stringify(gatewayUndated)}`,
      );
  };

  // Outside timing: all four fixtures self-check under
  // the per-label requirements before any timing starts.
  assertDual("outside timing");

  // Outside timing: a both-missing merchant dual reports
  // MISSING_CREATED first — the created check runs before
  // the expires check — while the gateway label still
  // verifies.
  const merchantUndatedResult = verifyAllLabels(
    dualMerchantUndated,
    verifyOpts,
  );
  if (
    merchantUndatedResult.length !== 2 ||
    merchantUndatedResult[0]?.label !== "merchant" ||
    merchantUndatedResult[0]?.ok ||
    merchantUndatedResult[0]?.code !==
      REQUIRE_CREATED_EXPIRES_BY_LABEL_MISSING_CREATED_CODE ||
    merchantUndatedResult[0]?.reason !==
      REQUIRE_CREATED_EXPIRES_BY_LABEL_MISSING_CREATED_REASON ||
    merchantUndatedResult[1]?.label !== "gateway" ||
    !merchantUndatedResult[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: both-missing merchant gave ${JSON.stringify(merchantUndatedResult)}`,
    );

  // Outside timing: with no option all undated duals
  // verify — the requirements are opt-in and the default
  // behaviour is unchanged.
  for (const [name, dual] of [
    ["no-created", dualNoCreated],
    ["no-expires", dualNoExpires],
    ["merchant-undated", dualMerchantUndated],
    ["gateway-undated", dualGatewayUndated],
  ] as const) {
    const defaulted = verifyAllLabels(dual, {
      keys,
      now: REQUIRE_CREATED_EXPIRES_BY_LABEL_CREATED,
    });
    if (defaulted.length !== 2 || defaulted.some((r) => !r.ok))
      throw new Error(
        `benchmark self-check failed: ${name} default gave ${JSON.stringify(defaulted)}`,
      );
  }

  // Outside timing: explicit `false` map entries likewise
  // let all undated duals through — the map entries, not
  // the label names, drive the checks.
  const optedOutNoCreated = verifyAllLabels(dualNoCreated, {
    keys,
    now: REQUIRE_CREATED_EXPIRES_BY_LABEL_CREATED,
    requireCreatedByLabel: { merchant: false },
  });
  if (
    optedOutNoCreated.length !== 2 ||
    optedOutNoCreated.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: no-created merchant:false gave ${JSON.stringify(optedOutNoCreated)}`,
    );
  const optedOutNoExpires = verifyAllLabels(dualNoExpires, {
    keys,
    now: REQUIRE_CREATED_EXPIRES_BY_LABEL_CREATED,
    requireExpiresByLabel: { merchant: false },
  });
  if (
    optedOutNoExpires.length !== 2 ||
    optedOutNoExpires.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: no-expires merchant:false gave ${JSON.stringify(optedOutNoExpires)}`,
    );
  const optedOutUndated = verifyAllLabels(dualMerchantUndated, {
    keys,
    now: REQUIRE_CREATED_EXPIRES_BY_LABEL_CREATED,
    requireCreatedByLabel: { merchant: false },
    requireExpiresByLabel: { merchant: false },
  });
  if (
    optedOutUndated.length !== 2 ||
    optedOutUndated.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: merchant-undated both:false gave ${JSON.stringify(optedOutUndated)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels`
 * expectedKeyIds x requireNonceByLabel benchmark: two ed25519 key pairs
 * (generated once, outside timing), three dual-label fixtures signed
 * outside timing with `created` pinned under two pinned keyids
 * (merchant / gateway, the canonical multi-party labels), and the
 * verifier's injected `now` at the `created` instant. The merchant label
 * is mapped in both `expectedKeyIds` and `requireNonceByLabel` and the
 * gateway label is mapped only in `expectedKeyIds` — the combination
 * test (#702) pins, so neither map joins the
 * `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules and no
 * configuration error fires.
 */
const EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_CREATED = 1_700_000_000;
const EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_KID =
  "bench-expected-keyids-require-nonce-merchant-1";
const EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_GATEWAY_KID =
  "bench-expected-keyids-require-nonce-gateway-1";
const EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_WRONG_KID =
  "bench-expected-keyids-require-nonce-merchant-wrong";
const EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_NONCE_VALUE =
  "bench-expected-keyids-require-nonce-1";
const EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MISSING_NONCE_CODE =
  "MISSING_NONCE";
const EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MISSING_NONCE_REASON =
  "signature carries no `nonce` but requireNonce is set";
const EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_KEYID_MISMATCH_CODE =
  "KEYID_MISMATCH";

/**
 * `verifyAllLabels` with `expectedKeyIds` plus `requireNonceByLabel`
 * steady state: the combined per-label form a multi-party receiver uses
 * when the merchant must both pin its key and carry a nonce while the
 * gateway only pins its key — every measured call runs the per-label pin
 * resolution and the post-cryptographic keyid comparison for both labels
 * plus the per-label nonce-presence check for the merchant, which neither
 * single-map row above pays together. One measured op verifies three
 * duals: the pinned nonce-carrying dual (both labels ok, merchant nonce
 * returned, each keyid echoed at its pinned value); the pinned
 * nonce-less-merchant dual (merchant exactly `MISSING_NONCE` with the
 * pinned reason while the gateway still verifies, proving the pin does
 * not rescue a nonce-less signature); and the wrong-keyid
 * nonce-carrying dual (merchant exactly `KEYID_MISMATCH` with the pinned
 * reason while the gateway still verifies, proving the nonce requirement
 * does not mask a key-confusion failure — and, per the #702 order pin,
 * a both-violating merchant would report the keyid code first). Outside
 * timing, the fallback and opt-in halves are pinned once: a label missing
 * from both maps falls back to the global `expectedKeyId` with no nonce
 * requirement (matching fallback verifies both labels; a wrong global pin
 * fails only the fallback label with `KEYID_MISMATCH` while the
 * per-label-pinned merchant still verifies), the same nonce-less dual
 * verifies with no option passed, and an explicit `merchant: false` map
 * entry likewise lets the nonce-less merchant through. Zero network,
 * zero randomness in the measured assertions, no wall clock (every verify
 * instant is injected).
 */
function benchmarkVerifyAllExpectedKeyIdsRequireNonceByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const merchantWithNonceSigned = signRequest(fixture, {
    keyId: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_CREATED,
    nonce: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_NONCE_VALUE,
  });
  const dualWithNonce = addSignature(merchantWithNonceSigned, {
    keyId: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_CREATED,
  });
  const merchantWithoutNonceSigned = signRequest(fixture, {
    keyId: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_CREATED,
  });
  const dualWithoutNonce = addSignature(merchantWithoutNonceSigned, {
    keyId: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_CREATED,
  });
  const merchantWrongKidSigned = signRequest(fixture, {
    keyId: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_WRONG_KID,
    alg: "ed25519",
    key: merchantPrivate,
    label: "merchant",
    created: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_CREATED,
    nonce: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_NONCE_VALUE,
  });
  const dualWrongKid = addSignature(merchantWrongKidSigned, {
    keyId: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_GATEWAY_KID,
    alg: "ed25519",
    key: gatewayPrivate,
    label: "gateway",
    created: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_CREATED,
  });
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const verifyOpts = {
    keys,
    now: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_CREATED,
    expectedKeyIds: {
      merchant: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_KID,
      gateway: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_GATEWAY_KID,
    },
    requireNonceByLabel: { merchant: true },
  };
  const assertAll = (where: string): void => {
    const accepted = verifyAllLabels(dualWithNonce, verifyOpts);
    if (
      accepted.length !== 2 ||
      accepted[0]?.label !== "merchant" ||
      !accepted[0]?.ok ||
      accepted[0]?.nonce !==
        EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_NONCE_VALUE ||
      accepted[0]?.keyId !==
        EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_KID ||
      accepted[1]?.label !== "gateway" ||
      !accepted[1]?.ok ||
      accepted[1]?.keyId !==
        EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_GATEWAY_KID
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with expectedKeyIds x requireNonceByLabel (${where}, pinned nonce-carrying dual) gave ${JSON.stringify(accepted)}`,
      );
    const nonceLess = verifyAllLabels(dualWithoutNonce, verifyOpts);
    if (
      nonceLess.length !== 2 ||
      nonceLess[0]?.label !== "merchant" ||
      nonceLess[0]?.ok ||
      nonceLess[0]?.code !==
        EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MISSING_NONCE_CODE ||
      nonceLess[0]?.reason !==
        EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MISSING_NONCE_REASON ||
      nonceLess[1]?.label !== "gateway" ||
      !nonceLess[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with expectedKeyIds x requireNonceByLabel (${where}, pinned nonce-less-merchant dual) gave ${JSON.stringify(nonceLess)}`,
      );
    const wrongKid = verifyAllLabels(dualWrongKid, verifyOpts);
    if (
      wrongKid.length !== 2 ||
      wrongKid[0]?.label !== "merchant" ||
      wrongKid[0]?.ok ||
      wrongKid[0]?.code !==
        EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_KEYID_MISMATCH_CODE ||
      wrongKid[0]?.reason !==
        `keyid mismatch: expected "${EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_KID}", got "${EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_WRONG_KID}"` ||
      wrongKid[0]?.keyId !==
        EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_WRONG_KID ||
      wrongKid[1]?.label !== "gateway" ||
      !wrongKid[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with expectedKeyIds x requireNonceByLabel (${where}, wrong-keyid nonce-carrying dual) gave ${JSON.stringify(wrongKid)}`,
      );
  };

  // Outside timing: all three fixtures self-check under the combined
  // per-label options before any timing starts.
  assertAll("outside timing");

  // Outside timing: a label missing from both maps falls back to the
  // global `expectedKeyId` with no nonce requirement — here the gateway
  // label is unmapped in both maps and the global pin matches it, so
  // both labels verify.
  const fallbackOk = verifyAllLabels(dualWithNonce, {
    keys,
    now: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_CREATED,
    expectedKeyId: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_GATEWAY_KID,
    expectedKeyIds: {
      merchant: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_KID,
    },
    requireNonceByLabel: { merchant: true },
  });
  if (fallbackOk.length !== 2 || fallbackOk.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: global-fallback result ${JSON.stringify(fallbackOk)}`,
    );

  // Outside timing: with a wrong global pin the same fallback label
  // fails with `KEYID_MISMATCH` while the per-label-pinned merchant
  // still verifies — the global pin never overrides a per-label pin.
  const fallbackMismatch = verifyAllLabels(dualWithNonce, {
    keys,
    now: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_CREATED,
    expectedKeyId:
      EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_WRONG_KID,
    expectedKeyIds: {
      merchant: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_MERCHANT_KID,
    },
    requireNonceByLabel: { merchant: true },
  });
  if (
    fallbackMismatch.length !== 2 ||
    !fallbackMismatch[0]?.ok ||
    fallbackMismatch[1]?.ok ||
    fallbackMismatch[1]?.code !==
      EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_KEYID_MISMATCH_CODE ||
    fallbackMismatch[1]?.keyId !==
      EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_GATEWAY_KID
  )
    throw new Error(
      `benchmark self-check failed: global-fallback mismatch result ${JSON.stringify(fallbackMismatch)}`,
    );

  // Outside timing: with no option the same nonce-less dual verifies —
  // both checks are opt-in and the default behaviour is unchanged.
  const defaulted = verifyAllLabels(dualWithoutNonce, {
    keys,
    now: EXPECTED_KEY_IDS_REQUIRE_NONCE_BY_LABEL_CREATED,
  });
  if (defaulted.length !== 2 || defaulted.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: nonce-less default gave ${JSON.stringify(defaulted)}`,
    );

  // Outside timing: an explicit `merchant: false` map entry likewise
  // lets the nonce-less merchant label through — the map entry, not
  // the label name, drives the check.
  const optedOut = verifyAllLabels(dualWithoutNonce, {
    ...verifyOpts,
    requireNonceByLabel: { merchant: false },
  });
  if (optedOut.length !== 2 || optedOut.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: nonce-less merchant:false gave ${JSON.stringify(optedOut)}`,
    );

  return measure(() => {
    assertAll("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllLabels`
 * candidateKeysByLabel x maxSignatureAgeSecByLabel benchmark: three
 * ed25519 key pairs for the merchant rotation (old / new / retired,
 * generated once, outside timing), one HMAC secret for the gateway
 * (a single-element candidate list — the static-key equivalent,
 * because `candidateKeysByLabel` is mutually exclusive with `keys`,
 * the correction backlog #712 recorded), dual-label fixtures signed
 * outside timing with `created` pinned under two pinned keyids
 * (merchant / gateway, the canonical multi-party labels), and the
 * verifier's injected `now` at three instants: 60s after `created`
 * (inside both windows), 3600s after (outside the merchant's 300s
 * tight window, inside the gateway's 7200s wide window), and 8000s
 * after (outside both windows). The merchant label is mapped in
 * `candidateKeysByLabel` to [old, new] and in
 * `maxSignatureAgeSecByLabel` to 300; the gateway label is mapped
 * to its single secret and to 7200 — rotation must not widen a
 * label's age window, and a tight window must not break rotation.
 */
const CANDIDATE_KEYS_MAX_AGE_BY_LABEL_CREATED = 1_700_000_000;
const CANDIDATE_KEYS_MAX_AGE_BY_LABEL_IN_WINDOW_NOW =
  CANDIDATE_KEYS_MAX_AGE_BY_LABEL_CREATED + 60;
const CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_EXPIRED_NOW =
  CANDIDATE_KEYS_MAX_AGE_BY_LABEL_CREATED + 3600;
const CANDIDATE_KEYS_MAX_AGE_BY_LABEL_BOTH_EXPIRED_NOW =
  CANDIDATE_KEYS_MAX_AGE_BY_LABEL_CREATED + 8000;
const CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_KID =
  "bench-candidate-keys-max-age-by-label-merchant-1";
const CANDIDATE_KEYS_MAX_AGE_BY_LABEL_GATEWAY_KID =
  "bench-candidate-keys-max-age-by-label-gateway-1";
const CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_WINDOW = 300;
const CANDIDATE_KEYS_MAX_AGE_BY_LABEL_GATEWAY_WINDOW = 7200;
const CANDIDATE_KEYS_MAX_AGE_BY_LABEL_TOO_OLD_CODE = "SIGNATURE_TOO_OLD";
const CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MISMATCH_CODE = "SIGNATURE_MISMATCH";
const CANDIDATE_KEYS_MAX_AGE_BY_LABEL_EXCLUSION_ERROR =
  "verifyAllLabels: `candidateKeysByLabel`/`candidateKeys` is mutually exclusive with `keys`/`key` and `keyResolver`/`keyResolvers` — pass one or the other";

/**
 * `verifyAllLabels` with `candidateKeysByLabel` plus
 * `maxSignatureAgeSecByLabel` steady state: the combined
 * per-label form a multi-party receiver uses when one signer
 * rotates keys on its own schedule while each label's signature
 * carries its own freshness bound (the merchant signature is
 * only trusted for five minutes no matter which rotation key
 * signed it; the gateway signature stays trusted for two hours)
 * — every measured call runs both per-label map resolutions,
 * the ordered candidate walk for the merchant, and the
 * post-cryptographic age check for each label, which neither
 * single-map row above pays together. One measured op verifies
 * five duals: the in-window new-key dual (both labels ok, each
 * returned `keyId` echoing its pinned value, the merchant found
 * at the second candidate, proving the walk actually reaches
 * past the stale entry); the in-window old-key dual (both labels
 * ok, proving list membership survives the tight window); the
 * merchant-expired dual (merchant exactly `SIGNATURE_TOO_OLD`
 * with the pinned 3600s/300 reason while the gateway still
 * verifies, proving the windows do not leak across labels); the
 * both-expired dual (both labels exactly `SIGNATURE_TOO_OLD`
 * with their pinned 8000s reasons); and the in-window
 * retired-key dual (merchant exactly `SIGNATURE_MISMATCH`
 * while the gateway still verifies, proving a key the rotation
 * list no longer contains cannot be rescued by a fresh
 * signature). Outside timing, the isolation halves are pinned
 * once: swapped windows let the merchant's 1h-old signature
 * through while rejecting the gateway's; the same both-expired
 * dual verifies with the key source but no age window (both
 * age checks are opt-in); and the illegal shapes — an empty
 * candidate list, a negative window, and `candidateKeysByLabel`
 * combined with `keys` — throw instead of silently picking one
 * key source. Zero network, zero randomness in the measured
 * assertions, no wall clock (every verify instant is injected).
 */
function benchmarkVerifyAllCandidateKeysMaxAgeByLabel(): number {
  const { publicKey: merchantOldPublic, privateKey: merchantOldPrivate } =
    generateEd25519KeyPair();
  const { publicKey: merchantNewPublic, privateKey: merchantNewPrivate } =
    generateEd25519KeyPair();
  const { privateKey: merchantRetiredPrivate } = generateEd25519KeyPair();
  const gatewaySecret = secretKey(Buffer.alloc(32, 0xcc));
  const merchantNewSigned = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantNewPrivate,
    label: "merchant",
    created: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_CREATED,
  });
  const dualNew = addSignature(merchantNewSigned, {
    keyId: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    label: "gateway",
    created: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_CREATED,
  });
  const merchantOldSigned = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantOldPrivate,
    label: "merchant",
    created: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_CREATED,
  });
  const dualOld = addSignature(merchantOldSigned, {
    keyId: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    label: "gateway",
    created: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_CREATED,
  });
  const merchantRetiredSigned = signRequest(fixture, {
    keyId: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_KID,
    alg: "ed25519",
    key: merchantRetiredPrivate,
    label: "merchant",
    created: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_CREATED,
  });
  const dualRetired = addSignature(merchantRetiredSigned, {
    keyId: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    label: "gateway",
    created: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_CREATED,
  });
  const candidateKeysByLabel = {
    merchant: [merchantOldPublic, merchantNewPublic],
    gateway: [gatewaySecret],
  };
  const maxSignatureAgeSecByLabel = {
    merchant: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_WINDOW,
    gateway: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_GATEWAY_WINDOW,
  };
  const opts = (now: number) => ({
    candidateKeysByLabel,
    maxSignatureAgeSecByLabel,
    now,
  });
  const assertAll = (where: string): void => {
    const freshNew = verifyAllLabels(
      dualNew,
      opts(CANDIDATE_KEYS_MAX_AGE_BY_LABEL_IN_WINDOW_NOW),
    );
    if (
      freshNew.length !== 2 ||
      freshNew[0]?.label !== "merchant" ||
      !freshNew[0]?.ok ||
      freshNew[0]?.keyId !==
        CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_KID ||
      freshNew[1]?.label !== "gateway" ||
      !freshNew[1]?.ok ||
      freshNew[1]?.keyId !== CANDIDATE_KEYS_MAX_AGE_BY_LABEL_GATEWAY_KID
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysByLabel x maxSignatureAgeSecByLabel (${where}, in-window new-key dual) gave ${JSON.stringify(freshNew)}`,
      );
    const freshOld = verifyAllLabels(
      dualOld,
      opts(CANDIDATE_KEYS_MAX_AGE_BY_LABEL_IN_WINDOW_NOW),
    );
    if (
      freshOld.length !== 2 ||
      freshOld[0]?.label !== "merchant" ||
      !freshOld[0]?.ok ||
      freshOld[1]?.label !== "gateway" ||
      !freshOld[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysByLabel x maxSignatureAgeSecByLabel (${where}, in-window old-key dual) gave ${JSON.stringify(freshOld)}`,
      );
    const merchantExpired = verifyAllLabels(
      dualNew,
      opts(CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_EXPIRED_NOW),
    );
    if (
      merchantExpired.length !== 2 ||
      merchantExpired[0]?.label !== "merchant" ||
      merchantExpired[0]?.ok ||
      merchantExpired[0]?.code !==
        CANDIDATE_KEYS_MAX_AGE_BY_LABEL_TOO_OLD_CODE ||
      merchantExpired[0]?.reason !==
        `signature is too old: created 3600s ago, older than maxSignatureAgeSec=${CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_WINDOW}` ||
      merchantExpired[1]?.label !== "gateway" ||
      !merchantExpired[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysByLabel x maxSignatureAgeSecByLabel (${where}, merchant-expired dual) gave ${JSON.stringify(merchantExpired)}`,
      );
    const bothExpired = verifyAllLabels(
      dualNew,
      opts(CANDIDATE_KEYS_MAX_AGE_BY_LABEL_BOTH_EXPIRED_NOW),
    );
    if (
      bothExpired.length !== 2 ||
      bothExpired[0]?.label !== "merchant" ||
      bothExpired[0]?.ok ||
      bothExpired[0]?.code !==
        CANDIDATE_KEYS_MAX_AGE_BY_LABEL_TOO_OLD_CODE ||
      bothExpired[0]?.reason !==
        `signature is too old: created 8000s ago, older than maxSignatureAgeSec=${CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_WINDOW}` ||
      bothExpired[1]?.label !== "gateway" ||
      bothExpired[1]?.ok ||
      bothExpired[1]?.code !==
        CANDIDATE_KEYS_MAX_AGE_BY_LABEL_TOO_OLD_CODE ||
      bothExpired[1]?.reason !==
        `signature is too old: created 8000s ago, older than maxSignatureAgeSec=${CANDIDATE_KEYS_MAX_AGE_BY_LABEL_GATEWAY_WINDOW}`
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysByLabel x maxSignatureAgeSecByLabel (${where}, both-expired dual) gave ${JSON.stringify(bothExpired)}`,
      );
    const retired = verifyAllLabels(
      dualRetired,
      opts(CANDIDATE_KEYS_MAX_AGE_BY_LABEL_IN_WINDOW_NOW),
    );
    if (
      retired.length !== 2 ||
      retired[0]?.label !== "merchant" ||
      retired[0]?.ok ||
      retired[0]?.code !== CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MISMATCH_CODE ||
      retired[1]?.label !== "gateway" ||
      !retired[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllLabels with candidateKeysByLabel x maxSignatureAgeSecByLabel (${where}, retired-key dual) gave ${JSON.stringify(retired)}`,
      );
  };

  // Outside timing: all five fixtures self-check under the combined
  // per-label options before any timing starts.
  assertAll("outside timing");

  // Outside timing: swapped windows let the merchant's 1h-old
  // signature through while rejecting the gateway's — the windows
  // are per label and never leak across.
  const swapped = verifyAllLabels(
    dualNew,
    {
      candidateKeysByLabel,
      maxSignatureAgeSecByLabel: {
        merchant: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_GATEWAY_WINDOW,
        gateway: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_WINDOW,
      },
      now: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_EXPIRED_NOW,
    },
  );
  if (
    swapped.length !== 2 ||
    swapped[0]?.label !== "merchant" ||
    !swapped[0]?.ok ||
    swapped[1]?.label !== "gateway" ||
    swapped[1]?.ok ||
    swapped[1]?.code !== CANDIDATE_KEYS_MAX_AGE_BY_LABEL_TOO_OLD_CODE ||
    swapped[1]?.reason !==
      `signature is too old: created 3600s ago, older than maxSignatureAgeSec=${CANDIDATE_KEYS_MAX_AGE_BY_LABEL_MERCHANT_WINDOW}`
  )
    throw new Error(
      `benchmark self-check failed: swapped-window dual gave ${JSON.stringify(swapped)}`,
    );

  // Outside timing: with the key source but no age window the
  // same both-expired dual verifies — the age checks are opt-in
  // and the default behaviour is unchanged.
  const defaulted = verifyAllLabels(dualNew, {
    candidateKeysByLabel,
    now: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_BOTH_EXPIRED_NOW,
  });
  if (defaulted.length !== 2 || defaulted.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: both-expired default gave ${JSON.stringify(defaulted)}`,
    );

  // Outside timing: the illegal shapes throw instead of silently
  // picking one key source or one window.
  let emptyListError: unknown;
  try {
    verifyAllLabels(dualNew, {
      candidateKeysByLabel: { merchant: [] },
      maxSignatureAgeSecByLabel,
      now: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_IN_WINDOW_NOW,
    });
  } catch (e) {
    emptyListError = e;
  }
  if (!(emptyListError instanceof Error))
    throw new Error(
      "benchmark self-check failed: empty candidateKeysByLabel list did not throw",
    );
  let negativeWindowError: unknown;
  try {
    verifyAllLabels(dualNew, {
      candidateKeysByLabel,
      maxSignatureAgeSecByLabel: { merchant: -1, gateway: 7200 },
      now: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_IN_WINDOW_NOW,
    });
  } catch (e) {
    negativeWindowError = e;
  }
  if (!(negativeWindowError instanceof Error))
    throw new Error(
      "benchmark self-check failed: negative maxSignatureAgeSecByLabel window did not throw",
    );
  let exclusionError: unknown;
  try {
    verifyAllLabels(dualNew, {
      keys: { merchant: merchantNewPublic, gateway: gatewaySecret },
      candidateKeysByLabel,
      maxSignatureAgeSecByLabel,
      now: CANDIDATE_KEYS_MAX_AGE_BY_LABEL_IN_WINDOW_NOW,
    });
  } catch (e) {
    exclusionError = e;
  }
  if (
    !(exclusionError instanceof Error) ||
    exclusionError.message !==
      CANDIDATE_KEYS_MAX_AGE_BY_LABEL_EXCLUSION_ERROR
  )
    throw new Error(
      `benchmark self-check failed: candidateKeysByLabel + keys did not throw the pinned error, got ${exclusionError instanceof Error ? JSON.stringify(exclusionError.message) : String(exclusionError)}`,
    );

  return measure(() => {
    assertAll("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` algFallback
 * benchmark: the RFC 9421 Appendix B.2.5 hmac-sha256
 * wire value verbatim — its signature-input carries
 * `created` and `keyid` but no `alg` (`alg` is optional
 * per RFC 9421 §2.3) — verified against the §B.1.5
 * pinned shared secret, with the verifier's injected
 * `now` at the vector's own `created` instant, so no
 * wall clock is read.
 */
const ALG_FALLBACK_NOW = 1_618_884_473;
const ALG_FALLBACK_LABEL = "sig-b25";
const ALG_FALLBACK_KID = "test-shared-secret";
const ALG_FALLBACK_SECRET_B64 =
  "uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBt" +
  "bmHhIDi6pcl8jsasjlTMtDQ==";
const ALG_FALLBACK_SIGNATURE_INPUT = `sig-b25=("date" "@authority" "content-type");created=1618884473;keyid="test-shared-secret"`;
const ALG_FALLBACK_SIGNATURE_B64 =
  "pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=";
const ALG_FALLBACK_INFERRED_ALG = "hmac-sha256";
const ALG_FALLBACK_INCOMPATIBLE_ERROR =
  'verifyRequest: wire alg "ed25519" is incompatible with the configured key (a secret (symmetric) key) — pass a matching key or remove the algFallback "infer" opt-in';
const ALG_FALLBACK_UNINFERRABLE_ERROR =
  'verifyRequest: algFallback "infer" cannot infer an algorithm for an asymmetric ec key (secp256k1) — supported key shapes are secret keys (hmac-sha256), ed25519 keys, P-256 (prime256v1) EC keys, P-384 (secp384r1) EC keys, P-521 (secp521r1) EC keys, and RSA keys (rsa-pss-sha512)';
const ALG_FALLBACK_ED_CREATED = 1_700_000_000;
const ALG_FALLBACK_ED_KID = "bench-alg-fallback-ed25519";

/**
 * `verifyRequest` with `algFallback: "infer"` steady
 * state: the algorithm-inference form a receiver uses
 * for foreign signers that omit the optional `alg`
 * parameter — every measured call runs the key-shape
 * inference the plain verify rows above never pay,
 * because their fixtures always carry `alg` on the
 * wire. One measured op verifies the pinned B.2.5
 * no-`alg` fixture with `algFallback: "infer"` and
 * re-pins that the result is ok and that the inferred
 * `alg` and the returned `keyId` equal their pinned
 * values. Outside timing, the default and
 * configuration-error halves are pinned once: the
 * same wire with no opt-in returns exactly
 * `{ ok: false, code: "VERIFICATION_ERROR" }` (only
 * the code is pinned — the reason carries the crypto
 * layer's own message, the same half the CLI demo
 * pins), a wire `alg="ed25519"` verified under the
 * opt-in against a secret key throws the pinned
 * incompatible-key configuration error, and the same
 * no-`alg` wire verified under the opt-in against a
 * secp256k1 key — a shape with no supported mapping —
 * throws the pinned cannot-infer configuration
 * error. Zero network, zero randomness in the
 * measured assertions, no wall clock (the verifier
 * clock is the vector's pinned `created` instant;
 * the secp256k1 key pair is generated once outside
 * timing and only its shape is ever asserted).
 */
function benchmarkVerifyAlgFallback(): number {
  const wire: RequestLike = {
    method: "POST",
    url: "http://example.com/foo?param=Value&Pet=dog",
    headers: {
      date: "Tue, 20 Apr 2021 02:07:55 GMT",
      "content-type": "application/json",
      "signature-input": ALG_FALLBACK_SIGNATURE_INPUT,
      signature: `${ALG_FALLBACK_LABEL}=:${ALG_FALLBACK_SIGNATURE_B64}:`,
    },
  };
  const secret = secretKey(Buffer.from(ALG_FALLBACK_SECRET_B64, "base64"));
  const verifyOpts = {
    key: secret,
    label: ALG_FALLBACK_LABEL,
    now: ALG_FALLBACK_NOW,
    algFallback: "infer" as const,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(wire, verifyOpts);
    if (
      !r.ok ||
      r.alg !== ALG_FALLBACK_INFERRED_ALG ||
      r.keyId !== ALG_FALLBACK_KID ||
      r.label !== ALG_FALLBACK_LABEL
    )
      throw new Error(
        `benchmark self-check failed: verifyRequest with algFallback (${where}) gave ${JSON.stringify(r)} ` +
          `(expected ok with inferred alg ${JSON.stringify(ALG_FALLBACK_INFERRED_ALG)})`,
      );
  };

  // Outside timing: the no-alg B.2.5 wire verifies
  // under the opt-in, with the algorithm inferred
  // from the secret key's shape.
  assertAccepted("outside timing");

  // Outside timing: with no opt-in the same wire
  // keeps the legacy behavior — the `ed25519` default
  // is tried against the secret key and the crypto
  // layer rejects the shape.
  const defaulted = verifyRequest(wire, {
    key: secret,
    label: ALG_FALLBACK_LABEL,
    now: ALG_FALLBACK_NOW,
  });
  if (defaulted.ok || defaulted.code !== "VERIFICATION_ERROR")
    throw new Error(
      `benchmark self-check failed: no-opt-in result ${JSON.stringify(defaulted)} ` +
        `(expected VERIFICATION_ERROR)`,
    );

  // Outside timing: a wire `alg` that contradicts the
  // configured key's shape is a caller configuration
  // error with the pinned full message, not a
  // verification failure.
  const { privateKey: edPrivate } = generateEd25519KeyPair();
  const edSigned = signRequest(fixture, {
    keyId: ALG_FALLBACK_ED_KID,
    alg: "ed25519",
    key: edPrivate,
    created: ALG_FALLBACK_ED_CREATED,
  });
  let incompatibleError: string | undefined;
  try {
    verifyRequest(edSigned, {
      key: secret,
      now: ALG_FALLBACK_ED_CREATED,
      algFallback: "infer",
    });
  } catch (err) {
    incompatibleError = err instanceof Error ? err.message : String(err);
  }
  if (incompatibleError !== ALG_FALLBACK_INCOMPATIBLE_ERROR)
    throw new Error(
      `benchmark self-check failed: incompatible-alg error ${JSON.stringify(incompatibleError)} ` +
        `(expected the pinned configuration error)`,
    );

  // Outside timing: a key shape with no supported
  // mapping (secp256k1) throws the pinned cannot-infer
  // configuration error.
  const { publicKey: k1Public } = generateKeyPairSync("ec", {
    namedCurve: "secp256k1",
  });
  let uninferrableError: string | undefined;
  try {
    verifyRequest(wire, {
      key: k1Public,
      label: ALG_FALLBACK_LABEL,
      now: ALG_FALLBACK_NOW,
      algFallback: "infer",
    });
  } catch (err) {
    uninferrableError = err instanceof Error ? err.message : String(err);
  }
  if (uninferrableError !== ALG_FALLBACK_UNINFERRABLE_ERROR)
    throw new Error(
      `benchmark self-check failed: uninferrable-key error ${JSON.stringify(uninferrableError)} ` +
        `(expected the pinned configuration error)`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` requiredComponents
 * benchmark: one ed25519 key pair (generated once, outside
 * timing), a fixture signed outside timing covering exactly
 * the components a payment-gateway verifier wants covered —
 * `@method`, `@path` and `content-digest` — and a
 * `requiredComponents` list pinning those three, so the
 * measured steady state is the accepting path: the
 * pre-cryptographic coverage check the plain verify rows
 * above never pay, because they pass no such requirement.
 * The requirement check runs before any cryptography — a
 * missing component is a policy violation, not an
 * authenticity verdict — and comparison is case-insensitive,
 * matching the `cid.toLowerCase()` convention of
 * `resolveComponent`.
 */
const REQUIRED_COMPONENTS_KID = "bench-required-components-key-1";
const REQUIRED_COMPONENTS_COVERED: string[] = [
  "@method",
  "@path",
  "content-digest",
];
const REQUIRED_COMPONENTS_PINNED: string[] = [
  "@method",
  "@path",
  "content-digest",
];
const REQUIRED_COMPONENTS_CODE = "MISSING_REQUIRED_COMPONENT";
const REQUIRED_COMPONENTS_MISSING_ONE_REASON =
  'signature does not cover required component: "@authority"';
const REQUIRED_COMPONENTS_MISSING_TWO_REASON =
  'signature does not cover required components: "@authority", "@scheme"';
const REQUIRED_COMPONENTS_BAD_ENTRY_ERROR =
  'verifyRequest: `requiredComponents` entries must be non-empty strings, got ""';

/**
 * `verifyRequest` with `requiredComponents` steady state: the
 * coverage-policy form a receiver uses to refuse a
 * cryptographically valid signature that covers none of the
 * components it needs — every measured call runs the
 * pre-cryptographic component-coverage check and re-pins
 * that the fully-covered fixture is ok. Outside timing, the
 * rejecting and boundary halves are pinned once: one
 * missing required component returns exactly
 * `{ ok: false, code: "MISSING_REQUIRED_COMPONENT" }` with
 * the pinned singular-form reason, two missing give the
 * pinned plural-form reason, case-mismatched requirement
 * names (`Content-Digest`, `@PATH`) still match the
 * covered components, the same fixture verifies with the
 * option unset (the check is opt-in and the default is
 * unchanged), and an empty-string entry throws the pinned
 * configuration error. Zero network, zero randomness in
 * the measured assertions, no wall clock (the fixture
 * carries no lifetime parameters and the option is
 * clock-independent).
 */
function benchmarkVerifyRequiredComponents(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(fixture, {
    keyId: REQUIRED_COMPONENTS_KID,
    alg: "ed25519",
    key: privateKey,
    coveredComponents: REQUIRED_COMPONENTS_COVERED,
  });
  const verifyOpts = {
    key: publicKey,
    requiredComponents: REQUIRED_COMPONENTS_PINNED,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok)
      throw new Error(
        `benchmark self-check failed: verifyRequest with requiredComponents (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the fully-covered fixture verifies
  // under the requirement.
  assertAccepted("outside timing");

  // Outside timing: one missing required component is
  // rejected with the pinned code and the singular-form
  // reason.
  const missingOne = verifyRequest(signed, {
    key: publicKey,
    requiredComponents: [...REQUIRED_COMPONENTS_PINNED, "@authority"],
  });
  if (
    missingOne.ok ||
    missingOne.code !== REQUIRED_COMPONENTS_CODE ||
    missingOne.reason !== REQUIRED_COMPONENTS_MISSING_ONE_REASON
  )
    throw new Error(
      `benchmark self-check failed: missing-one result ${JSON.stringify(missingOne)} ` +
        "(expected MISSING_REQUIRED_COMPONENT)",
    );

  // Outside timing: two missing required components give
  // the plural-form reason.
  const missingTwo = verifyRequest(signed, {
    key: publicKey,
    requiredComponents: [...REQUIRED_COMPONENTS_PINNED, "@authority", "@scheme"],
  });
  if (
    missingTwo.ok ||
    missingTwo.code !== REQUIRED_COMPONENTS_CODE ||
    missingTwo.reason !== REQUIRED_COMPONENTS_MISSING_TWO_REASON
  )
    throw new Error(
      `benchmark self-check failed: missing-two result ${JSON.stringify(missingTwo)} ` +
        "(expected MISSING_REQUIRED_COMPONENT)",
    );

  // Outside timing: case-mismatched requirement names
  // still match — the comparison is case-insensitive.
  const caseMismatched = verifyRequest(signed, {
    key: publicKey,
    requiredComponents: ["Content-Digest", "@PATH"],
  });
  if (!caseMismatched.ok)
    throw new Error(
      `benchmark self-check failed: case-mismatched requiredComponents gave ${JSON.stringify(caseMismatched)}`,
    );

  // Outside timing: without the option the same fixture
  // verifies — the requirement is opt-in and the default
  // behaviour is unchanged.
  const defaulted = verifyRequest(signed, { key: publicKey });
  if (!defaulted.ok)
    throw new Error(
      `benchmark self-check failed: requiredComponents default gave ${JSON.stringify(defaulted)}`,
    );

  // Outside timing: an empty-string entry is a caller
  // configuration error and throws the pinned message.
  let badEntryError: string | undefined;
  try {
    verifyRequest(signed, {
      key: publicKey,
      requiredComponents: ["@method", ""],
    });
  } catch (err) {
    badEntryError = err instanceof Error ? err.message : String(err);
  }
  if (badEntryError !== REQUIRED_COMPONENTS_BAD_ENTRY_ERROR)
    throw new Error(
      `benchmark self-check failed: bad-entry error ${JSON.stringify(badEntryError)} ` +
        "(expected the pinned configuration error)",
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyRequest` allowedAlgs
 * benchmark: one RSA-PSS key pair (generated once, outside
 * timing), a fixture signed outside timing with `created`
 * pinned (the verifier's `now` injected at the `created`
 * instant — see ALLOWED_ALGS_* below), and two measured
 * rows over the same fixture shape. The hit row verifies
 * with a whitelist containing the wire algorithm, so
 * every measured call pays the full RSA-PSS verification;
 * the miss row verifies with a whitelist containing only
 * `ed25519`, so every measured call is rejected with
 * `ALG_NOT_ALLOWED` after header parsing and before any
 * cryptographic work. Outside timing, each row pins the
 * opposite half: the hit row pins that the same fixture
 * verifies with no whitelist (the whitelist is opt-in)
 * and that the ed25519-only whitelist rejects it; the
 * miss row pins that the same fixture verifies under the
 * hitting whitelist, so the rejection cannot be a bad
 * signature. Zero network, zero randomness in the
 * measured assertions, no wall clock (every verify
 * instant is injected).
 */
const ALLOWED_ALGS_CREATED = 1_700_000_000;
const ALLOWED_ALGS_KID = "bench-allowed-algs-key-1";
const ALLOWED_ALGS_HIT: SignAlg[] = ["rsa-pss-sha512"];
const ALLOWED_ALGS_MISS: SignAlg[] = ["ed25519"];
const ALLOWED_ALGS_CODE = "ALG_NOT_ALLOWED";
const ALLOWED_ALGS_MISS_REASON =
  'signature alg "rsa-pss-sha512" is not in the allowedAlgs whitelist';

function allowedAlgsRsaFixture(): {
  signed: SignedHttpRequest;
  publicKey: ReturnType<typeof generateRsaPssKeyPair>["publicKey"];
} {
  const { publicKey, privateKey } = generateRsaPssKeyPair();
  const signed = signRequest(fixture, {
    keyId: ALLOWED_ALGS_KID,
    alg: "rsa-pss-sha512",
    key: privateKey,
    created: ALLOWED_ALGS_CREATED,
  });
  return { signed, publicKey };
}

function benchmarkVerifyAllowedAlgsHit(): number {
  const { signed, publicKey } = allowedAlgsRsaFixture();
  const verifyOpts = {
    key: publicKey,
    now: ALLOWED_ALGS_CREATED,
    allowedAlgs: ALLOWED_ALGS_HIT,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (!r.ok || r.alg !== "rsa-pss-sha512" || r.keyId !== ALLOWED_ALGS_KID)
      throw new Error(
        `benchmark self-check failed: verifyRequest with allowedAlgs hit (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the fixture verifies under the
  // hitting whitelist.
  assertAccepted("outside timing");

  // Outside timing: the same fixture is rejected under
  // the missing whitelist, with the pinned code and
  // reason — the hit row is not measuring a path that
  // ignores the whitelist.
  const missed = verifyRequest(signed, {
    key: publicKey,
    now: ALLOWED_ALGS_CREATED,
    allowedAlgs: ALLOWED_ALGS_MISS,
  });
  if (
    missed.ok ||
    missed.code !== ALLOWED_ALGS_CODE ||
    missed.reason !== ALLOWED_ALGS_MISS_REASON ||
    missed.alg !== "rsa-pss-sha512"
  )
    throw new Error(
      `benchmark self-check failed: allowedAlgs miss result ${JSON.stringify(missed)} ` +
        "(expected ALG_NOT_ALLOWED)",
    );

  // Outside timing: without a whitelist the same
  // fixture verifies — the whitelist is opt-in and the
  // default behaviour is unchanged.
  const defaulted = verifyRequest(signed, {
    key: publicKey,
    now: ALLOWED_ALGS_CREATED,
  });
  if (!defaulted.ok)
    throw new Error(
      `benchmark self-check failed: allowedAlgs default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

function benchmarkVerifyAllowedAlgsMiss(): number {
  const { signed, publicKey } = allowedAlgsRsaFixture();
  const verifyOpts = {
    key: publicKey,
    now: ALLOWED_ALGS_CREATED,
    allowedAlgs: ALLOWED_ALGS_MISS,
  };
  const assertRejected = (where: string): void => {
    const r = verifyRequest(signed, verifyOpts);
    if (
      r.ok ||
      r.code !== ALLOWED_ALGS_CODE ||
      r.reason !== ALLOWED_ALGS_MISS_REASON ||
      r.alg !== "rsa-pss-sha512"
    )
      throw new Error(
        `benchmark self-check failed: verifyRequest with allowedAlgs miss (${where}) gave ${JSON.stringify(r)} ` +
          "(expected ALG_NOT_ALLOWED)",
      );
  };

  // Outside timing: the fixture is rejected under the
  // missing whitelist.
  assertRejected("outside timing");

  // Outside timing: the same fixture verifies under the
  // hitting whitelist, so the rejection is the whitelist
  // and not a bad signature.
  const hit = verifyRequest(signed, {
    key: publicKey,
    now: ALLOWED_ALGS_CREATED,
    allowedAlgs: ALLOWED_ALGS_HIT,
  });
  if (!hit.ok || hit.alg !== "rsa-pss-sha512")
    throw new Error(
      `benchmark self-check failed: allowedAlgs hit gave ${JSON.stringify(hit)}`,
    );

  return measure(() => {
    assertRejected("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `signResponse` / `verifyResponse` benchmark:
 * one ed25519 key pair (generated once, outside timing), a 200
 * response with a fixed JSON body, signed outside timing with
 * `created` pinned (the verifier's `now` injected 60 seconds
 * later, matching the response test's clock). The default covered
 * components for a response with a body are `@status` plus
 * `content-digest`, so the signed fixture's `coveredComponents`
 * and its `signature-input` header both pin `@status` — a row
 * that signed nothing, or signed without binding the status,
 * cannot pass the per-iteration shape check. Zero network (the
 * loopback `fromNodeResponse` rows already cover the HTTP
 * adaptation cost; these rows isolate the wrapper cost alone),
 * zero randomness in the measured assertions, no wall clock
 * (every verify instant is injected).
 */
const RESPONSE_BENCH_CREATED = 1_700_000_000;
const RESPONSE_BENCH_NOW = RESPONSE_BENCH_CREATED + 60;
const RESPONSE_BENCH_KID = "bench-response-key-1";
const RESPONSE_BENCH_GATEWAY_KID = "bench-response-gateway-key-1";
const RESPONSE_BENCH_BODY = JSON.stringify({ settled: true, amount: 100 });
const RESPONSE_BENCH_COVERED = ["@status", "content-digest"] as const;

function responseSigningFixture(): {
  response: { status: number; headers: Record<string, string>; body: string };
  signed: SignedHttpResponse;
  publicKey: ReturnType<typeof generateEd25519KeyPair>["publicKey"];
  privateKey: ReturnType<typeof generateEd25519KeyPair>["privateKey"];
} {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const response = { status: 200, headers: {}, body: RESPONSE_BENCH_BODY };
  const signed = signResponse(response, {
    keyId: RESPONSE_BENCH_KID,
    alg: "ed25519",
    key: privateKey,
    created: RESPONSE_BENCH_CREATED,
  });
  return { response, signed, publicKey, privateKey };
}

function assertSignedResponseShape(
  signed: SignedHttpResponse,
  where: string,
): void {
  if (
    signed.status !== 200 ||
    JSON.stringify(signed.coveredComponents) !==
      JSON.stringify(RESPONSE_BENCH_COVERED) ||
    !(signed.headers["signature-input"] as string).includes('"@status"') ||
    signed.headers["signature"] === undefined
  )
    throw new Error(
      `benchmark self-check failed: signResponse shape (${where}) gave ${JSON.stringify(signed)}`,
    );
}

function assertVerifiedResponse(where: string, result: {
  ok: boolean;
  alg?: string | undefined;
  keyId?: string | undefined;
  coveredComponents?: readonly string[] | undefined;
}): void {
  if (
    !result.ok ||
    result.alg !== "ed25519" ||
    result.keyId !== RESPONSE_BENCH_KID ||
    JSON.stringify(result.coveredComponents) !==
      JSON.stringify(RESPONSE_BENCH_COVERED)
  )
    throw new Error(
      `benchmark self-check failed: verifyResponse (${where}) gave ${JSON.stringify(result)}`,
    );
}

function assertResponseTamperRejected(
  signed: SignedHttpResponse,
  publicKey: ReturnType<typeof generateEd25519KeyPair>["publicKey"],
): void {
  const tampered = verifyResponse(
    { ...signed, status: 500 },
    { key: publicKey, now: RESPONSE_BENCH_NOW },
  );
  if (tampered.ok || tampered.code !== "SIGNATURE_MISMATCH")
    throw new Error(
      `benchmark self-check failed: tampered response status gave ${JSON.stringify(tampered)} ` +
        "(expected SIGNATURE_MISMATCH)",
    );
}

/**
 * Async twin of `assertResponseTamperRejected`: the same 200 -> 500
 * status tamper, rejected with SIGNATURE_MISMATCH through
 * `verifyResponseAsync` under the caller's async resolver.
 */
async function assertResponseTamperRejectedAsync(
  signed: SignedHttpResponse,
  publicKey: ReturnType<typeof generateEd25519KeyPair>["publicKey"],
  keyResolver: AsyncKeyResolver,
): Promise<void> {
  const tampered = await verifyResponseAsync(
    { ...signed, status: 500 },
    { keyResolver, now: RESPONSE_BENCH_NOW },
  );
  if (tampered.ok || tampered.code !== "SIGNATURE_MISMATCH")
    throw new Error(
      `benchmark self-check failed: tampered response status gave ${JSON.stringify(tampered)} ` +
        "(expected SIGNATURE_MISMATCH)",
    );
}

/**
 * Pinned shape of the `verifyResponseOrThrow` success identity over
 * the same single-signed fixture as `benchmarkVerifyResponse`: the
 * default `sig1` label, the pinned keyid / alg / `created`, and the
 * `@status` + content-digest coverage.
 */
function assertVerifiedResponseIdentity(
  where: string,
  result: {
    label: string;
    keyId?: string | undefined;
    alg?: string | undefined;
    created?: number | undefined;
    coveredComponents?: readonly string[] | undefined;
  },
): void {
  if (
    result.label !== "sig1" ||
    result.keyId !== RESPONSE_BENCH_KID ||
    result.alg !== "ed25519" ||
    result.created !== RESPONSE_BENCH_CREATED ||
    JSON.stringify(result.coveredComponents) !==
      JSON.stringify(RESPONSE_BENCH_COVERED)
  )
    throw new Error(
      `benchmark self-check failed: verifyResponseOrThrow (${where}) gave ${JSON.stringify(result)}`,
    );
}

/**
 * Throwing twin of `assertResponseTamperRejected`: the same 200 ->
 * 500 status flip must throw a `VerifyError` carrying the pinned
 * `SIGNATURE_MISMATCH` code for the `sig1` label, never return a
 * failure result.
 */
function assertResponseOrThrowTamperRejected(
  signed: SignedHttpResponse,
  publicKey: ReturnType<typeof generateEd25519KeyPair>["publicKey"],
): void {
  let thrown: unknown;
  try {
    verifyResponseOrThrow(
      { ...signed, status: 500 },
      { key: publicKey, now: RESPONSE_BENCH_NOW },
    );
  } catch (e) {
    thrown = e;
  }
  if (
    !isVerifyError(thrown) ||
    thrown.code !== "SIGNATURE_MISMATCH" ||
    thrown.label !== "sig1"
  )
    throw new Error(
      `benchmark self-check failed: verifyResponseOrThrow(tampered) gave ` +
        `${thrown instanceof Error ? `${thrown.name}: ${thrown.message}` : "no throw"} ` +
        "(expected VerifyError SIGNATURE_MISMATCH for sig1)",
    );
}

function benchmarkSignResponse(): number {
  const { response, privateKey, publicKey } = responseSigningFixture();

  // Outside timing: a freshly signed response verifies, and a
  // status-code tamper (200 -> 500) is rejected — the measured
  // sign row is not minting signatures nobody checks.
  const fresh = signResponse(response, {
    keyId: RESPONSE_BENCH_KID,
    alg: "ed25519",
    key: privateKey,
    created: RESPONSE_BENCH_CREATED,
  });
  assertSignedResponseShape(fresh, "outside timing");
  assertVerifiedResponse(
    "outside timing",
    verifyResponse(fresh, { key: publicKey, now: RESPONSE_BENCH_NOW }),
  );
  assertResponseTamperRejected(fresh, publicKey);

  // Measured pass: sign cost alone, pinned to the @status-binding
  // shape — no verify call inside timing, matching the
  // `benchmarkSignRequest` pattern.
  return measure(() => {
    const signed = signResponse(response, {
      keyId: RESPONSE_BENCH_KID,
      alg: "ed25519",
      key: privateKey,
      created: RESPONSE_BENCH_CREATED,
    });
    assertSignedResponseShape(signed, "measured pass");
  }, ITERATIONS);
}

function benchmarkVerifyResponse(): number {
  const { signed, publicKey } = responseSigningFixture();
  const verifyOpts = { key: publicKey, now: RESPONSE_BENCH_NOW };

  // Outside timing: the fixture verifies, and a status-code
  // tamper (200 -> 500) is rejected with SIGNATURE_MISMATCH —
  // the measured verify row is not accepting an empty path.
  assertVerifiedResponse(
    "outside timing",
    verifyResponse(signed, verifyOpts),
  );
  assertResponseTamperRejected(signed, publicKey);

  return measure(() => {
    assertVerifiedResponse(
      "measured pass",
      verifyResponse(signed, verifyOpts),
    );
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyResponse` keyResolver benchmark:
 * two ed25519 key pairs (generated once, outside timing) held
 * in a plain Map keystore under these kids, and one signed
 * fixture response per kid over the shared response fixture
 * (the fixed 200 JSON settlement body), both signed outside
 * timing with `created` pinned at this instant — the verifier's
 * injected `now`, so no wall clock is read. The response-side
 * twin of the `verifyRequest keyResolver` row above: a gateway
 * callback whose signing key rotates pays one resolver call
 * per verification, and the response path forwards to
 * `verifyRequest`, so the lookup cost was never priced on the
 * response path itself.
 */
const RESPONSE_KEY_RESOLVER_KIDS = [
  "bench-response-resolver-key-1",
  "bench-response-resolver-key-2",
] as const;
const RESPONSE_KEY_RESOLVER_UNKNOWN_KID = "bench-response-resolver-unknown";
const RESPONSE_KEY_RESOLVER_SECRET = "secret-token-123";

/**
 * `verifyResponse` through a counting `keyResolver` steady state:
 * the keyid→key resolution form a gateway uses while its keys
 * rotate — every measured call first resolves the signature's
 * claimed `keyid` through the pinned Map resolver and only
 * then runs the cryptographic check, the cost the static-`key`
 * verify rows above never pay as a separate step. One measured
 * op verifies one fixture, alternating keyids by pass parity,
 * and re-pins ok and the matching `keyId` on every pass; the
 * counting resolver must be called exactly once per measured
 * op, so the row cannot be measuring a path that skips the
 * lookup or resolves twice. Outside timing, the fail-closed
 * half is pinned: a fixture signed under an unknown kid
 * returns exactly `{ ok: false, code: "KEY_RESOLUTION_FAILED" }`
 * carrying that kid and the pinned reason, and a throwing
 * resolver is contained to `VERIFICATION_ERROR` with the fixed
 * reason "key resolver threw an error" — the resolver's own
 * error text (here a fake secret token) never reaches the
 * verdict. Zero network, zero randomness in the measured
 * assertions, no wall clock (the verifier clock is the pinned
 * `created` instant).
 */
function benchmarkVerifyResponseKeyResolver(): number {
  const k1 = generateEd25519KeyPair();
  const k2 = generateEd25519KeyPair();
  const store = new Map<string, KeyObject>([
    [RESPONSE_KEY_RESOLVER_KIDS[0], k1.publicKey],
    [RESPONSE_KEY_RESOLVER_KIDS[1], k2.publicKey],
  ]);
  const calls = { total: 0, kid1: 0, kid2: 0 };
  const keyResolver = (id: string) => {
    calls.total++;
    if (id === RESPONSE_KEY_RESOLVER_KIDS[0]) calls.kid1++;
    else if (id === RESPONSE_KEY_RESOLVER_KIDS[1]) calls.kid2++;
    return store.get(id);
  };
  const response = { status: 200, headers: {}, body: RESPONSE_BENCH_BODY };
  const signed1 = signResponse(response, {
    keyId: RESPONSE_KEY_RESOLVER_KIDS[0],
    alg: "ed25519",
    key: k1.privateKey,
    created: RESPONSE_BENCH_CREATED,
  });
  const signed2 = signResponse(response, {
    keyId: RESPONSE_KEY_RESOLVER_KIDS[1],
    alg: "ed25519",
    key: k2.privateKey,
    created: RESPONSE_BENCH_CREATED,
  });
  const verifyOpts = { keyResolver, now: RESPONSE_BENCH_NOW };
  const assertResolved = (
    signed: SignedHttpResponse,
    kid: string,
    where: string,
  ): void => {
    const r = verifyResponse(signed, verifyOpts);
    if (!r.ok || r.keyId !== kid)
      throw new Error(
        `benchmark self-check failed: verifyResponse via keyResolver (${where}) gave ${JSON.stringify(r)} (expected ok for ${kid})`,
      );
  };

  // Outside timing: both keyids verify through the resolver.
  assertResolved(signed1, RESPONSE_KEY_RESOLVER_KIDS[0], "outside timing");
  assertResolved(signed2, RESPONSE_KEY_RESOLVER_KIDS[1], "outside timing");

  // Outside timing: an unknown keyid fails closed.
  const unknownSigned = signResponse(response, {
    keyId: RESPONSE_KEY_RESOLVER_UNKNOWN_KID,
    alg: "ed25519",
    key: k1.privateKey,
    created: RESPONSE_BENCH_CREATED,
  });
  const unknown = verifyResponse(unknownSigned, verifyOpts);
  if (
    unknown.ok ||
    unknown.code !== "KEY_RESOLUTION_FAILED" ||
    unknown.keyId !== RESPONSE_KEY_RESOLVER_UNKNOWN_KID ||
    unknown.reason !==
      `keyid "${RESPONSE_KEY_RESOLVER_UNKNOWN_KID}" could not be resolved to a key`
  )
    throw new Error(
      `benchmark self-check failed: unknown keyid result ${JSON.stringify(unknown)} ` +
        `(expected KEY_RESOLUTION_FAILED for ${RESPONSE_KEY_RESOLVER_UNKNOWN_KID})`,
    );

  // Outside timing: a throwing resolver is contained to
  // VERIFICATION_ERROR with no leak of its own error text.
  const throwing = verifyResponse(signed1, {
    keyResolver: () => {
      throw new Error(`vault exploded: ${RESPONSE_KEY_RESOLVER_SECRET}`);
    },
    now: RESPONSE_BENCH_NOW,
  });
  if (
    throwing.ok ||
    throwing.code !== "VERIFICATION_ERROR" ||
    throwing.reason !== "key resolver threw an error" ||
    JSON.stringify(throwing).includes(RESPONSE_KEY_RESOLVER_SECRET)
  )
    throw new Error(
      `benchmark self-check failed: throwing-resolver result ${JSON.stringify(throwing)} ` +
        `(expected VERIFICATION_ERROR "key resolver threw an error", no leak)`,
    );

  const outsideTimingCalls = calls.total;
  let pass = 0;
  const ops = measure(() => {
    const before = calls.total;
    const first = pass++ % 2 === 0;
    assertResolved(
      first ? signed1 : signed2,
      first ? RESPONSE_KEY_RESOLVER_KIDS[0] : RESPONSE_KEY_RESOLVER_KIDS[1],
      "measured pass",
    );
    if (calls.total - before !== 1)
      throw new Error(
        `benchmark self-check failed: verifyResponse via keyResolver (measured pass) called the resolver ${calls.total - before} times (expected 1)`,
      );
  }, ITERATIONS);
  if (calls.total !== outsideTimingCalls + WARMUP + ITERATIONS)
    throw new Error(
      `benchmark self-check failed: verifyResponse via keyResolver called the resolver ${calls.total - outsideTimingCalls} times in the timed loop (expected ${WARMUP + ITERATIONS})`,
    );
  if (calls.kid1 === 0 || calls.kid2 === 0)
    throw new Error(
      `benchmark self-check failed: verifyResponse via keyResolver never resolved one kid (kid1 ${calls.kid1}, kid2 ${calls.kid2})`,
    );
  return ops;
}

/**
 * Pinned shape of the `verifyResponse` requireContentDigest
 * benchmark: the same ed25519 response fixture as
 * `benchmarkVerifyResponse` (see RESPONSE_BENCH_* above),
 * signed outside timing with `created` pinned — the default
 * coverage mints a sha-512 `content-digest` over the fixed
 * settlement body and covers it, so the measured steady state
 * is the accepting path with the digest-presence check
 * included. The digest-less rejection fixture is a response
 * signed over `@status` only (the shape
 * `test/verifyResponseRequireContentDigest.test.ts` uses,
 * because `signResponse` with its default coverage emits a
 * digest whenever the body is covered and cannot mint a
 * digest-less body at all).
 */
const RESPONSE_REQUIRE_CONTENT_DIGEST_CODE = "MISSING_CONTENT_DIGEST";
const RESPONSE_REQUIRE_CONTENT_DIGEST_REASON =
  "request carries a non-empty body but no content-digest header and requireContentDigest is set";

/**
 * `verifyResponse` with `requireContentDigest` steady state:
 * the digest-presence form a receiver runs to refuse a
 * settlement callback whose non-empty body carries no
 * `content-digest` header before any key resolution or
 * crypto runs — every measured call runs the
 * pre-cryptographic presence check the plain verify rows
 * above never pay, because they set no requirement. One
 * measured op verifies the one pinned digest-carrying
 * fixture with `requireContentDigest: true` and re-pins
 * that the result is ok and the covered components include
 * `content-digest`. Outside timing, the rejecting half is
 * pinned once: a digest-less response under the option
 * returns exactly `{ ok: false, code:
 * "MISSING_CONTENT_DIGEST" }` with the pinned reason — so
 * the measured path cannot be an empty one — and the same
 * digest-less response still verifies with the option
 * unset, because the requirement is opt-in. (A forged
 * digest-less response reports `SIGNATURE_MISMATCH`, not
 * `MISSING_CONTENT_DIGEST` — the cryptographic check runs
 * first — pinned in
 * `test/verifyResponseRequireContentDigest.test.ts`, not
 * repeated here.) Zero network, zero randomness in the
 * measured assertions, no wall clock (every verify instant
 * is injected).
 */
function benchmarkVerifyResponseRequireContentDigest(): number {
  const { signed, publicKey, privateKey } = responseSigningFixture();
  if (!signed.headers["content-digest"]?.startsWith("sha-512=:"))
    throw new Error(
      `benchmark setup failed: signed response fixture carries no sha-512 content-digest header, got ${JSON.stringify(signed.headers["content-digest"])}`,
    );
  const verifyOpts = {
    key: publicKey,
    now: RESPONSE_BENCH_NOW,
    requireContentDigest: true,
  };
  const assertAccepted = (where: string): void => {
    const r = verifyResponse(signed, verifyOpts);
    if (!r.ok || !r.coveredComponents?.includes("content-digest"))
      throw new Error(
        `benchmark self-check failed: verifyResponse with requireContentDigest (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: the digest-carrying fixture verifies
  // under the requirement and the digest is covered.
  assertAccepted("outside timing");

  // Outside timing: a digest-less response under the option
  // is rejected with the pinned code and reason. Signed
  // over `@status` only: `signResponse` with its default
  // coverage always emits a digest when the body is covered,
  // so it cannot mint this shape.
  const digestLess = signResponse(
    { status: 200, headers: {}, body: RESPONSE_BENCH_BODY },
    {
      key: privateKey,
      keyId: RESPONSE_BENCH_KID,
      alg: "ed25519",
      created: RESPONSE_BENCH_CREATED,
      coveredComponents: ["@status"],
    },
  );
  if (digestLess.headers["content-digest"] !== undefined)
    throw new Error(
      "benchmark setup failed: digest-less fixture carries a content-digest header",
    );
  const missing = verifyResponse(digestLess, verifyOpts);
  if (
    missing.ok ||
    missing.code !== RESPONSE_REQUIRE_CONTENT_DIGEST_CODE ||
    missing.reason !== RESPONSE_REQUIRE_CONTENT_DIGEST_REASON
  )
    throw new Error(
      `benchmark self-check failed: digest-less result ${JSON.stringify(missing)} ` +
        `(expected MISSING_CONTENT_DIGEST)`,
    );

  // Outside timing: without the option the same
  // digest-less response verifies — the requirement is
  // opt-in and the default behaviour is unchanged.
  const defaulted = verifyResponse(digestLess, {
    key: publicKey,
    now: RESPONSE_BENCH_NOW,
  });
  if (!defaulted.ok)
    throw new Error(
      `benchmark self-check failed: digest-less default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyResponse` allowedAlgs benchmark:
 * the same ed25519 response fixture as `benchmarkVerifyResponse`
 * (see RESPONSE_BENCH_* above), measured twice. The hit row
 * verifies with a whitelist containing the wire algorithm, so
 * every measured call pays the full ed25519 verification; the
 * miss row verifies with a whitelist containing only
 * `hmac-sha256`, so every measured call is rejected with
 * `ALG_NOT_ALLOWED` after header parsing and before any
 * cryptographic work. Outside timing, each row pins the
 * opposite half and the no-whitelist default verifying, so a
 * rejection cannot be a bad signature and the hit cannot be a
 * path that ignores the whitelist. Zero network, zero
 * randomness in the measured assertions, no wall clock (every
 * verify instant is injected).
 */
const RESPONSE_ALLOWED_ALGS_HIT: SignAlg[] = ["ed25519"];
const RESPONSE_ALLOWED_ALGS_MISS: SignAlg[] = ["hmac-sha256"];
const RESPONSE_ALLOWED_ALGS_CODE = "ALG_NOT_ALLOWED";
const RESPONSE_ALLOWED_ALGS_MISS_REASON =
  'signature alg "ed25519" is not in the allowedAlgs whitelist';

function benchmarkVerifyResponseAllowedAlgsHit(): number {
  const { signed, publicKey } = responseSigningFixture();
  const verifyOpts = {
    key: publicKey,
    now: RESPONSE_BENCH_NOW,
    allowedAlgs: RESPONSE_ALLOWED_ALGS_HIT,
  };
  const assertAccepted = (where: string): void => {
    assertVerifiedResponse(where, verifyResponse(signed, verifyOpts));
  };

  // Outside timing: the fixture verifies under the hitting
  // whitelist.
  assertAccepted("outside timing");

  // Outside timing: the same fixture is rejected under the
  // missing whitelist, with the pinned code and reason — the
  // hit row is not measuring a path that ignores the whitelist.
  const missed = verifyResponse(signed, {
    key: publicKey,
    now: RESPONSE_BENCH_NOW,
    allowedAlgs: RESPONSE_ALLOWED_ALGS_MISS,
  });
  if (
    missed.ok ||
    missed.code !== RESPONSE_ALLOWED_ALGS_CODE ||
    missed.reason !== RESPONSE_ALLOWED_ALGS_MISS_REASON ||
    missed.alg !== "ed25519"
  )
    throw new Error(
      `benchmark self-check failed: verifyResponse allowedAlgs miss result ${JSON.stringify(missed)} ` +
        "(expected ALG_NOT_ALLOWED)",
    );

  // Outside timing: without a whitelist the same fixture
  // verifies — the whitelist is opt-in and the default
  // behaviour is unchanged.
  const defaulted = verifyResponse(signed, {
    key: publicKey,
    now: RESPONSE_BENCH_NOW,
  });
  if (!defaulted.ok)
    throw new Error(
      `benchmark self-check failed: verifyResponse allowedAlgs default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertAccepted("measured pass");
  }, ITERATIONS);
}

function benchmarkVerifyResponseAllowedAlgsMiss(): number {
  const { signed, publicKey } = responseSigningFixture();
  const verifyOpts = {
    key: publicKey,
    now: RESPONSE_BENCH_NOW,
    allowedAlgs: RESPONSE_ALLOWED_ALGS_MISS,
  };
  const assertRejected = (where: string): void => {
    const r = verifyResponse(signed, verifyOpts);
    if (
      r.ok ||
      r.code !== RESPONSE_ALLOWED_ALGS_CODE ||
      r.reason !== RESPONSE_ALLOWED_ALGS_MISS_REASON ||
      r.alg !== "ed25519"
    )
      throw new Error(
        `benchmark self-check failed: verifyResponse allowedAlgs miss (${where}) gave ${JSON.stringify(r)} ` +
          "(expected ALG_NOT_ALLOWED)",
      );
  };

  // Outside timing: the fixture is rejected under the missing
  // whitelist.
  assertRejected("outside timing");

  // Outside timing: the same fixture verifies under the hitting
  // whitelist, so the rejection is the whitelist and not a bad
  // signature.
  assertVerifiedResponse(
    "outside timing",
    verifyResponse(signed, {
      key: publicKey,
      now: RESPONSE_BENCH_NOW,
      allowedAlgs: RESPONSE_ALLOWED_ALGS_HIT,
    }),
  );

  // Outside timing: without a whitelist the same fixture
  // verifies — the whitelist is opt-in and the default
  // behaviour is unchanged.
  const defaulted = verifyResponse(signed, {
    key: publicKey,
    now: RESPONSE_BENCH_NOW,
  });
  if (!defaulted.ok)
    throw new Error(
      `benchmark self-check failed: verifyResponse allowedAlgs default gave ${JSON.stringify(defaulted)}`,
    );

  return measure(() => {
    assertRejected("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyResponse` replayCache
 * benchmark: the same ed25519 response fixture as
 * `benchmarkVerifyResponse` (see RESPONSE_BENCH_* above),
 * signed outside timing with `created` pinned and a pinned
 * `nonce` — the measured steady state is the
 * replay-rejecting path a settlement-webhook receiver runs
 * against its shared nonce store.
 */
const RESPONSE_REPLAY_CACHE_NONCE = "bench-response-replay-1";
const RESPONSE_REPLAY_CACHE_CODE = "NONCE_REPLAY";
const RESPONSE_REPLAY_CACHE_REASON =
  `nonce replay detected: "${RESPONSE_REPLAY_CACHE_NONCE}" was already seen`;
const RESPONSE_REPLAY_CACHE_REQUIRE_NONCE_CODE = "MISSING_NONCE";
const RESPONSE_REPLAY_CACHE_REQUIRE_NONCE_REASON =
  "signature carries no `nonce` but requireNonce is set";

/**
 * `verifyResponse` with `replayCache` steady state: the
 * response-side mirror of `benchmarkVerifyReplayCache` —
 * every measured op consults the cache the plain response
 * verify rows above never pay, because they pass no cache.
 * One measured op verifies the one pinned nonced response
 * fixture twice against a fresh `ReplayCache` sharing the
 * verifier's injected clock: the first verify records the
 * nonce and is ok (with the pinned nonce echoed), the
 * second is rejected with exactly the pinned `NONCE_REPLAY`
 * code and reason. Outside timing, the bypassing and
 * non-polluting halves are pinned once: without a cache the
 * same fixture verifies twice (both ok), a nonce-less
 * response verifies twice under a cache (nonce-less
 * responses bypass the cache entirely, size stays 0), a
 * forged response (status 200 -> 500) with a cache returns
 * `SIGNATURE_MISMATCH` — the cryptographic check runs
 * before the cache consultation, so a forgery never
 * pollutes the cache, and the unmodified fixture still
 * verifies (and is then replay-rejected) afterwards — and
 * a nonce-less response under `requireNonce` plus a cache
 * is rejected with exactly the pinned `MISSING_NONCE`
 * code and reason, so the measured path cannot be an empty
 * one. Zero network, zero randomness in the measured
 * assertions, no wall clock (every verify instant is
 * injected; the cache's own clock is that same pinned
 * instant).
 */
function benchmarkVerifyResponseReplayCache(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signResponse(
    { status: 200, headers: {}, body: RESPONSE_BENCH_BODY },
    {
      keyId: RESPONSE_BENCH_KID,
      alg: "ed25519",
      key: privateKey,
      created: RESPONSE_BENCH_CREATED,
      nonce: RESPONSE_REPLAY_CACHE_NONCE,
    },
  );

  const verifyWithCache = (cache: ReplayCache) =>
    verifyResponse(signed, {
      key: publicKey,
      now: RESPONSE_BENCH_NOW,
      maxSignatureAgeSec: REPLAY_CACHE_BENCH_MAX_AGE_SEC,
      replayCache: cache,
    });

  const assertReplayed = (cache: ReplayCache, where: string): void => {
    const r = verifyWithCache(cache);
    if (
      r.ok ||
      r.code !== RESPONSE_REPLAY_CACHE_CODE ||
      r.reason !== RESPONSE_REPLAY_CACHE_REASON ||
      r.nonce !== RESPONSE_REPLAY_CACHE_NONCE
    )
      throw new Error(
        `benchmark self-check failed: verifyResponse with replayCache (${where}) gave ${JSON.stringify(r)}`,
      );
  };

  // Outside timing: without a cache the same fixture
  // verifies twice — replay defense is opt-in and the
  // default behaviour is unchanged.
  const uncachedFirst = verifyResponse(signed, {
    key: publicKey,
    now: RESPONSE_BENCH_NOW,
  });
  const uncachedSecond = verifyResponse(signed, {
    key: publicKey,
    now: RESPONSE_BENCH_NOW,
  });
  if (!uncachedFirst.ok || !uncachedSecond.ok)
    throw new Error(
      `benchmark self-check failed: uncached response fixture gave ${JSON.stringify(uncachedFirst)} / ${JSON.stringify(uncachedSecond)}`,
    );

  // Outside timing: a nonce-less response verifies
  // twice under a cache — nonce-less responses
  // bypass the replay cache entirely.
  const nonceLess = signResponse(
    { status: 200, headers: {}, body: RESPONSE_BENCH_BODY },
    {
      keyId: RESPONSE_BENCH_KID,
      alg: "ed25519",
      key: privateKey,
      created: RESPONSE_BENCH_CREATED,
    },
  );
  const nonceLessCache = new ReplayCache({ now: () => RESPONSE_BENCH_NOW });
  const verifyNonceLess = () =>
    verifyResponse(nonceLess, {
      key: publicKey,
      now: RESPONSE_BENCH_NOW,
      replayCache: nonceLessCache,
    });
  if (!verifyNonceLess().ok || !verifyNonceLess().ok || nonceLessCache.size !== 0)
    throw new Error(
      `benchmark self-check failed: nonce-less response under cache did not verify twice with an empty cache`,
    );

  // Outside timing: a nonce-less response under
  // `requireNonce` plus a cache is rejected with
  // MISSING_NONCE — the requirement and the cache
  // compose, and the rejection happens before any
  // cache record.
  const required = verifyResponse(nonceLess, {
    key: publicKey,
    now: RESPONSE_BENCH_NOW,
    requireNonce: true,
    replayCache: nonceLessCache,
  });
  if (
    required.ok ||
    required.code !== RESPONSE_REPLAY_CACHE_REQUIRE_NONCE_CODE ||
    required.reason !== RESPONSE_REPLAY_CACHE_REQUIRE_NONCE_REASON
  )
    throw new Error(
      `benchmark self-check failed: nonce-less response under requireNonce + cache gave ${JSON.stringify(required)}`,
    );

  // Outside timing: a forged response (status 200 ->
  // 500) with a cache returns SIGNATURE_MISMATCH —
  // the cryptographic check runs before the cache
  // consultation, so a forgery never pollutes the
  // cache; the unmodified fixture still verifies and
  // is then replay-rejected afterwards.
  const poisonedCache = new ReplayCache({ now: () => RESPONSE_BENCH_NOW });
  const tampered = verifyResponse(
    { ...signed, status: 500 },
    {
      key: publicKey,
      now: RESPONSE_BENCH_NOW,
      maxSignatureAgeSec: REPLAY_CACHE_BENCH_MAX_AGE_SEC,
      replayCache: poisonedCache,
    },
  );
  if (
    tampered.ok ||
    tampered.code !== "SIGNATURE_MISMATCH" ||
    poisonedCache.size !== 0
  )
    throw new Error(
      `benchmark self-check failed: tampered response gave ${JSON.stringify(tampered)} ` +
        `(expected SIGNATURE_MISMATCH with an empty cache)`,
    );
  if (!verifyWithCache(poisonedCache).ok)
    throw new Error(
      `benchmark self-check failed: response fixture after forgery was rejected (cache was polluted)`,
    );
  assertReplayed(poisonedCache, "replay after unpolluted first verify");

  return measure(() => {
    const cache = new ReplayCache({ now: () => RESPONSE_BENCH_NOW });
    const first = verifyWithCache(cache);
    if (!first.ok || first.nonce !== RESPONSE_REPLAY_CACHE_NONCE)
      throw new Error(
        `benchmark self-check failed: verifyResponse with replayCache (measured first pass) gave ${JSON.stringify(first)}`,
      );
    assertReplayed(cache, "measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllResponseLabels`
 * replayCacheByLabel benchmark: the same dual-signed
 * settlement response as `benchmarkVerifyAllResponseLabels`
 * (merchant ed25519, gateway hmac-sha256, same `created`
 * pinned), with the same bare nonce in both labels — the
 * measured steady state is the per-label replay-defense
 * form a multi-party receiver runs when each signer mints
 * nonces in its own namespace.
 */
const RESPONSE_REPLAY_CACHE_BY_LABEL_NONCE = "bench-response-replay-shared-1";
const RESPONSE_REPLAY_CACHE_BY_LABEL_CODE = "NONCE_REPLAY";
const RESPONSE_REPLAY_CACHE_BY_LABEL_REASON =
  `nonce replay detected: "${RESPONSE_REPLAY_CACHE_BY_LABEL_NONCE}" was already seen`;

/**
 * `verifyAllResponseLabels` with `replayCacheByLabel`
 * steady state: the response-side mirror of
 * `benchmarkVerifyAllReplayCacheByLabel` — the same bare
 * nonce string in both labels must pass on first
 * presentation and replay-reject on second presentation in
 * each label's own store, which the single shared
 * `replayCache` row above never pays, because it consults
 * one store for every label. One measured op verifies the
 * dual twice against fresh per-label caches: the first call
 * records the nonce in each store (both labels ok, each
 * echoing the pinned nonce), the second call is
 * replay-rejected in both stores with exactly the pinned
 * `NONCE_REPLAY` code and reason — the cryptographic check
 * runs before the cache consultation, so the second call
 * still pays full verification per label plus the cache
 * lookup, exactly the path a receiver runs to refuse a
 * replayed multi-party response. Outside timing, the
 * shared-store contrast is pinned once: the same dual
 * under one global `replayCache` passes both labels on
 * first presentation and replay-rejects both on second
 * — since backlog #1412 the nonce is scoped by wire
 * keyid, so distinct keyids sharing a bare nonce no
 * longer collide (the pre-#1412 #643 contract holds only
 * within one keyid scope); the unmapped-label fallback
 * is pinned once (a merchant-only map over a global cache
 * passes both labels first and replay-rejects both second,
 * the gateway via the global store); and the no-cache
 * default is pinned once (both labels verify twice,
 * replay defense is opt-in). Zero network, zero
 * randomness in the measured assertions, no wall clock
 * (every verify instant is injected; each cache's own
 * clock is that same pinned instant).
 */
function benchmarkVerifyAllResponseLabelsReplayCacheByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const gatewaySecret = secretKey("gateway-shared-secret-32-bytes-0!");

  const merchantSigned = signResponse(
    { status: 200, headers: {}, body: RESPONSE_BENCH_BODY },
    {
      keyId: RESPONSE_BENCH_KID,
      alg: "ed25519",
      key: merchantPrivate,
      created: RESPONSE_BENCH_CREATED,
      label: "merchant",
      nonce: RESPONSE_REPLAY_CACHE_BY_LABEL_NONCE,
    },
  );
  const dual = addResponseSignature(merchantSigned, {
    keyId: RESPONSE_BENCH_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewaySecret,
    created: RESPONSE_BENCH_CREATED,
    label: "gateway",
    nonce: RESPONSE_REPLAY_CACHE_BY_LABEL_NONCE,
  });
  const verifyOpts = {
    key: merchantPublic,
    keys: { gateway: gatewaySecret },
    now: RESPONSE_BENCH_NOW,
    maxSignatureAgeSec: REPLAY_CACHE_BENCH_MAX_AGE_SEC,
  };
  const assertPair = (where: string): void => {
    const merchantCache = new ReplayCache({
      now: () => RESPONSE_BENCH_NOW,
    });
    const gatewayCache = new ReplayCache({
      now: () => RESPONSE_BENCH_NOW,
    });
    const first = verifyAllResponseLabels(dual, {
      ...verifyOpts,
      replayCacheByLabel: { merchant: merchantCache, gateway: gatewayCache },
    });
    if (
      first.length !== 2 ||
      first[0]?.label !== "merchant" ||
      !first[0]?.ok ||
      first[0]?.nonce !== RESPONSE_REPLAY_CACHE_BY_LABEL_NONCE ||
      first[1]?.label !== "gateway" ||
      !first[1]?.ok ||
      first[1]?.nonce !== RESPONSE_REPLAY_CACHE_BY_LABEL_NONCE
    )
      throw new Error(
        `benchmark self-check failed: verifyAllResponseLabels with replayCacheByLabel (${where}, first presentation) gave ${JSON.stringify(first)}`,
      );
    const second = verifyAllResponseLabels(dual, {
      ...verifyOpts,
      replayCacheByLabel: { merchant: merchantCache, gateway: gatewayCache },
    });
    if (
      second.length !== 2 ||
      second[0]?.label !== "merchant" ||
      second[0]?.ok ||
      second[0]?.code !== RESPONSE_REPLAY_CACHE_BY_LABEL_CODE ||
      second[0]?.reason !== RESPONSE_REPLAY_CACHE_BY_LABEL_REASON ||
      second[1]?.label !== "gateway" ||
      second[1]?.ok ||
      second[1]?.code !== RESPONSE_REPLAY_CACHE_BY_LABEL_CODE ||
      second[1]?.reason !== RESPONSE_REPLAY_CACHE_BY_LABEL_REASON
    )
      throw new Error(
        `benchmark self-check failed: verifyAllResponseLabels with replayCacheByLabel (${where}, second presentation) gave ${JSON.stringify(second)}`,
      );
  };

  // Outside timing: the per-label pair self-checks
  // before any timing starts.
  assertPair("outside timing");

  // Outside timing: the shared-store contrast — since
  // backlog #1412 the nonce is scoped by wire keyid,
  // so one global cache CAN serve two signers sharing
  // a bare nonce when their keyids differ: both labels
  // pass on first presentation (each under its own
  // scope) and both replay-reject on second
  // presentation. The pre-#1412 contract (one
  // bare-nonce namespace cannot serve two signers) now
  // holds only within one keyid scope.
  const sharedCache = new ReplayCache({
    now: () => RESPONSE_BENCH_NOW,
  });
  const shared = verifyAllResponseLabels(dual, {
    ...verifyOpts,
    replayCache: sharedCache,
  });
  if (
    shared.length !== 2 ||
    shared[0]?.label !== "merchant" ||
    !shared[0]?.ok ||
    shared[1]?.label !== "gateway" ||
    !shared[1]?.ok
  )
    throw new Error(
      `benchmark self-check failed: shared-cache contrast gave ${JSON.stringify(shared)}`,
    );
  const sharedSecond = verifyAllResponseLabels(dual, {
    ...verifyOpts,
    replayCache: sharedCache,
  });
  if (
    sharedSecond.length !== 2 ||
    sharedSecond[0]?.label !== "merchant" ||
    sharedSecond[0]?.ok ||
    sharedSecond[0]?.code !== RESPONSE_REPLAY_CACHE_BY_LABEL_CODE ||
    sharedSecond[0]?.reason !== RESPONSE_REPLAY_CACHE_BY_LABEL_REASON ||
    sharedSecond[1]?.label !== "gateway" ||
    sharedSecond[1]?.ok ||
    sharedSecond[1]?.code !== RESPONSE_REPLAY_CACHE_BY_LABEL_CODE ||
    sharedSecond[1]?.reason !== RESPONSE_REPLAY_CACHE_BY_LABEL_REASON
  )
    throw new Error(
      `benchmark self-check failed: shared-cache contrast second presentation gave ${JSON.stringify(sharedSecond)}`,
    );

  // Outside timing: an unmapped label falls back to
  // the global cache — a merchant-only map over a
  // global store passes both labels first and
  // replay-rejects both second (the gateway via the
  // global store).
  const merchantOnlyCache = new ReplayCache({
    now: () => RESPONSE_BENCH_NOW,
  });
  const globalCache = new ReplayCache({
    now: () => RESPONSE_BENCH_NOW,
  });
  const fallbackFirst = verifyAllResponseLabels(dual, {
    ...verifyOpts,
    replayCache: globalCache,
    replayCacheByLabel: { merchant: merchantOnlyCache },
  });
  const fallbackSecond = verifyAllResponseLabels(dual, {
    ...verifyOpts,
    replayCache: globalCache,
    replayCacheByLabel: { merchant: merchantOnlyCache },
  });
  if (
    fallbackFirst.length !== 2 ||
    fallbackFirst.some((r) => !r.ok) ||
    fallbackSecond.length !== 2 ||
    fallbackSecond.some(
      (r) =>
        r.ok ||
        r.code !== RESPONSE_REPLAY_CACHE_BY_LABEL_CODE ||
        r.reason !== RESPONSE_REPLAY_CACHE_BY_LABEL_REASON,
    )
  )
    throw new Error(
      `benchmark self-check failed: unmapped-label global fallback gave ${JSON.stringify(fallbackFirst)} / ${JSON.stringify(fallbackSecond)}`,
    );

  // Outside timing: with no cache the same dual
  // verifies twice — replay defense is opt-in and the
  // default behaviour is unchanged.
  const defaultFirst = verifyAllResponseLabels(dual, verifyOpts);
  const defaultSecond = verifyAllResponseLabels(dual, verifyOpts);
  if (
    defaultFirst.length !== 2 ||
    defaultFirst.some((r) => !r.ok) ||
    defaultSecond.length !== 2 ||
    defaultSecond.some((r) => !r.ok)
  )
    throw new Error(
      `benchmark self-check failed: no-cache default gave ${JSON.stringify(defaultFirst)} / ${JSON.stringify(defaultSecond)}`,
    );

  return measure(() => {
    assertPair("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `verifyAllResponseLabels` candidateKeysByLabel
 * benchmark: one fixed ed25519 key pair for the merchant
 * (generated once, outside timing), two 32-byte HMAC
 * secrets for the gateway rotation window (old + new,
 * fixed byte fills, no randomness), a third unrelated
 * ed25519 key pair whose public key stands in for a
 * retired merchant list, and three dual-label fixtures
 * signed outside timing with `created` pinned under
 * two pinned keyids (merchant / gateway, the canonical
 * multi-party labels) over the same settlement response
 * fixture as the plain `verifyAllResponseLabels` row,
 * with the verifier's injected `now` at the `created`
 * instant + 60s. The merchant label is mapped to its
 * single fixed key and the gateway label to its
 * `[old, new]` rotation list; no global `candidateKeys`
 * is set for the measured pass, so every label resolves
 * through the map alone.
 */
const RESPONSE_CANDIDATE_KEYS_BY_LABEL_MISMATCH_CODE =
  "SIGNATURE_MISMATCH";

/**
 * `verifyAllResponseLabels` with `candidateKeysByLabel`
 * steady state: the response-side twin of the
 * `verifyAllLabels candidateKeysByLabel` row — the
 * per-label rotation form a multi-party receiver runs
 * on the settlement-callback path when each signer
 * rotates keys on its own schedule (the merchant key
 * is fixed while the gateway rolls its HMAC secret,
 * the Stripe-style rollover scenario), which the
 * existing response verify rows never timed (they
 * pass a single fixed key per label, so the per-label
 * map resolution and the ordered candidate walk were
 * never a measured cost on the response side, and the
 * response path forwards to `verifyAllLabels`). One
 * measured op verifies three dual-label fixtures: the
 * new-secret dual (both labels ok, the gateway found
 * at the second candidate, proving the walk actually
 * reaches past the stale entry); the old-secret dual
 * (both labels ok, proving the rotation window still
 * accepts the outgoing secret); and the
 * retired-merchant-list dual (merchant exactly
 * `SIGNATURE_MISMATCH` while the gateway label still
 * verifies, proving each label tries only its own
 * candidate list — a pooled list would let the
 * merchant failure leak, or the gateway success
 * depend on the merchant's entry). Outside timing,
 * the fallback and configuration halves are pinned
 * once: the same new-secret dual verifies when the
 * gateway label is missing from the map and the
 * rotation list is passed as the global
 * `candidateKeys` instead, and combining
 * `candidateKeysByLabel` with `keys` throws the
 * pinned mutual-exclusion configuration error. Zero
 * network, zero randomness in the measured assertions,
 * no wall clock (every verify instant is injected).
 */
function benchmarkVerifyAllResponseLabelsCandidateKeysByLabel(): number {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: unrelatedPublic } = generateEd25519KeyPair();
  const gatewayOld = secretKey(Buffer.alloc(32, 0xaa));
  const gatewayNew = secretKey(Buffer.alloc(32, 0xbb));
  const merchantSigned = signResponse(
    { status: 200, headers: {}, body: RESPONSE_BENCH_BODY },
    {
      keyId: RESPONSE_BENCH_KID,
      alg: "ed25519",
      key: merchantPrivate,
      created: RESPONSE_BENCH_CREATED,
      label: "merchant",
    },
  );
  const dualNew = addResponseSignature(merchantSigned, {
    keyId: RESPONSE_BENCH_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewayNew,
    created: RESPONSE_BENCH_CREATED,
    label: "gateway",
  });
  const dualOld = addResponseSignature(merchantSigned, {
    keyId: RESPONSE_BENCH_GATEWAY_KID,
    alg: "hmac-sha256",
    key: gatewayOld,
    created: RESPONSE_BENCH_CREATED,
    label: "gateway",
  });
  const verifyOpts = {
    candidateKeysByLabel: {
      merchant: [merchantPublic],
      gateway: [gatewayOld, gatewayNew],
    },
    now: RESPONSE_BENCH_NOW,
  };
  const swappedOpts = {
    candidateKeysByLabel: {
      merchant: [unrelatedPublic],
      gateway: [gatewayOld, gatewayNew],
    },
    now: RESPONSE_BENCH_NOW,
  };
  const assertDual = (where: string): void => {
    const rotated = verifyAllResponseLabels(dualNew, verifyOpts);
    if (
      rotated.length !== 2 ||
      rotated[0]?.label !== "merchant" ||
      !rotated[0]?.ok ||
      rotated[1]?.label !== "gateway" ||
      !rotated[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllResponseLabels with candidateKeysByLabel (${where}, new-secret dual) gave ${JSON.stringify(rotated)}`,
      );
    const windowed = verifyAllResponseLabels(dualOld, verifyOpts);
    if (
      windowed.length !== 2 ||
      windowed[0]?.label !== "merchant" ||
      !windowed[0]?.ok ||
      windowed[1]?.label !== "gateway" ||
      !windowed[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllResponseLabels with candidateKeysByLabel (${where}, old-secret dual) gave ${JSON.stringify(windowed)}`,
      );
    const isolated = verifyAllResponseLabels(dualNew, swappedOpts);
    if (
      isolated.length !== 2 ||
      isolated[0]?.label !== "merchant" ||
      isolated[0]?.ok ||
      isolated[0]?.code !==
        RESPONSE_CANDIDATE_KEYS_BY_LABEL_MISMATCH_CODE ||
      isolated[1]?.label !== "gateway" ||
      !isolated[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: verifyAllResponseLabels with candidateKeysByLabel (${where}, retired-merchant-list dual) gave ${JSON.stringify(isolated)}`,
      );
  };

  // Outside timing: all three fixtures self-check under
  // the per-label map before any timing starts.
  assertDual("outside timing");

  // Outside timing: a label missing from the map falls
  // back to the global `candidateKeys` — the gateway
  // verifies off the global rotation list while the
  // merchant still resolves through its map entry.
  const fallback = verifyAllResponseLabels(dualNew, {
    candidateKeys: [gatewayOld, gatewayNew],
    candidateKeysByLabel: { merchant: [merchantPublic] },
    now: RESPONSE_BENCH_NOW,
  });
  if (fallback.length !== 2 || fallback.some((r) => !r.ok))
    throw new Error(
      `benchmark self-check failed: candidateKeysByLabel global fallback gave ${JSON.stringify(fallback)}`,
    );

  // Outside timing: combining `candidateKeysByLabel`
  // with `keys` throws the pinned mutual-exclusion
  // configuration error instead of silently picking
  // one key source.
  let exclusionError: unknown;
  try {
    verifyAllResponseLabels(dualNew, {
      keys: { merchant: merchantPublic },
      candidateKeysByLabel: {
        merchant: [merchantPublic],
        gateway: [gatewayOld, gatewayNew],
      },
      now: RESPONSE_BENCH_NOW,
    });
  } catch (e) {
    exclusionError = e;
  }
  if (
    !(exclusionError instanceof Error) ||
    exclusionError.message !==
      "verifyAllLabels: `candidateKeysByLabel`/`candidateKeys` is mutually exclusive with `keys`/`key` and `keyResolver`/`keyResolvers` — pass one or the other"
  )
    throw new Error(
      `benchmark self-check failed: candidateKeysByLabel + keys did not throw the pinned error, got ${exclusionError instanceof Error ? JSON.stringify(exclusionError.message) : String(exclusionError)}`,
    );

  return measure(() => {
    assertDual("measured pass");
  }, ITERATIONS);
}

/**
 * Pinned shape of the `JwksKeyStore.refreshIfStale` benchmark store:
 * one ed25519 key (generated once, outside timing) published under
 * this kid by the counting fake fetch, a 120-second TTL, and an
 * injected clock starting at this instant. Every measured call
 * advances the clock by exactly the TTL — `isStale()` uses `>=`
 * semantics, so the snapshot is stale at the boundary — and must
 * therefore fetch exactly once.
 */
const JWKS_REFRESH_T0_SEC = 1_700_000_000;
const JWKS_REFRESH_TTL_SEC = 120;
const JWKS_REFRESH_KID = "bench-refresh-key";

/**
 * `JwksKeyStore.refreshIfStale` on a stale snapshot: the refresh
 * direction the resolve/export rows never pay — stale check against
 * the injected clock, one fetch of the pinned JWKS document (fake
 * fetch, zero network), JWK import and index rebuild by kid.
 * Outside timing, the not-stale case is pinned first: a fresh
 * snapshot's `refreshIfStale()` returns false and the fetch count
 * does not move. Every measured call then self-checks that it
 * refreshed (returned true), that the fetch count advanced by
 * exactly one, that the store is fresh again at the advanced
 * instant, and that the pinned kid resolves; after the measured
 * run the total fetch count must equal priming + warmup + timed
 * calls exactly.
 */
async function benchmarkJwksRefreshIfStale(): Promise<number> {
  const { publicKey } = generateEd25519KeyPair();
  const doc = {
    keys: [{ ...exportPublicKeyJwk(publicKey), kid: JWKS_REFRESH_KID }],
  };
  let fetchCalls = 0;
  const fetchImpl: JwksFetchImpl = async () => {
    fetchCalls++;
    return { ok: true, status: 200, json: async () => doc };
  };
  let t = JWKS_REFRESH_T0_SEC;
  const store = new JwksKeyStore(
    "https://gateway.example.com/.well-known/jwks.json",
    { fetchImpl, ttlSec: JWKS_REFRESH_TTL_SEC, now: () => t },
  );
  // Prime: a never-refreshed store is stale, so this fetches once.
  if ((await store.refreshIfStale()) !== true || fetchCalls !== 1)
    throw new Error(
      "benchmark self-check failed: priming refreshIfStale did not fetch exactly once",
    );
  // Outside timing: while fresh, refreshIfStale must not fetch.
  if ((await store.refreshIfStale()) !== false || fetchCalls !== 1)
    throw new Error(
      "benchmark self-check failed: fresh refreshIfStale fetched or reported a refresh",
    );
  if (store.resolve(JWKS_REFRESH_KID) === undefined)
    throw new Error(
      "benchmark self-check failed: primed store does not resolve the pinned kid",
    );
  const ops = await measureAsync(async () => {
    t += JWKS_REFRESH_TTL_SEC; // exactly at the >= boundary: stale
    const before = fetchCalls;
    if ((await store.refreshIfStale()) !== true)
      throw new Error(
        "benchmark self-check failed: stale refreshIfStale reported no refresh",
      );
    if (fetchCalls !== before + 1)
      throw new Error(
        `benchmark self-check failed: stale refreshIfStale made ${fetchCalls - before} fetches (expected 1)`,
      );
    if (store.isStale())
      throw new Error(
        "benchmark self-check failed: store still stale after refreshIfStale",
      );
    if (store.resolve(JWKS_REFRESH_KID) === undefined)
      throw new Error(
        "benchmark self-check failed: refreshed store does not resolve the pinned kid",
      );
  }, ITERATIONS);
  if (fetchCalls !== 1 + WARMUP + ITERATIONS)
    throw new Error(
      `benchmark self-check failed: refresh path made ${fetchCalls} fetches (expected ${1 + WARMUP + ITERATIONS})`,
    );
  if (store.stats().refreshes !== fetchCalls)
    throw new Error(
      `benchmark self-check failed: stats().refreshes ${store.stats().refreshes} (expected ${fetchCalls})`,
    );
  return ops;
}

/**
 * Pinned shape of the `JwksKeyStore.refresh` single-flight benchmark
 * store: one ed25519 key (generated once, outside timing) published
 * under this kid by the counting fake fetch, a 120-second TTL, an
 * injected clock starting at this instant, and this many concurrent
 * `refresh()` callers per measured batch.
 */
const JWKS_SINGLE_FLIGHT_T0_SEC = 1_700_000_000;
const JWKS_SINGLE_FLIGHT_TTL_SEC = 120;
const JWKS_SINGLE_FLIGHT_KID = "bench-single-flight-key";
const JWKS_SINGLE_FLIGHT_CONCURRENCY = 8;

/**
 * `JwksKeyStore.refresh` single-flight merging: the concurrent
 * direction the serial `refreshIfStale` row never pays — when a
 * gateway cold-starts or a rotation lands, many waiters call
 * `refresh()` at once and must share one fetch instead of
 * stampeding the JWKS endpoint. The store is primed once outside
 * timing, then its injected clock is advanced exactly to the TTL
 * boundary so the snapshot is stale when the measured batches
 * start. The counting fake fetch serves one pinned JWKS document
 * and resolves on a microtask tick (zero network, zero wall
 * clock). Every measured batch launches the pinned eight
 * concurrent `refresh()` calls and awaits them all, self-checking
 * that the fetch count advanced by exactly one, that
 * `stats().refreshes` advanced by exactly one, and that the
 * pinned kid resolves afterwards. Outside timing, a separate
 * failing store pins the shared-failure half of the contract:
 * one batch of eight waiters all receive the same rejection
 * object from exactly one fetch (counted once in
 * `stats().refreshFailures`), and the next `refresh()` after the
 * failure fetches again and succeeds — a failure is never cached.
 */
async function benchmarkJwksConcurrentRefresh(): Promise<number> {
  const { publicKey } = generateEd25519KeyPair();
  const doc = {
    keys: [
      { ...exportPublicKeyJwk(publicKey), kid: JWKS_SINGLE_FLIGHT_KID },
    ],
  };
  let fetchCalls = 0;
  const fetchImpl: JwksFetchImpl = async () => {
    fetchCalls++;
    await Promise.resolve(); // microtask tick, not a timer
    return { ok: true, status: 200, json: async () => doc };
  };
  let t = JWKS_SINGLE_FLIGHT_T0_SEC;
  const store = new JwksKeyStore(
    "https://gateway.example.com/.well-known/jwks.json",
    { fetchImpl, ttlSec: JWKS_SINGLE_FLIGHT_TTL_SEC, now: () => t },
  );
  // Prime: the first refresh fetches the pinned document once.
  await store.refresh();
  if (fetchCalls !== 1)
    throw new Error(
      "benchmark self-check failed: priming refresh did not fetch exactly once",
    );
  if (store.resolve(JWKS_SINGLE_FLIGHT_KID) === undefined)
    throw new Error(
      "benchmark self-check failed: primed store does not resolve the pinned kid",
    );
  // Stale construction: exactly at the >= TTL boundary.
  t += JWKS_SINGLE_FLIGHT_TTL_SEC;
  if (!store.isStale())
    throw new Error(
      "benchmark self-check failed: store is not stale at the TTL boundary",
    );
  // Outside timing: a shared failure reaches every waiter once.
  let failCalls = 0;
  let failFetch = true;
  const failFetchImpl: JwksFetchImpl = async () => {
    failCalls++;
    await Promise.resolve(); // microtask tick, not a timer
    if (failFetch) return { ok: false, status: 500, json: async () => ({}) };
    return { ok: true, status: 200, json: async () => doc };
  };
  const failStore = new JwksKeyStore(
    "https://gateway.example.com/.well-known/jwks.json",
    {
      fetchImpl: failFetchImpl,
      ttlSec: JWKS_SINGLE_FLIGHT_TTL_SEC,
      now: () => t,
    },
  );
  const settled = await Promise.allSettled(
    Array.from({ length: JWKS_SINGLE_FLIGHT_CONCURRENCY }, () =>
      failStore.refresh(),
    ),
  );
  if (failCalls !== 1)
    throw new Error(
      `benchmark self-check failed: failing batch made ${failCalls} fetches (expected 1)`,
    );
  const firstReason: unknown =
    settled[0]?.status === "rejected" ? settled[0].reason : undefined;
  if (
    !(firstReason instanceof Error) ||
    settled.some(
      (outcome) => outcome.status !== "rejected" || outcome.reason !== firstReason,
    )
  )
    throw new Error(
      "benchmark self-check failed: failing batch did not give every waiter the same rejection",
    );
  if (
    failStore.stats().refreshFailures !== 1 ||
    failStore.stats().refreshes !== 0
  )
    throw new Error(
      "benchmark self-check failed: failing batch was not counted exactly once",
    );
  // A settled failure is never cached: the next refresh fetches again.
  failFetch = false;
  await failStore.refresh();
  if (failCalls !== 1 + 1 || failStore.stats().refreshes !== 1)
    throw new Error(
      "benchmark self-check failed: refresh after a shared failure did not fetch again and succeed",
    );
  if (failStore.resolve(JWKS_SINGLE_FLIGHT_KID) === undefined)
    throw new Error(
      "benchmark self-check failed: retried store does not resolve the pinned kid",
    );
  const ops = await measureAsync(async () => {
    const beforeFetches = fetchCalls;
    const beforeRefreshes = store.stats().refreshes;
    await Promise.all(
      Array.from({ length: JWKS_SINGLE_FLIGHT_CONCURRENCY }, () =>
        store.refresh(),
      ),
    );
    if (fetchCalls !== beforeFetches + 1)
      throw new Error(
        `benchmark self-check failed: concurrent batch made ${fetchCalls - beforeFetches} fetches (expected 1)`,
      );
    if (store.stats().refreshes !== beforeRefreshes + 1)
      throw new Error(
        `benchmark self-check failed: concurrent batch counted ${store.stats().refreshes - beforeRefreshes} refreshes (expected 1)`,
      );
    if (store.resolve(JWKS_SINGLE_FLIGHT_KID) === undefined)
      throw new Error(
        "benchmark self-check failed: concurrent batch does not resolve the pinned kid",
      );
  }, ITERATIONS);
  if (fetchCalls !== 1 + WARMUP + ITERATIONS)
    throw new Error(
      `benchmark self-check failed: single-flight path made ${fetchCalls} fetches (expected ${1 + WARMUP + ITERATIONS})`,
    );
  if (store.stats().refreshes !== fetchCalls || store.stats().refreshFailures !== 0)
    throw new Error(
      `benchmark self-check failed: stats() ${JSON.stringify(store.stats())} (expected refreshes ${fetchCalls}, refreshFailures 0)`,
    );
  return ops;
}

/**
 * Pinned shape of the `JwksKeyStore.refresh` fetch-retry benchmark:
 * one ed25519 key (generated once, outside timing) published under
 * this kid, a retry budget of two (`fetchRetries: 2`) with a pinned
 * fixed backoff, and a stub sleep that records each requested delay
 * without waiting — so the measured cost is the retry loop itself
 * (three fetch attempts, JWK import, snapshot swap), never a real
 * wall-clock backoff, and zero network throughout.
 *
 * Outside timing, three halves of the retry contract are pinned
 * once: the scripted 500, 500, 200 refresh succeeds on the third
 * attempt with exactly two sleeps of the pinned backoff and the
 * pinned kid resolving afterwards; the terminal-4xx refresh fails
 * with the pinned HTTP 404 error after exactly one fetch and zero
 * sleeps (a 4xx is never retried); and the always-500 refresh
 * exhausts its budget with exactly three fetches, two sleeps, the
 * pinned HTTP 500 error, and exactly one `stats().refreshFailures`
 * (retries never multiply the counters). Every measured refresh
 * then re-pays the full scripted cycle — the measured store's fake
 * fetch answers 500, 500, 200 per refresh, keyed off the running
 * fetch count modulo three — and self-checks that it made exactly
 * three fetches, recorded exactly two sleeps of the pinned backoff,
 * counted exactly one `stats().refreshes`, and resolves the pinned
 * kid; after the measured run the totals must equal the scripted
 * cycle times warmup plus timed calls exactly.
 */
const JWKS_FETCH_RETRIES_KID = "bench-fetch-retries-key";
const JWKS_FETCH_RETRIES_RETRIES = 2;
const JWKS_FETCH_RETRIES_BACKOFF_MS = 250;
const JWKS_FETCH_RETRIES_URL =
  "https://gateway.example.com/.well-known/jwks.json";
const JWKS_FETCH_RETRIES_404_ERROR =
  `JwksKeyStore: JWKS fetch failed: HTTP 404 from ${JWKS_FETCH_RETRIES_URL}`;
const JWKS_FETCH_RETRIES_500_ERROR =
  `JwksKeyStore: JWKS fetch failed: HTTP 500 from ${JWKS_FETCH_RETRIES_URL}`;

async function benchmarkJwksFetchRetries(): Promise<number> {
  const { publicKey } = generateEd25519KeyPair();
  const doc = {
    keys: [
      { ...exportPublicKeyJwk(publicKey), kid: JWKS_FETCH_RETRIES_KID },
    ],
  };

  // Outside timing: the scripted 500, 500, 200 refresh pins the retry
  // count (three fetches, two sleeps) and the final snapshot.
  let scriptedCalls = 0;
  const scriptedSleeps: number[] = [];
  const scriptedStore = new JwksKeyStore(JWKS_FETCH_RETRIES_URL, {
    fetchImpl: async () => {
      scriptedCalls++;
      if (scriptedCalls <= 2)
        return { ok: false, status: 500, json: async () => ({}) };
      return { ok: true, status: 200, json: async () => doc };
    },
    fetchRetries: JWKS_FETCH_RETRIES_RETRIES,
    fetchBackoffMs: JWKS_FETCH_RETRIES_BACKOFF_MS,
    sleepImpl: async (ms: number) => {
      scriptedSleeps.push(ms);
    },
  });
  await scriptedStore.refresh();
  if (
    scriptedCalls !== 3 ||
    scriptedSleeps.length !== 2 ||
    scriptedSleeps.some((ms) => ms !== JWKS_FETCH_RETRIES_BACKOFF_MS) ||
    scriptedStore.resolve(JWKS_FETCH_RETRIES_KID) === undefined ||
    scriptedStore.stats().refreshes !== 1 ||
    scriptedStore.stats().refreshFailures !== 0
  )
    throw new Error(
      `benchmark self-check failed: scripted fetch-retries refresh gave ${scriptedCalls} fetches with sleeps ${JSON.stringify(scriptedSleeps)} and stats ${JSON.stringify(scriptedStore.stats())} (expected 3 fetches, 2 sleeps of ${JWKS_FETCH_RETRIES_BACKOFF_MS}ms, refreshes 1, refreshFailures 0)`,
    );

  // Outside timing: a 4xx response is terminal — one fetch, zero
  // sleeps, the pinned HTTP 404 error, counted once as a failure.
  let notFoundCalls = 0;
  const notFoundSleeps: number[] = [];
  const notFoundStore = new JwksKeyStore(JWKS_FETCH_RETRIES_URL, {
    fetchImpl: async () => {
      notFoundCalls++;
      return { ok: false, status: 404, json: async () => ({}) };
    },
    fetchRetries: JWKS_FETCH_RETRIES_RETRIES,
    fetchBackoffMs: JWKS_FETCH_RETRIES_BACKOFF_MS,
    sleepImpl: async (ms: number) => {
      notFoundSleeps.push(ms);
    },
  });
  let notFoundError = "";
  try {
    await notFoundStore.refresh();
  } catch (err) {
    notFoundError = err instanceof Error ? err.message : String(err);
  }
  if (
    notFoundCalls !== 1 ||
    notFoundSleeps.length !== 0 ||
    notFoundError !== JWKS_FETCH_RETRIES_404_ERROR ||
    notFoundStore.stats().refreshes !== 0 ||
    notFoundStore.stats().refreshFailures !== 1 ||
    notFoundStore.resolve(JWKS_FETCH_RETRIES_KID) !== undefined
  )
    throw new Error(
      `benchmark self-check failed: terminal-4xx fetch-retries refresh gave ${notFoundCalls} fetches with sleeps ${JSON.stringify(notFoundSleeps)} and error ${JSON.stringify(notFoundError)} (expected 1 fetch, 0 sleeps, error ${JSON.stringify(JWKS_FETCH_RETRIES_404_ERROR)})`,
    );

  // Outside timing: an always-500 endpoint exhausts the budget —
  // three fetches, two sleeps, the pinned HTTP 500 error, and the
  // failure counted once, not once per attempt.
  let exhaustedCalls = 0;
  const exhaustedSleeps: number[] = [];
  const exhaustedStore = new JwksKeyStore(JWKS_FETCH_RETRIES_URL, {
    fetchImpl: async () => {
      exhaustedCalls++;
      return { ok: false, status: 500, json: async () => ({}) };
    },
    fetchRetries: JWKS_FETCH_RETRIES_RETRIES,
    fetchBackoffMs: JWKS_FETCH_RETRIES_BACKOFF_MS,
    sleepImpl: async (ms: number) => {
      exhaustedSleeps.push(ms);
    },
  });
  let exhaustedError = "";
  try {
    await exhaustedStore.refresh();
  } catch (err) {
    exhaustedError = err instanceof Error ? err.message : String(err);
  }
  if (
    exhaustedCalls !== 3 ||
    exhaustedSleeps.length !== 2 ||
    exhaustedSleeps.some((ms) => ms !== JWKS_FETCH_RETRIES_BACKOFF_MS) ||
    exhaustedError !== JWKS_FETCH_RETRIES_500_ERROR ||
    exhaustedStore.stats().refreshes !== 0 ||
    exhaustedStore.stats().refreshFailures !== 1
  )
    throw new Error(
      `benchmark self-check failed: exhausted fetch-retries refresh gave ${exhaustedCalls} fetches with sleeps ${JSON.stringify(exhaustedSleeps)} and error ${JSON.stringify(exhaustedError)} (expected 3 fetches, 2 sleeps of ${JWKS_FETCH_RETRIES_BACKOFF_MS}ms, error ${JSON.stringify(JWKS_FETCH_RETRIES_500_ERROR)})`,
    );

  // Measured store: the fake fetch cycles 500, 500, 200 per refresh,
  // keyed off the running fetch count, so every measured refresh
  // pays the full retry loop and re-proves the snapshot swap.
  let fetchCalls = 0;
  const sleeps: number[] = [];
  const store = new JwksKeyStore(JWKS_FETCH_RETRIES_URL, {
    fetchImpl: async () => {
      fetchCalls++;
      if ((fetchCalls - 1) % 3 < 2)
        return { ok: false, status: 500, json: async () => ({}) };
      return { ok: true, status: 200, json: async () => doc };
    },
    fetchRetries: JWKS_FETCH_RETRIES_RETRIES,
    fetchBackoffMs: JWKS_FETCH_RETRIES_BACKOFF_MS,
    sleepImpl: async (ms: number) => {
      sleeps.push(ms);
    },
  });
  const ops = await measureAsync(async () => {
    const beforeFetches = fetchCalls;
    const beforeSleeps = sleeps.length;
    const beforeRefreshes = store.stats().refreshes;
    await store.refresh();
    if (fetchCalls !== beforeFetches + 3)
      throw new Error(
        `benchmark self-check failed: fetch-retries refresh made ${fetchCalls - beforeFetches} fetches (expected 3)`,
      );
    if (
      sleeps.length !== beforeSleeps + 2 ||
      sleeps
        .slice(beforeSleeps)
        .some((ms) => ms !== JWKS_FETCH_RETRIES_BACKOFF_MS)
    )
      throw new Error(
        `benchmark self-check failed: fetch-retries refresh recorded sleeps ${JSON.stringify(sleeps.slice(beforeSleeps))} (expected 2 sleeps of ${JWKS_FETCH_RETRIES_BACKOFF_MS}ms)`,
      );
    if (store.stats().refreshes !== beforeRefreshes + 1)
      throw new Error(
        `benchmark self-check failed: fetch-retries refresh counted ${store.stats().refreshes - beforeRefreshes} refreshes (expected 1)`,
      );
    if (store.resolve(JWKS_FETCH_RETRIES_KID) === undefined)
      throw new Error(
        "benchmark self-check failed: fetch-retries refresh does not resolve the pinned kid",
      );
  }, ITERATIONS);
  if (fetchCalls !== 3 * (WARMUP + ITERATIONS))
    throw new Error(
      `benchmark self-check failed: fetch-retries path made ${fetchCalls} fetches (expected ${3 * (WARMUP + ITERATIONS)})`,
    );
  if (sleeps.length !== 2 * (WARMUP + ITERATIONS))
    throw new Error(
      `benchmark self-check failed: fetch-retries path recorded ${sleeps.length} sleeps (expected ${2 * (WARMUP + ITERATIONS)})`,
    );
  if (
    store.stats().refreshes !== WARMUP + ITERATIONS ||
    store.stats().refreshFailures !== 0
  )
    throw new Error(
      `benchmark self-check failed: stats() ${JSON.stringify(store.stats())} (expected refreshes ${WARMUP + ITERATIONS}, refreshFailures 0)`,
    );
  return ops;
}

const JWKS_REFRESH_RETRY_AFTER_KID = "bench-refresh-retry-after-key";
const JWKS_REFRESH_RETRY_AFTER_RETRIES = 1;
const JWKS_REFRESH_RETRY_AFTER_SECONDS = 2;
const JWKS_REFRESH_RETRY_AFTER_DELAY_MS = 2000;
const JWKS_REFRESH_RETRY_AFTER_CAP_SECONDS = 3600;
const JWKS_REFRESH_RETRY_AFTER_CAP_MS = 60_000;

/**
 * A loopback JWKS endpoint that rate-limits the first fetch of every
 * refresh cycle: odd-numbered requests answer 429 with the pinned
 * `Retry-After` delay-seconds value and no body, even-numbered
 * requests answer 200 with the pinned JWKS document. The returned
 * request count is the server-side fetch count, so the bench can pin
 * exactly two fetches per refresh without wrapping the store's
 * default fetch. The caller closes the server when done.
 */
async function startRetryAfterLoopback(
  retryAfter: string,
  body: string,
): Promise<{
  url: string;
  requests: () => number;
  close: () => Promise<void>;
}> {
  let requests = 0;
  const server = createServer((req, res) => {
    requests++;
    if (requests % 2 === 1) {
      res.writeHead(429, { "retry-after": retryAfter });
      res.end();
    } else {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(body);
    }
  });
  const url = await new Promise<string>((resolve, reject) => {
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as AddressInfo).port;
      resolve(`http://127.0.0.1:${port}/.well-known/jwks.json`);
    });
    server.on("error", reject);
  });
  return {
    url,
    requests: () => requests,
    close: () =>
      new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

/**
 * Pinned shape of the `JwksKeyStore.refresh` Retry-After benchmark:
 * one ed25519 key (generated once, outside timing) published under
 * this kid, a retry budget of one (`fetchRetries: 1`) — one 429
 * then one 200 is the whole cycle — and a stub sleep that records
 * each requested delay without waiting, so the measured cost is the
 * retry loop itself (two loopback fetches, one JWK import, one
 * snapshot swap), never a real wall-clock wait, and the endpoint is
 * loopback-only.
 *
 * Outside timing, two halves of the Retry-After contract are pinned
 * once: the scripted 429 + `Retry-After: 2` refresh succeeds on the
 * retry with exactly one sleep of 2000 ms and the pinned kid
 * resolving afterwards, and the `Retry-After: 3600` refresh waits
 * exactly the default `fetchMaxRetryDelayMs` of 60,000 ms (the cap,
 * not the hour the endpoint asked for) and still succeeds. Every
 * measured refresh then re-pays the full cycle — the loopback server
 * rate-limits the first fetch of each cycle, keyed off the running
 * request count — and self-checks that it made exactly two fetches,
 * recorded exactly one sleep of 2000 ms, counted exactly one
 * `stats().refreshes`, and resolves the pinned kid; after the
 * measured run the totals must equal the cycle times warmup plus
 * timed calls exactly.
 */
async function benchmarkJwksRefreshRetryAfter(): Promise<number> {
  const { publicKey } = generateEd25519KeyPair();
  const doc = {
    keys: [
      {
        ...exportPublicKeyJwk(publicKey),
        kid: JWKS_REFRESH_RETRY_AFTER_KID,
      },
    ],
  };
  const body = JSON.stringify(doc);

  // Outside timing: the scripted 429 + `Retry-After: 2` refresh
  // honours the header — one sleep of exactly 2000 ms, then the
  // retry succeeds and the pinned kid resolves.
  const scripted = await startRetryAfterLoopback(
    String(JWKS_REFRESH_RETRY_AFTER_SECONDS),
    body,
  );
  try {
    const scriptedSleeps: number[] = [];
    const scriptedStore = new JwksKeyStore(scripted.url, {
      fetchRetries: JWKS_REFRESH_RETRY_AFTER_RETRIES,
      sleepImpl: async (ms: number) => {
        scriptedSleeps.push(ms);
      },
    });
    await scriptedStore.refresh();
    if (
      scripted.requests() !== 2 ||
      scriptedSleeps.length !== 1 ||
      scriptedSleeps[0] !== JWKS_REFRESH_RETRY_AFTER_DELAY_MS ||
      scriptedStore.resolve(JWKS_REFRESH_RETRY_AFTER_KID) === undefined ||
      scriptedStore.stats().refreshes !== 1 ||
      scriptedStore.stats().refreshFailures !== 0
    )
      throw new Error(
        `benchmark self-check failed: scripted Retry-After refresh gave ${scripted.requests()} fetches with sleeps ${JSON.stringify(scriptedSleeps)} and stats ${JSON.stringify(scriptedStore.stats())} (expected 2 fetches, 1 sleep of ${JWKS_REFRESH_RETRY_AFTER_DELAY_MS}ms, refreshes 1, refreshFailures 0)`,
      );
  } finally {
    await scripted.close();
  }

  // Outside timing: a `Retry-After: 3600` is capped at the default
  // `fetchMaxRetryDelayMs` — the store waits 60,000 ms, never the
  // hour the endpoint asked for — and the retry still succeeds.
  const capped = await startRetryAfterLoopback(
    String(JWKS_REFRESH_RETRY_AFTER_CAP_SECONDS),
    body,
  );
  try {
    const cappedSleeps: number[] = [];
    const cappedStore = new JwksKeyStore(capped.url, {
      fetchRetries: JWKS_REFRESH_RETRY_AFTER_RETRIES,
      sleepImpl: async (ms: number) => {
        cappedSleeps.push(ms);
      },
    });
    await cappedStore.refresh();
    if (
      capped.requests() !== 2 ||
      cappedSleeps.length !== 1 ||
      cappedSleeps[0] !== JWKS_REFRESH_RETRY_AFTER_CAP_MS ||
      cappedStore.resolve(JWKS_REFRESH_RETRY_AFTER_KID) === undefined ||
      cappedStore.stats().refreshes !== 1 ||
      cappedStore.stats().refreshFailures !== 0
    )
      throw new Error(
        `benchmark self-check failed: capped Retry-After refresh gave ${capped.requests()} fetches with sleeps ${JSON.stringify(cappedSleeps)} and stats ${JSON.stringify(cappedStore.stats())} (expected 2 fetches, 1 sleep of ${JWKS_REFRESH_RETRY_AFTER_CAP_MS}ms, refreshes 1, refreshFailures 0)`,
      );
  } finally {
    await capped.close();
  }

  // Measured store: the loopback server rate-limits the first fetch
  // of every refresh cycle, so every measured refresh pays the full
  // 429 + Retry-After + 200 cycle and re-proves the snapshot swap.
  const measured = await startRetryAfterLoopback(
    String(JWKS_REFRESH_RETRY_AFTER_SECONDS),
    body,
  );
  try {
    const sleeps: number[] = [];
    const store = new JwksKeyStore(measured.url, {
      fetchRetries: JWKS_REFRESH_RETRY_AFTER_RETRIES,
      sleepImpl: async (ms: number) => {
        sleeps.push(ms);
      },
    });
    const ops = await measureAsync(async () => {
      const beforeRequests = measured.requests();
      const beforeSleeps = sleeps.length;
      const beforeRefreshes = store.stats().refreshes;
      await store.refresh();
      if (measured.requests() !== beforeRequests + 2)
        throw new Error(
          `benchmark self-check failed: Retry-After refresh made ${measured.requests() - beforeRequests} fetches (expected 2)`,
        );
      if (
        sleeps.length !== beforeSleeps + 1 ||
        sleeps[beforeSleeps] !== JWKS_REFRESH_RETRY_AFTER_DELAY_MS
      )
        throw new Error(
          `benchmark self-check failed: Retry-After refresh recorded sleeps ${JSON.stringify(sleeps.slice(beforeSleeps))} (expected 1 sleep of ${JWKS_REFRESH_RETRY_AFTER_DELAY_MS}ms)`,
        );
      if (store.stats().refreshes !== beforeRefreshes + 1)
        throw new Error(
          `benchmark self-check failed: Retry-After refresh counted ${store.stats().refreshes - beforeRefreshes} refreshes (expected 1)`,
        );
      if (store.resolve(JWKS_REFRESH_RETRY_AFTER_KID) === undefined)
        throw new Error(
          "benchmark self-check failed: Retry-After refresh does not resolve the pinned kid",
        );
    }, ITERATIONS);
    if (measured.requests() !== 2 * (WARMUP + ITERATIONS))
      throw new Error(
        `benchmark self-check failed: Retry-After path made ${measured.requests()} fetches (expected ${2 * (WARMUP + ITERATIONS)})`,
      );
    if (sleeps.length !== WARMUP + ITERATIONS)
      throw new Error(
        `benchmark self-check failed: Retry-After path recorded ${sleeps.length} sleeps (expected ${WARMUP + ITERATIONS})`,
      );
    if (
      store.stats().refreshes !== WARMUP + ITERATIONS ||
      store.stats().refreshFailures !== 0
    )
      throw new Error(
        `benchmark self-check failed: stats() ${JSON.stringify(store.stats())} (expected refreshes ${WARMUP + ITERATIONS}, refreshFailures 0)`,
      );
    return ops;
  } finally {
    await measured.close();
  }
}

/**
 * Pinned shape of the `JwksKeyStore.refresh` loopback benchmark
 * document: the three key shapes the store supports (ed25519 /
 * P-256 / RSA), one freshly generated key pair per shape
 * (generated once, outside timing), published under these kids by
 * a real loopback `http` server.
 */
const JWKS_REFRESH_LOOPBACK_KIDS = [
  "bench-refresh-loopback-ed25519",
  "bench-refresh-loopback-p256",
  "bench-refresh-loopback-rsa",
] as const;

/**
 * `JwksKeyStore.refresh` over a real loopback endpoint: the serial
 * refresh direction the fake-fetch refresh rows never pay — the
 * store's default fetch (global `fetch`, zero configuration)
 * against a loopback `http` server serving a fixed three-shape
 * JWKS document, plus JWK import and index rebuild by kid for all
 * three shapes. A fresh store is built on every measured pass, so
 * the number prices one cold refresh end to end (construction,
 * fetch, import, index). Outside timing, the served document's kid
 * set is pinned by fetching the endpoint directly, and one priming
 * refresh pins that all three kids resolve with exactly one
 * `stats().refreshes` and zero failures. Every measured pass
 * self-checks the same three pins on its fresh store.
 */
async function benchmarkJwksRefreshLoopback(): Promise<number> {
  const ed25519 = generateEd25519KeyPair();
  const p256 = generateP256KeyPair();
  const rsa = generateRsaPssKeyPair();
  const doc = {
    keys: [
      {
        ...exportPublicKeyJwk(ed25519.publicKey),
        kid: JWKS_REFRESH_LOOPBACK_KIDS[0],
      },
      {
        ...exportPublicKeyJwkP256(p256.publicKey),
        kid: JWKS_REFRESH_LOOPBACK_KIDS[1],
      },
      {
        ...exportPublicKeyJwkRsa(rsa.publicKey),
        kid: JWKS_REFRESH_LOOPBACK_KIDS[2],
      },
    ],
  };
  const body = JSON.stringify(doc);
  const server = createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(body);
  });
  try {
    const url = await new Promise<string>((resolve, reject) => {
      server.listen(0, "127.0.0.1", () => {
        const port = (server.address() as AddressInfo).port;
        resolve(`http://127.0.0.1:${port}/.well-known/jwks.json`);
      });
      server.on("error", reject);
    });
    // Outside timing: the endpoint serves exactly the pinned kids.
    const served = (await (await fetch(url)).json()) as {
      keys?: { kid?: unknown }[];
    };
    const servedKids = (served.keys ?? []).map((k) => k.kid);
    if (
      servedKids.length !== JWKS_REFRESH_LOOPBACK_KIDS.length ||
      JWKS_REFRESH_LOOPBACK_KIDS.some((kid, i) => servedKids[i] !== kid)
    )
      throw new Error(
        `benchmark self-check failed: loopback JWKS served kids ${JSON.stringify(servedKids)} (expected ${JSON.stringify([...JWKS_REFRESH_LOOPBACK_KIDS])})`,
      );
    // Outside timing: one priming refresh pins the three-kid resolve.
    const primed = new JwksKeyStore(url);
    await primed.refresh();
    if (
      JWKS_REFRESH_LOOPBACK_KIDS.some(
        (kid) => primed.resolve(kid) === undefined,
      ) ||
      primed.stats().refreshes !== 1 ||
      primed.stats().refreshFailures !== 0
    )
      throw new Error(
        `benchmark self-check failed: priming loopback refresh gave stats ${JSON.stringify(primed.stats())} (expected refreshes 1, refreshFailures 0, all three kids resolving)`,
      );
    return await measureAsync(async () => {
      const store = new JwksKeyStore(url);
      await store.refresh();
      if (
        JWKS_REFRESH_LOOPBACK_KIDS.some(
          (kid) => store.resolve(kid) === undefined,
        )
      )
        throw new Error(
          "benchmark self-check failed: loopback refresh does not resolve all three pinned kids",
        );
      if (store.stats().refreshes !== 1 || store.stats().refreshFailures !== 0)
        throw new Error(
          `benchmark self-check failed: loopback refresh counted stats ${JSON.stringify(store.stats())} (expected refreshes 1, refreshFailures 0)`,
        );
    }, ITERATIONS);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

const JWKS_REFRESH_MAX_AGE_KID = "bench-refresh-max-age-key";
const JWKS_REFRESH_MAX_AGE_SECONDS = 60;
const JWKS_REFRESH_MAX_AGE_TTL_SEC = 300;
const JWKS_REFRESH_MAX_AGE_NO_EXTEND_SECONDS = 3600;
const JWKS_REFRESH_MAX_AGE_BASE_SEC = 1_800_000_000;

/**
 * A loopback JWKS endpoint that stamps every 200 with a pinned
 * `Cache-Control: max-age=<n>` header and serves the pinned JWKS
 * document. The caller closes the server when done.
 */
async function startMaxAgeLoopback(
  maxAgeSeconds: number,
  body: string,
): Promise<{
  url: string;
  close: () => Promise<void>;
}> {
  const server = createServer((req, res) => {
    res.writeHead(200, {
      "content-type": "application/json",
      "cache-control": `max-age=${maxAgeSeconds}`,
    });
    res.end(body);
  });
  const url = await new Promise<string>((resolve, reject) => {
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as AddressInfo).port;
      resolve(`http://127.0.0.1:${port}/.well-known/jwks.json`);
    });
    server.on("error", reject);
  });
  return {
    url,
    close: () =>
      new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

/**
 * Pinned shape of the `JwksKeyStore.refresh` Cache-Control max-age
 * benchmark: one ed25519 key (generated once, outside timing)
 * published under this kid by a real loopback `http` server that
 * stamps its 200 with `Cache-Control: max-age=60`, against a store
 * configured with `ttlSec: 300` and an injected clock — so the
 * effective TTL is `min(300, 60) = 60`, not the configured 300.
 *
 * Outside timing, both halves of the max-age contract are pinned
 * once: the `max-age=60` refresh shortens the effective TTL to 60
 * (fresh at +59s, stale at +61s, the pinned kid resolving, exactly
 * one `stats().refreshes` and zero failures), and a `max-age=3600`
 * refresh never lengthens the TTL (the effective TTL stays at the
 * configured 300). Every measured pass builds a fresh store against
 * the `max-age=60` endpoint, refreshes once, and re-proves the
 * shortened TTL — fresh at the refresh instant, still fresh at
 * +59s, stale at +61s — so the number prices one cold refresh that
 * honours the publisher's `max-age`, plus the staleness flip the
 * shortened TTL buys; after the run the pass count must equal
 * warmup plus timed calls exactly. The clock advances 1000 seconds
 * per pass so each pass refreshes at a distinct instant and no two
 * passes share a `lastRefreshedAt`.
 */
async function benchmarkJwksRefreshCacheControlMaxAge(): Promise<number> {
  const { publicKey } = generateEd25519KeyPair();
  const doc = {
    keys: [
      {
        ...exportPublicKeyJwk(publicKey),
        kid: JWKS_REFRESH_MAX_AGE_KID,
      },
    ],
  };
  const body = JSON.stringify(doc);

  // Outside timing: a `max-age=60` refresh shortens the effective
  // TTL to 60 — fresh at +59s, stale at +61s — and the pinned kid
  // resolves with exactly one refresh and zero failures.
  const shortened = await startMaxAgeLoopback(
    JWKS_REFRESH_MAX_AGE_SECONDS,
    body,
  );
  try {
    let clockSec = JWKS_REFRESH_MAX_AGE_BASE_SEC;
    const store = new JwksKeyStore(shortened.url, {
      ttlSec: JWKS_REFRESH_MAX_AGE_TTL_SEC,
      now: () => clockSec,
    });
    await store.refresh();
    if (
      store.effectiveTtlSec !== JWKS_REFRESH_MAX_AGE_SECONDS ||
      store.lastRefreshedAt !== JWKS_REFRESH_MAX_AGE_BASE_SEC ||
      store.isStale() !== false ||
      store.resolve(JWKS_REFRESH_MAX_AGE_KID) === undefined ||
      store.stats().refreshes !== 1 ||
      store.stats().refreshFailures !== 0
    )
      throw new Error(
        `benchmark self-check failed: max-age=60 refresh gave effectiveTtlSec ${store.effectiveTtlSec}, lastRefreshedAt ${store.lastRefreshedAt}, stats ${JSON.stringify(store.stats())} (expected effectiveTtlSec ${JWKS_REFRESH_MAX_AGE_SECONDS}, lastRefreshedAt ${JWKS_REFRESH_MAX_AGE_BASE_SEC}, refreshes 1, refreshFailures 0, pinned kid resolving)`,
      );
    clockSec =
      JWKS_REFRESH_MAX_AGE_BASE_SEC + JWKS_REFRESH_MAX_AGE_SECONDS - 1;
    if (store.isStale() !== false)
      throw new Error(
        "benchmark self-check failed: max-age=60 snapshot stale at +59s (expected fresh)",
      );
    clockSec =
      JWKS_REFRESH_MAX_AGE_BASE_SEC + JWKS_REFRESH_MAX_AGE_SECONDS + 1;
    if (store.isStale() !== true)
      throw new Error(
        "benchmark self-check failed: max-age=60 snapshot fresh at +61s (expected stale)",
      );
  } finally {
    await shortened.close();
  }

  // Outside timing: a `max-age=3600` never lengthens the TTL — the
  // effective TTL stays at the configured 300.
  const notExtended = await startMaxAgeLoopback(
    JWKS_REFRESH_MAX_AGE_NO_EXTEND_SECONDS,
    body,
  );
  try {
    const store = new JwksKeyStore(notExtended.url, {
      ttlSec: JWKS_REFRESH_MAX_AGE_TTL_SEC,
      now: () => JWKS_REFRESH_MAX_AGE_BASE_SEC,
    });
    await store.refresh();
    if (
      store.effectiveTtlSec !== JWKS_REFRESH_MAX_AGE_TTL_SEC ||
      store.isStale() !== false ||
      store.resolve(JWKS_REFRESH_MAX_AGE_KID) === undefined ||
      store.stats().refreshes !== 1 ||
      store.stats().refreshFailures !== 0
    )
      throw new Error(
        `benchmark self-check failed: max-age=3600 refresh gave effectiveTtlSec ${store.effectiveTtlSec}, stats ${JSON.stringify(store.stats())} (expected effectiveTtlSec ${JWKS_REFRESH_MAX_AGE_TTL_SEC}, refreshes 1, refreshFailures 0, pinned kid resolving)`,
      );
  } finally {
    await notExtended.close();
  }

  // Measured: every pass builds a fresh store against the
  // `max-age=60` endpoint, refreshes once, and re-proves the
  // shortened TTL and its staleness flip.
  const measured = await startMaxAgeLoopback(
    JWKS_REFRESH_MAX_AGE_SECONDS,
    body,
  );
  try {
    let clockSec = JWKS_REFRESH_MAX_AGE_BASE_SEC;
    let passes = 0;
    const ops = await measureAsync(async () => {
      const base = JWKS_REFRESH_MAX_AGE_BASE_SEC + passes * 1000;
      passes++;
      clockSec = base;
      const store = new JwksKeyStore(measured.url, {
        ttlSec: JWKS_REFRESH_MAX_AGE_TTL_SEC,
        now: () => clockSec,
      });
      await store.refresh();
      if (
        store.effectiveTtlSec !== JWKS_REFRESH_MAX_AGE_SECONDS ||
        store.lastRefreshedAt !== base ||
        store.isStale() !== false ||
        store.resolve(JWKS_REFRESH_MAX_AGE_KID) === undefined ||
        store.stats().refreshes !== 1 ||
        store.stats().refreshFailures !== 0
      )
        throw new Error(
          `benchmark self-check failed: max-age=60 refresh gave effectiveTtlSec ${store.effectiveTtlSec}, lastRefreshedAt ${store.lastRefreshedAt}, stats ${JSON.stringify(store.stats())} (expected effectiveTtlSec ${JWKS_REFRESH_MAX_AGE_SECONDS}, lastRefreshedAt ${base}, refreshes 1, refreshFailures 0, pinned kid resolving)`,
        );
      clockSec = base + JWKS_REFRESH_MAX_AGE_SECONDS - 1;
      if (store.isStale() !== false)
        throw new Error(
          "benchmark self-check failed: max-age=60 snapshot stale at +59s (expected fresh)",
        );
      clockSec = base + JWKS_REFRESH_MAX_AGE_SECONDS + 1;
      if (store.isStale() !== true)
        throw new Error(
          "benchmark self-check failed: max-age=60 snapshot fresh at +61s (expected stale)",
        );
    }, ITERATIONS);
    if (passes !== WARMUP + ITERATIONS)
      throw new Error(
        `benchmark self-check failed: max-age path ran ${passes} passes (expected ${WARMUP + ITERATIONS})`,
      );
    return ops;
  } finally {
    await measured.close();
  }
}

/**
 * Pinned shape of the `JwksKeyStore.refresh` maxBodyBytes benchmark
 * documents: a small one-key (ed25519) JWKS document that fits under
 * the 128-byte cap, and the three-shape document (ed25519 / P-256 /
 * RSA) the loopback row serves, which is far over it. Both bodies
 * are built once, outside timing, and their byte lengths are pinned
 * against the cap before anything serves them.
 */
const JWKS_REFRESH_MAX_BODY_KID = "bench-max-body";
const JWKS_REFRESH_MAX_BODY_LIMIT = 128;
const JWKS_REFRESH_MAX_BODY_KIDS = [
  "bench-max-body-ed25519",
  "bench-max-body-p256",
  "bench-max-body-rsa",
] as const;

/**
 * `JwksKeyStore.refresh` with `maxBodyBytes: 128` over a real
 * loopback endpoint serving an over-limit JWKS body: the rejection
 * path a gateway pays when its JWKS endpoint is compromised or
 * hostile and serves an absurd body. The server serves the small
 * pinned document on its first request only (the priming refresh)
 * and the oversized three-shape document on every later request,
 * both with an honest Content-Length, so every measured refresh
 * trips the Content-Length precheck and never reads the body. One
 * store is primed once, outside timing, and reused for every
 * measured pass — the rejection must leave the primed snapshot
 * usable, so a fresh store per pass would time an unprimed path
 * instead. A recording stub sleep is injected (a rejection is
 * terminal for retries, so zero waits must ever be recorded).
 * Every measured pass self-checks the same pins: the refresh throws
 * the exact Content-Length rejection carrying the endpoint URL, the
 * server saw exactly one more fetch, `stats()` counted exactly one
 * more `refreshFailures` and no more `refreshes`, `lastRefreshedAt`
 * is unchanged, and the primed kid still resolves. Outside timing,
 * a lying Content-Length (advertised 10 bytes, actually over the
 * cap) is served through a fake fetch and must still be intercepted
 * by the post-read byte check, with the same old-snapshot-kept
 * pins.
 */
async function benchmarkJwksRefreshMaxBodyBytes(): Promise<number> {
  const ed25519 = generateEd25519KeyPair();
  const p256 = generateP256KeyPair();
  const rsa = generateRsaPssKeyPair();
  const smallDoc = {
    keys: [
      {
        ...exportPublicKeyJwk(ed25519.publicKey),
        kid: JWKS_REFRESH_MAX_BODY_KID,
      },
    ],
  };
  const bigDoc = {
    keys: [
      {
        ...exportPublicKeyJwk(ed25519.publicKey),
        kid: JWKS_REFRESH_MAX_BODY_KIDS[0],
      },
      {
        ...exportPublicKeyJwkP256(p256.publicKey),
        kid: JWKS_REFRESH_MAX_BODY_KIDS[1],
      },
      {
        ...exportPublicKeyJwkRsa(rsa.publicKey),
        kid: JWKS_REFRESH_MAX_BODY_KIDS[2],
      },
    ],
  };
  const smallBody = JSON.stringify(smallDoc);
  const bigBody = JSON.stringify(bigDoc);
  const smallBytes = Buffer.byteLength(smallBody, "utf8");
  const bigBytes = Buffer.byteLength(bigBody, "utf8");
  if (smallBytes >= JWKS_REFRESH_MAX_BODY_LIMIT)
    throw new Error(
      `benchmark self-check failed: priming JWKS body is ${smallBytes} bytes (expected under the ${JWKS_REFRESH_MAX_BODY_LIMIT} byte cap)`,
    );
  if (bigBytes <= JWKS_REFRESH_MAX_BODY_LIMIT)
    throw new Error(
      `benchmark self-check failed: oversized JWKS body is ${bigBytes} bytes (expected over the ${JWKS_REFRESH_MAX_BODY_LIMIT} byte cap)`,
    );
  const sleepMs: number[] = [];
  const sleepImpl = async (ms: number): Promise<void> => {
    sleepMs.push(ms);
  };
  // Outside timing: a lying Content-Length under the cap must not
  // bypass the post-read byte check. The fake fetch serves the small
  // document on its first call (the prime) and the oversized
  // document with an advertised 10-byte Content-Length afterwards.
  // `number`, not the inferred literal `0`: the `!== 1` throw below
  // would otherwise narrow the counter to `1` and the `!== 2` check
  // after the lying refresh would fail to compile (TS2367) — the
  // expected count is therefore a `number` constant, the same dodge
  // as `JWKS_CLEAR_COUNT` below.
  let lyingCalls: number = 0;
  const LYING_FETCH_EXPECTED_CALLS: number = 2;
  const lyingFetch: JwksFetchImpl = async () => {
    lyingCalls++;
    if (lyingCalls === 1)
      return {
        ok: true,
        status: 200,
        json: async () => JSON.parse(smallBody) as unknown,
        text: async () => smallBody,
        headers: { get: () => null },
      };
    return {
      ok: true,
      status: 200,
      json: async () => {
        throw new Error("json() must not be called on the text() path");
      },
      text: async () => bigBody,
      headers: {
        get: (name: string) =>
          name.toLowerCase() === "content-length" ? "10" : null,
      },
    };
  };
  const lyingUrl = "https://gateway.example.com/.well-known/jwks.json";
  const lyingStore = new JwksKeyStore(lyingUrl, {
    fetchImpl: lyingFetch,
    maxBodyBytes: JWKS_REFRESH_MAX_BODY_LIMIT,
    sleepImpl,
  });
  await lyingStore.refresh();
  const lyingPrimedAt = lyingStore.lastRefreshedAt;
  if (
    lyingCalls !== 1 ||
    lyingPrimedAt === null ||
    lyingStore.resolve(JWKS_REFRESH_MAX_BODY_KID) === undefined ||
    lyingStore.stats().refreshes !== 1 ||
    lyingStore.stats().refreshFailures !== 0
  )
    throw new Error(
      `benchmark self-check failed: lying-fetch prime gave calls ${lyingCalls}, lastRefreshedAt ${lyingPrimedAt}, stats ${JSON.stringify(lyingStore.stats())} (expected calls 1, a lastRefreshedAt, refreshes 1, refreshFailures 0, pinned kid resolving)`,
    );
  let lyingErr: unknown;
  try {
    await lyingStore.refresh();
  } catch (e) {
    lyingErr = e;
  }
  const expectedLyingMessage =
    `JwksKeyStore: JWKS response from ${lyingUrl} exceeds the ` +
    `${JWKS_REFRESH_MAX_BODY_LIMIT} byte body limit (received ${bigBytes} bytes)`;
  if (!(lyingErr instanceof Error) || lyingErr.message !== expectedLyingMessage)
    throw new Error(
      `benchmark self-check failed: lying Content-Length refresh threw ${lyingErr instanceof Error ? JSON.stringify(lyingErr.message) : String(lyingErr)} (expected ${JSON.stringify(expectedLyingMessage)})`,
    );
  if (
    lyingCalls !== LYING_FETCH_EXPECTED_CALLS ||
    lyingStore.resolve(JWKS_REFRESH_MAX_BODY_KID) === undefined ||
    lyingStore.lastRefreshedAt !== lyingPrimedAt ||
    lyingStore.stats().refreshes !== 1 ||
    lyingStore.stats().refreshFailures !== 1
  )
    throw new Error(
      `benchmark self-check failed: lying Content-Length refresh left calls ${lyingCalls}, lastRefreshedAt ${lyingStore.lastRefreshedAt}, stats ${JSON.stringify(lyingStore.stats())} (expected calls ${LYING_FETCH_EXPECTED_CALLS}, lastRefreshedAt ${lyingPrimedAt}, refreshes 1, refreshFailures 1, pinned kid resolving)`,
    );
  // The loopback server serves the small document on its first
  // request only (the priming refresh) and the oversized document on
  // every later request, both with an honest Content-Length.
  let requests = 0;
  const server = createServer((req, res) => {
    void req;
    requests++;
    const body = requests === 1 ? smallBody : bigBody;
    res.writeHead(200, {
      "content-type": "application/json",
      "content-length": String(Buffer.byteLength(body, "utf8")),
    });
    res.end(body);
  });
  try {
    const url = await new Promise<string>((resolve, reject) => {
      server.listen(0, "127.0.0.1", () => {
        const port = (server.address() as AddressInfo).port;
        resolve(`http://127.0.0.1:${port}/.well-known/jwks.json`);
      });
      server.on("error", reject);
    });
    const store = new JwksKeyStore(url, {
      maxBodyBytes: JWKS_REFRESH_MAX_BODY_LIMIT,
      sleepImpl,
    });
    // Outside timing: the priming refresh installs the small snapshot.
    await store.refresh();
    const primedAt = store.lastRefreshedAt;
    if (
      requests !== 1 ||
      primedAt === null ||
      store.resolve(JWKS_REFRESH_MAX_BODY_KID) === undefined ||
      store.stats().refreshes !== 1 ||
      store.stats().refreshFailures !== 0
    )
      throw new Error(
        `benchmark self-check failed: priming maxBodyBytes refresh gave requests ${requests}, lastRefreshedAt ${primedAt}, stats ${JSON.stringify(store.stats())} (expected requests 1, a lastRefreshedAt, refreshes 1, refreshFailures 0, pinned kid resolving)`,
      );
    const expectedMessage =
      `JwksKeyStore: JWKS response from ${url} exceeds the ` +
      `${JWKS_REFRESH_MAX_BODY_LIMIT} byte body limit (Content-Length: ${bigBytes} bytes)`;
    const ops = await measureAsync(async () => {
      const beforeRequests = requests;
      const beforeFailures = store.stats().refreshFailures;
      let err: unknown;
      try {
        await store.refresh();
      } catch (e) {
        err = e;
      }
      if (!(err instanceof Error) || err.message !== expectedMessage)
        throw new Error(
          `benchmark self-check failed: maxBodyBytes refresh threw ${err instanceof Error ? JSON.stringify(err.message) : String(err)} (expected ${JSON.stringify(expectedMessage)})`,
        );
      if (requests - beforeRequests !== 1)
        throw new Error(
          `benchmark self-check failed: maxBodyBytes refresh made ${requests - beforeRequests} fetches (expected 1)`,
        );
      const stats = store.stats();
      if (stats.refreshFailures - beforeFailures !== 1 || stats.refreshes !== 1)
        throw new Error(
          `benchmark self-check failed: maxBodyBytes refresh counted stats ${JSON.stringify(stats)} (expected refreshFailures +1, refreshes 1)`,
        );
      if (store.lastRefreshedAt !== primedAt)
        throw new Error(
          `benchmark self-check failed: maxBodyBytes refresh moved lastRefreshedAt from ${primedAt} to ${store.lastRefreshedAt} (expected unchanged)`,
        );
      if (store.resolve(JWKS_REFRESH_MAX_BODY_KID) === undefined)
        throw new Error(
          "benchmark self-check failed: maxBodyBytes refresh dropped the primed kid",
        );
    }, ITERATIONS);
    if (sleepMs.length !== 0)
      throw new Error(
        `benchmark self-check failed: maxBodyBytes path recorded ${sleepMs.length} sleeps (${JSON.stringify(sleepMs)} ms) (expected 0 — the rejection is terminal for retries)`,
      );
    return ops;
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/**
 * Pinned kid of the `JwksKeyStore.refresh({ signal })` cancellation
 * benchmark: one ed25519 key (generated once, outside timing),
 * published under this kid by a real loopback `http` server.
 */
const JWKS_REFRESH_SIGNAL_KID = "bench-refresh-signal-key";

/**
 * Pinned abort error of a cancelled `JwksKeyStore.refresh()`: the
 * exact message `refresh()` throws for a pre-aborted signal and for
 * an abort while the refresh is running (see
 * `test/jwksRefreshAbortSignal.test.ts`).
 */
const JWKS_REFRESH_SIGNAL_ABORTED_MESSAGE =
  "JwksKeyStore: JWKS refresh aborted";

/**
 * Pinned shape of the `JwksKeyStore.refresh({ signal })` cancellation
 * benchmark: one ed25519 key (generated once, outside timing)
 * published under this kid by a real loopback `http` server that
 * serves the pinned JWKS document while `hold` is false and holds
 * the response — never a byte — while it is true, so the in-flight
 * abort self-check has a refresh that can only settle by being
 * cancelled.
 *
 * Outside timing, three halves of the cancellation contract are
 * pinned once: the priming refresh installs the one-key snapshot
 * (one fetch, the kid resolves, exactly one `stats().refreshes`,
 * zero failures); a pre-aborted signal throws the pinned abort
 * error at once with no fetch, no snapshot or freshness change, and
 * no `stats()` move; and an abort in flight — the server holds the
 * response, the bench aborts only once the request is known to be
 * in flight, and the refresh rejects with the same pinned error —
 * keeps the old snapshot and freshness and counts exactly one more
 * `stats().refreshFailures`; a plain refresh afterwards still
 * succeeds, so cancellation never wedges the store. Every measured
 * pass calls `refresh()` with a freshly aborted signal and re-proves
 * the fail-fast half: the exact abort error, zero fetches, the
 * snapshot and freshness untouched, and the counters unmoved — so
 * the number prices the caller-side cancellation check, not a
 * refresh. The timed passes make no network call at all.
 */
async function benchmarkJwksRefreshSignal(): Promise<number> {
  const { publicKey } = generateEd25519KeyPair();
  const doc = {
    keys: [
      {
        ...exportPublicKeyJwk(publicKey),
        kid: JWKS_REFRESH_SIGNAL_KID,
      },
    ],
  };
  const body = JSON.stringify(doc);
  let hold = false;
  let requests = 0;
  let heldRequests = 0;
  let arrivalResolve: (() => void) | undefined;
  const arrival = new Promise<void>((resolve) => {
    arrivalResolve = resolve;
  });
  const server = createServer((req, res) => {
    void req;
    requests++;
    if (!hold) {
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(body, "utf8")),
      });
      res.end(body);
      return;
    }
    heldRequests++;
    // Hold the response: never a byte, so the only way this refresh
    // settles is the caller aborting it. The socket closes from the
    // client side on abort; nothing is ever written here.
    res.on("error", () => {});
    arrivalResolve?.();
  });
  try {
    const url = await new Promise<string>((resolve, reject) => {
      server.listen(0, "127.0.0.1", () => {
        const port = (server.address() as AddressInfo).port;
        resolve(`http://127.0.0.1:${port}/.well-known/jwks.json`);
      });
      server.on("error", reject);
    });
    const store = new JwksKeyStore(url);
    // Outside timing: the priming refresh installs the snapshot.
    await store.refresh();
    const primedAt = store.lastRefreshedAt;
    if (
      requests !== 1 ||
      primedAt === null ||
      store.size !== 1 ||
      store.resolve(JWKS_REFRESH_SIGNAL_KID) === undefined ||
      store.stats().refreshes !== 1 ||
      store.stats().refreshFailures !== 0
    )
      throw new Error(
        `benchmark self-check failed: priming signal refresh gave requests ${requests}, lastRefreshedAt ${primedAt}, size ${store.size}, stats ${JSON.stringify(store.stats())} (expected requests 1, a lastRefreshedAt, size 1, refreshes 1, refreshFailures 0, pinned kid resolving)`,
      );
    // Outside timing: a pre-aborted signal throws at once and fetches
    // nothing.
    const preAborted = new AbortController();
    preAborted.abort();
    let err: unknown;
    try {
      await store.refresh({ signal: preAborted.signal });
    } catch (e) {
      err = e;
    }
    if (
      !(err instanceof Error) ||
      err.message !== JWKS_REFRESH_SIGNAL_ABORTED_MESSAGE
    )
      throw new Error(
        `benchmark self-check failed: pre-aborted signal refresh threw ${err instanceof Error ? JSON.stringify(err.message) : String(err)} (expected ${JSON.stringify(JWKS_REFRESH_SIGNAL_ABORTED_MESSAGE)})`,
      );
    if (
      requests !== 1 ||
      store.lastRefreshedAt !== primedAt ||
      store.size !== 1 ||
      store.resolve(JWKS_REFRESH_SIGNAL_KID) === undefined ||
      store.stats().refreshes !== 1 ||
      store.stats().refreshFailures !== 0
    )
      throw new Error(
        `benchmark self-check failed: pre-aborted signal refresh left requests ${requests}, lastRefreshedAt ${store.lastRefreshedAt}, size ${store.size}, stats ${JSON.stringify(store.stats())} (expected requests 1, lastRefreshedAt ${primedAt}, size 1, refreshes 1, refreshFailures 0, pinned kid resolving)`,
      );
    // Outside timing: abort in flight — the held refresh can only
    // settle by being cancelled.
    // `number`, not the inferred literal `1`: the `!== 1` throws
    // above would otherwise narrow the counter to `1` and the
    // `!== 2` check after the in-flight abort would fail to compile
    // (TS2367) — the expected counts are therefore `number`
    // constants, the same dodge as `LYING_FETCH_EXPECTED_CALLS` in
    // benchmarkJwksRefreshMaxBodyBytes.
    const SIGNAL_ABORT_EXPECTED_REQUESTS: number = 2;
    const SIGNAL_POST_ABORT_EXPECTED_REQUESTS: number = 3;
    hold = true;
    const controller = new AbortController();
    const pending = store.refresh({ signal: controller.signal });
    await arrival;
    controller.abort();
    let inFlightErr: unknown;
    try {
      await pending;
    } catch (e) {
      inFlightErr = e;
    }
    hold = false;
    if (
      !(inFlightErr instanceof Error) ||
      inFlightErr.message !== JWKS_REFRESH_SIGNAL_ABORTED_MESSAGE
    )
      throw new Error(
        `benchmark self-check failed: in-flight abort refresh threw ${inFlightErr instanceof Error ? JSON.stringify(inFlightErr.message) : String(inFlightErr)} (expected ${JSON.stringify(JWKS_REFRESH_SIGNAL_ABORTED_MESSAGE)})`,
      );
    if (
      requests !== SIGNAL_ABORT_EXPECTED_REQUESTS ||
      heldRequests !== 1 ||
      store.lastRefreshedAt !== primedAt ||
      store.size !== 1 ||
      store.resolve(JWKS_REFRESH_SIGNAL_KID) === undefined ||
      store.stats().refreshes !== 1 ||
      store.stats().refreshFailures !== 1
    )
      throw new Error(
        `benchmark self-check failed: in-flight abort left requests ${requests}, heldRequests ${heldRequests}, lastRefreshedAt ${store.lastRefreshedAt}, size ${store.size}, stats ${JSON.stringify(store.stats())} (expected requests 2, heldRequests 1, lastRefreshedAt ${primedAt}, size 1, refreshes 1, refreshFailures 1, pinned kid resolving)`,
      );
    // Outside timing: a plain refresh afterwards still succeeds —
    // cancellation never wedges the store.
    await store.refresh();
    const refreshedAt = store.lastRefreshedAt;
    if (
      requests !== SIGNAL_POST_ABORT_EXPECTED_REQUESTS ||
      refreshedAt === null ||
      refreshedAt < primedAt ||
      store.size !== 1 ||
      store.resolve(JWKS_REFRESH_SIGNAL_KID) === undefined ||
      store.stats().refreshes !== 2 ||
      store.stats().refreshFailures !== 1
    )
      throw new Error(
        `benchmark self-check failed: post-abort refresh gave requests ${requests}, lastRefreshedAt ${refreshedAt}, size ${store.size}, stats ${JSON.stringify(store.stats())} (expected requests 3, lastRefreshedAt >= ${primedAt}, size 1, refreshes 2, refreshFailures 1, pinned kid resolving)`,
      );
    // Baselines for the timed loop: the pre-aborted passes must move
    // none of these.
    const timedRequests = requests;
    const timedRefreshedAt = refreshedAt;
    const timedStats = store.stats();
    const ops = await measureAsync(async () => {
      const timedController = new AbortController();
      timedController.abort();
      let timedErr: unknown;
      try {
        await store.refresh({ signal: timedController.signal });
      } catch (e) {
        timedErr = e;
      }
      if (
        !(timedErr instanceof Error) ||
        timedErr.message !== JWKS_REFRESH_SIGNAL_ABORTED_MESSAGE
      )
        throw new Error(
          `benchmark self-check failed: pre-aborted signal refresh threw ${timedErr instanceof Error ? JSON.stringify(timedErr.message) : String(timedErr)} (expected ${JSON.stringify(JWKS_REFRESH_SIGNAL_ABORTED_MESSAGE)})`,
        );
      if (requests !== timedRequests)
        throw new Error(
          `benchmark self-check failed: pre-aborted signal refresh made ${requests - timedRequests} fetches (expected 0)`,
        );
      const stats = store.stats();
      if (
        stats.refreshes !== timedStats.refreshes ||
        stats.refreshFailures !== timedStats.refreshFailures
      )
        throw new Error(
          `benchmark self-check failed: pre-aborted signal refresh counted stats ${JSON.stringify(stats)} (expected refreshes ${timedStats.refreshes}, refreshFailures ${timedStats.refreshFailures})`,
        );
      if (store.lastRefreshedAt !== timedRefreshedAt)
        throw new Error(
          `benchmark self-check failed: pre-aborted signal refresh moved lastRefreshedAt from ${timedRefreshedAt} to ${store.lastRefreshedAt} (expected unchanged)`,
        );
      if (
        store.size !== 1 ||
        store.resolve(JWKS_REFRESH_SIGNAL_KID) === undefined
      )
        throw new Error(
          "benchmark self-check failed: pre-aborted signal refresh dropped the primed kid",
        );
    }, ITERATIONS);
    if (requests !== timedRequests)
      throw new Error(
        `benchmark self-check failed: timed signal refreshes made ${requests - timedRequests} fetches (expected 0)`,
      );
    return ops;
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/**
 * Pinned shape of the `JwksKeyStore.clear` + `keyIds` benchmark
 * document: the three key shapes the store supports (ed25519 /
 * P-256 / RSA), one freshly generated key pair per shape
 * (generated once, outside timing), published under these kids by
 * a real loopback `http` server.
 */
const JWKS_CLEAR_KIDS = [
  "bench-clear-ed25519",
  "bench-clear-p256",
  "bench-clear-rsa",
] as const;

/**
 * The expected kid count as a plain `number`: comparing `size`
 * against the `as const` tuple's literal `3` length would narrow
 * `size` to `3` after the throwing check, and a later `size !== 0`
 * would then fail to compile (TS2367, no overlap between `3`
 * and `0`).
 */
const JWKS_CLEAR_COUNT: number = JWKS_CLEAR_KIDS.length;

/**
 * Pin a store's cached kid list against the hand-pinned kids, in
 * document order — the pre-clear half of the retirement self-check.
 */
function assertJwksClearKids(ids: string[]): void {
  if (
    ids.length !== JWKS_CLEAR_KIDS.length ||
    JWKS_CLEAR_KIDS.some((kid, i) => ids[i] !== kid)
  )
    throw new Error(
      `benchmark self-check failed: keyIds ${JSON.stringify(ids)} (expected ${JSON.stringify([...JWKS_CLEAR_KIDS])})`,
    );
}

/**
 * `JwksKeyStore.clear` + `keyIds` steady state: the key-retirement
 * path a gateway runs when a key is distrusted or rotated out — list
 * the cached kids, drop the whole snapshot, list again. The store is
 * primed once per measured op from a pool of WARMUP + ITERATIONS
 * stores, each refreshed once against a real loopback `http` server
 * serving a fixed three-shape JWKS document (ed25519 / P-256 / RSA)
 * through the store's default fetch: `clear()` is destructive, so a
 * single store would time an empty path after the first op, and
 * re-priming inside the measured op would price the refresh instead
 * of the retirement itself. Every measured pass self-checks the
 * flip — the pre-clear list is exactly the three pinned kids in
 * document order at size 3, the post-clear list is empty at size 0 —
 * and the run pins that the whole pool was consumed. Outside timing,
 * the served document's kid set is pinned by fetching the endpoint
 * directly, and one probe store pins the full contract: refresh
 * resolves all three kids with exactly one `stats().refreshes`, the
 * pre-clear kid list / size / counters match, `clear()` drops the
 * snapshot and the freshness timestamp (`size` 0, `keyIds()` empty,
 * `lastRefreshedAt` null, `isStale()` true, `resolve` undefined for
 * every kid, all four counters zero), and a `refresh()` afterwards
 * re-fetches the same kids from the same endpoint.
 */
async function benchmarkJwksClearKeyIds(): Promise<number> {
  const ed25519 = generateEd25519KeyPair();
  const p256 = generateP256KeyPair();
  const rsa = generateRsaPssKeyPair();
  const doc = {
    keys: [
      {
        ...exportPublicKeyJwk(ed25519.publicKey),
        kid: JWKS_CLEAR_KIDS[0],
      },
      {
        ...exportPublicKeyJwkP256(p256.publicKey),
        kid: JWKS_CLEAR_KIDS[1],
      },
      {
        ...exportPublicKeyJwkRsa(rsa.publicKey),
        kid: JWKS_CLEAR_KIDS[2],
      },
    ],
  };
  const body = JSON.stringify(doc);
  const server = createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(body);
  });
  try {
    const url = await new Promise<string>((resolve, reject) => {
      server.listen(0, "127.0.0.1", () => {
        const port = (server.address() as AddressInfo).port;
        resolve(`http://127.0.0.1:${port}/.well-known/jwks.json`);
      });
      server.on("error", reject);
    });
    // Outside timing: the endpoint serves exactly the pinned kids.
    const served = (await (await fetch(url)).json()) as {
      keys?: { kid?: unknown }[];
    };
    const servedKids = (served.keys ?? []).map((k) => k.kid);
    if (
      servedKids.length !== JWKS_CLEAR_KIDS.length ||
      JWKS_CLEAR_KIDS.some((kid, i) => servedKids[i] !== kid)
    )
      throw new Error(
        `benchmark self-check failed: loopback JWKS served kids ${JSON.stringify(servedKids)} (expected ${JSON.stringify([...JWKS_CLEAR_KIDS])})`,
      );
    // Outside timing: one probe store pins the full clear contract.
    const probe = new JwksKeyStore(url);
    await probe.refresh();
    assertJwksClearKids(probe.keyIds());
    if (
      probe.size !== JWKS_CLEAR_COUNT ||
      probe.isStale() !== false ||
      probe.lastRefreshedAt === null ||
      JWKS_CLEAR_KIDS.some((kid) => probe.resolve(kid) === undefined) ||
      probe.stats().refreshes !== 1 ||
      probe.stats().refreshFailures !== 0
    )
      throw new Error(
        `benchmark self-check failed: priming clear probe gave size ${probe.size}, stats ${JSON.stringify(probe.stats())} (expected size 3, refreshes 1, refreshFailures 0, all three kids resolving)`,
      );
    probe.clear();
    const clearedStats = probe.stats();
    if (
      clearedStats.refreshes !== 0 ||
      clearedStats.refreshFailures !== 0 ||
      clearedStats.hits !== 0 ||
      clearedStats.misses !== 0
    )
      throw new Error(
        `benchmark self-check failed: cleared probe stats ${JSON.stringify(clearedStats)} (expected all zero)`,
      );
    if (
      probe.size !== 0 ||
      probe.keyIds().length !== 0 ||
      probe.lastRefreshedAt !== null ||
      probe.isStale() !== true ||
      JWKS_CLEAR_KIDS.some((kid) => probe.resolve(kid) !== undefined)
    )
      throw new Error(
        "benchmark self-check failed: cleared probe still serves keys",
      );
    // Outside timing: a refresh after the clear re-fetches the same kids.
    await probe.refresh();
    assertJwksClearKids(probe.keyIds());
    if (
      probe.size !== JWKS_CLEAR_COUNT ||
      JWKS_CLEAR_KIDS.some((kid) => probe.resolve(kid) === undefined)
    )
      throw new Error(
        "benchmark self-check failed: refresh after clear did not restore the three pinned kids",
      );
    // The measured pool: one primed store per op, since `clear()` is
    // destructive — a reused store would time an empty path.
    const pool: JwksKeyStore[] = [];
    for (let i = 0; i < WARMUP + ITERATIONS; i++) {
      const store = new JwksKeyStore(url);
      await store.refresh();
      pool.push(store);
    }
    let idx = 0;
    const ops = measure(() => {
      const store = pool[idx++]!;
      assertJwksClearKids(store.keyIds());
      if (store.size !== JWKS_CLEAR_COUNT)
        throw new Error(
          `benchmark self-check failed: pre-clear size ${store.size} (expected ${JWKS_CLEAR_COUNT})`,
        );
      store.clear();
      if (store.keyIds().length !== 0 || store.size !== 0)
        throw new Error(
          "benchmark self-check failed: clear did not empty the store",
        );
    }, ITERATIONS);
    if (idx !== pool.length)
      throw new Error(
        `benchmark self-check failed: clear pool consumed ${idx} stores (expected ${pool.length})`,
      );
    return ops;
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/**
 * `JwksKeyStore.refreshIfStale` on a fresh snapshot: the no-op
 * direction the stale row never pays — a gateway calls this on
 * every request, and while the snapshot is fresh it must cost only
 * the staleness check (zero fetch). The store is primed once
 * outside timing (one fetch, the pinned kid resolves); every
 * measured pass self-checks that the call reports no refresh, that
 * the fetch count does not move, and that the pinned kid still
 * resolves. After the measured run the fetch count must still
 * equal the single priming fetch.
 */
async function benchmarkJwksRefreshIfStaleFresh(): Promise<number> {
  const { publicKey } = generateEd25519KeyPair();
  const doc = {
    keys: [{ ...exportPublicKeyJwk(publicKey), kid: JWKS_REFRESH_KID }],
  };
  let fetchCalls = 0;
  const fetchImpl: JwksFetchImpl = async () => {
    fetchCalls++;
    return { ok: true, status: 200, json: async () => doc };
  };
  const t = JWKS_REFRESH_T0_SEC;
  const store = new JwksKeyStore(
    "https://gateway.example.com/.well-known/jwks.json",
    { fetchImpl, ttlSec: JWKS_REFRESH_TTL_SEC, now: () => t },
  );
  // Prime: a never-refreshed store is stale, so this fetches once.
  if ((await store.refreshIfStale()) !== true || fetchCalls !== 1)
    throw new Error(
      "benchmark self-check failed: priming refreshIfStale did not fetch exactly once",
    );
  if (store.resolve(JWKS_REFRESH_KID) === undefined)
    throw new Error(
      "benchmark self-check failed: primed store does not resolve the pinned kid",
    );
  const ops = await measureAsync(async () => {
    if ((await store.refreshIfStale()) !== false)
      throw new Error(
        "benchmark self-check failed: fresh refreshIfStale reported a refresh",
      );
    if (fetchCalls !== 1)
      throw new Error(
        `benchmark self-check failed: fresh refreshIfStale made ${fetchCalls - 1} fetches (expected 0)`,
      );
    if (store.resolve(JWKS_REFRESH_KID) === undefined)
      throw new Error(
        "benchmark self-check failed: fresh store does not resolve the pinned kid",
      );
  }, ITERATIONS);
  if (fetchCalls !== 1)
    throw new Error(
      `benchmark self-check failed: fresh refresh path made ${fetchCalls} fetches (expected 1)`,
    );
  if (store.stats().refreshes !== 1)
    throw new Error(
      `benchmark self-check failed: stats().refreshes ${store.stats().refreshes} (expected 1)`,
    );
  return ops;
}

/** Steady-state `JwksKeyStore.resolve` hit: a Map lookup by keyid. */
function benchmarkJwksResolve(store: JwksKeyStore): number {
  return measure(() => {
    if (store.resolve("bench-key") === undefined)
      throw new Error("benchmark self-check failed: resolve missed bench-key");
  }, ITERATIONS);
}
/**
 * Cutoff window of the `JwksKeyStore.resolve` maxStaleSec
 * benchmark store: the snapshot is refused once it is strictly
 * older than these 300 seconds — the same bound the demo's
 * maxStaleSec segment pins (backlog #1431).
 */
const JWKS_MAX_STALE_SEC = 300;
/** Fetch time of the maxStaleSec benchmark store's snapshot. */
const JWKS_MAX_STALE_FETCHED_AT_SEC = JWKS_EXPORT_FETCHED_AT_SEC;
/** In-window probe instant (60s into the 300s window). */
const JWKS_MAX_STALE_FRESH_AT_SEC =
  JWKS_MAX_STALE_FETCHED_AT_SEC + 60;
/** Boundary probe instant: exactly at the 300s bound, still resolves. */
const JWKS_MAX_STALE_BOUNDARY_AT_SEC =
  JWKS_MAX_STALE_FETCHED_AT_SEC + JWKS_MAX_STALE_SEC;
/** Past-cutoff probe instant: one second past the 300s bound. */
const JWKS_MAX_STALE_PAST_AT_SEC =
  JWKS_MAX_STALE_FETCHED_AT_SEC + JWKS_MAX_STALE_SEC + 1;

/**
 * Build the three-shape `JwksKeyStore` for the maxStaleSec
 * benchmark, entirely offline like {@link offlineJwksExportStore}:
 * restored from a hand-built snapshot of the same three key
 * shapes under the same kids at the same fetch time, but with
 * `maxStaleSec: 300` and a mutable injected clock — plus a stub
 * `fetchImpl` that serves the same JWKS document, so the
 * outside-timing refresh-recovery check pays zero network I/O.
 * Returns the store, its clock setter, and the snapshot it was
 * restored from (for the restored-old-snapshot check).
 */
function offlineJwksMaxStaleStore(): {
  store: JwksKeyStore;
  setNow: (sec: number) => void;
  snapshot: ReturnType<JwksKeyStore["exportSnapshot"]>;
} {
  const ed25519 = generateEd25519KeyPair();
  const p256 = generateP256KeyPair();
  const rsa = generateRsaPssKeyPair();
  const keys = [
    { ...exportPublicKeyJwk(ed25519.publicKey), kid: JWKS_EXPORT_KIDS[0] },
    { ...exportPublicKeyJwkP256(p256.publicKey), kid: JWKS_EXPORT_KIDS[1] },
    { ...exportPublicKeyJwkRsa(rsa.publicKey), kid: JWKS_EXPORT_KIDS[2] },
  ];
  const document = { keys };
  let nowSec = JWKS_MAX_STALE_FETCHED_AT_SEC;
  const store = JwksKeyStore.restore(
    {
      v: 1 as const,
      fetchedAtSec: JWKS_MAX_STALE_FETCHED_AT_SEC,
      keys,
    },
    "https://gateway.example.com/.well-known/jwks.json",
    {
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        json: async () => document,
      }),
      now: () => nowSec,
      maxStaleSec: JWKS_MAX_STALE_SEC,
    },
  );
  return {
    store,
    setNow: (sec: number) => {
      nowSec = sec;
    },
    snapshot: store.exportSnapshot(),
  };
}

/**
 * `JwksKeyStore.resolve` under the opt-in `maxStaleSec` cutoff
 * (backlog #1433): the steady state a gateway pays when its JWKS
 * refresh has stopped happening — every measured call refuses
 * the over-age snapshot, returns `undefined` for a known kid,
 * and counts one `staleResolutions`. One measured op is a single
 * `resolve` of the ed25519 kid plus the `undefined` pin; the
 * counter is asserted once after timing (it must step by exactly
 * warmup + timed iterations), so no `stats()` read pollutes the
 * measured path. Outside timing, the in-window, boundary, refresh
 * recovery and restored-old-snapshot halves are pinned: the key
 * resolves 60s into the window and exactly at the 300s bound, a
 * `refresh()` past the cutoff re-fetches (the stub serves the same
 * document) and resolution recovers, and a snapshot exported
 * before that refresh and restored into a fresh store is refused
 * the same way once the clock is past the bound while a restore
 * at the fetch instant resolves. Zero network, zero randomness
 * in the measured assertions, no wall clock (the store clock is
 * injected).
 */
async function benchmarkJwksResolveMaxStaleSec(): Promise<number> {
  const { store, setNow, snapshot } = offlineJwksMaxStaleStore();
  const kid = JWKS_EXPORT_KIDS[0];

  // Outside timing: in-window resolution (60s into the window).
  setNow(JWKS_MAX_STALE_FRESH_AT_SEC);
  if (store.resolve(kid) === undefined)
    throw new Error(
      "benchmark self-check failed: in-window resolve missed the ed25519 kid",
    );
  if (store.resolve(JWKS_EXPORT_KIDS[1]) === undefined)
    throw new Error(
      "benchmark self-check failed: in-window resolve missed the P-256 kid",
    );
  if (store.resolve(JWKS_EXPORT_KIDS[2]) === undefined)
    throw new Error(
      "benchmark self-check failed: in-window resolve missed the RSA kid",
    );

  // Outside timing: exactly at the bound still resolves (the
  // cutoff refuses only strictly past it).
  setNow(JWKS_MAX_STALE_BOUNDARY_AT_SEC);
  if (store.resolve(kid) === undefined)
    throw new Error(
      "benchmark self-check failed: boundary resolve missed the ed25519 kid",
    );

  // Outside timing: one second past the bound every keyid is
  // refused and the refusal is counted once per call.
  setNow(JWKS_MAX_STALE_PAST_AT_SEC);
  const staleBefore = store.stats().staleResolutions;
  if (store.resolve(kid) !== undefined)
    throw new Error(
      "benchmark self-check failed: past-cutoff resolve returned a key",
    );
  if (store.stats().staleResolutions - staleBefore !== 1)
    throw new Error(
      `benchmark self-check failed: past-cutoff resolve counted ${store.stats().staleResolutions - staleBefore} staleResolutions (expected 1)`,
    );

  // Measured: the past-cutoff refusal steady state.
  const measuredStaleBefore = store.stats().staleResolutions;
  const ops = measure(() => {
    if (store.resolve(kid) !== undefined)
      throw new Error(
        "benchmark self-check failed: past-cutoff resolve returned a key in the measured loop",
      );
  }, ITERATIONS);
  if (store.stats().staleResolutions - measuredStaleBefore !== WARMUP + ITERATIONS)
    throw new Error(
      `benchmark self-check failed: ${store.stats().staleResolutions - measuredStaleBefore} staleResolutions in the measured loop (expected ${WARMUP + ITERATIONS})`,
    );

  // Outside timing: a refresh past the cutoff re-fetches (the
  // stub serves the same document) and resolution recovers.
  await store.refresh();
  if (store.resolve(kid) === undefined)
    throw new Error(
      "benchmark self-check failed: resolve missed the ed25519 kid after refresh recovery",
    );

  // Outside timing: a snapshot exported before that refresh,
  // restored into a fresh store, is refused the same way once
  // the clock is past the bound — while a restore at the fetch
  // instant resolves.
  const restoredOld = JwksKeyStore.restore(
    snapshot,
    "https://gateway.example.com/.well-known/jwks.json",
    {
      fetchImpl: async () => {
        throw new Error("benchmark must not fetch (offline store)");
      },
      now: () => JWKS_MAX_STALE_PAST_AT_SEC,
      maxStaleSec: JWKS_MAX_STALE_SEC,
    },
  );
  if (restoredOld.resolve(kid) !== undefined)
    throw new Error(
      "benchmark self-check failed: restored old snapshot resolved past the cutoff",
    );
  if (restoredOld.stats().staleResolutions !== 1)
    throw new Error(
      `benchmark self-check failed: restored old snapshot counted ${restoredOld.stats().staleResolutions} staleResolutions (expected 1)`,
    );
  const restoredFresh = JwksKeyStore.restore(
    snapshot,
    "https://gateway.example.com/.well-known/jwks.json",
    {
      fetchImpl: async () => {
        throw new Error("benchmark must not fetch (offline store)");
      },
      now: () => JWKS_MAX_STALE_FETCHED_AT_SEC,
      maxStaleSec: JWKS_MAX_STALE_SEC,
    },
  );
  if (restoredFresh.resolve(kid) === undefined)
    throw new Error(
      "benchmark self-check failed: restored snapshot missed the ed25519 kid at the fetch instant",
    );
  return ops;
}

/**
 * Pinned shape of the `JwksKeyStore` requireHttps benchmark:
 * the endpoint-rule form a gateway runs when it hardens its
 * JWKS endpoint against plaintext downgrade — a store built
 * over an https endpoint with `requireHttps: true`, restored
 * offline from a snapshot of one freshly generated ed25519
 * key (its fetch implementation throws if it is ever called,
 * so the measured path performs zero network I/O), plus the
 * construction-time rules asserted outside timing: an http
 * endpoint with `requireHttps: true` throws the pinned
 * error before any fetch, and an https endpoint with
 * `requireHttps: true` constructs without fetching.
 */
const JWKS_REQUIRE_HTTPS_HTTP_URL =
  "http://gateway.example.com/.well-known/jwks.json";
const JWKS_REQUIRE_HTTPS_HTTPS_URL =
  "https://gateway.example.com/.well-known/jwks.json";
const JWKS_REQUIRE_HTTPS_ERROR =
  'JwksKeyStore: `requireHttps` requires https: for the JWKS endpoint, got "http:"';

/**
 * `JwksKeyStore` with `requireHttps: true` steady state:
 * every measured call resolves the pinned kid against the
 * https-endpoint store, which is exactly the per-request
 * cost a hardened gateway pays — the endpoint rule itself
 * is construction-time only (the constructor rejects a
 * non-https endpoint; `resolve` never consults it), so the
 * measured path runs the identical resolve code as the
 * plain `resolve` row above. Both rows are sub-microsecond
 * Map lookups, so any gap between them is measurement
 * noise at this scale, not a construction artefact.
 * Outside timing,
 * the http-endpoint rejection (pinned error, zero fetches)
 * and the https-endpoint construction (zero fetches) are
 * pinned, and the measured store's pinned kid resolves
 * before any timing starts. Zero network, zero wall clock
 * (the store's clock is injected).
 */
function benchmarkJwksRequireHttps(): number {
  let fetches = 0;
  const countingFetch: JwksFetchImpl = async () => {
    fetches++;
    throw new Error("benchmark must not fetch (requireHttps store)");
  };

  // Outside timing: an http endpoint with `requireHttps: true`
  // throws the pinned error and fetches zero times.
  try {
    new JwksKeyStore(JWKS_REQUIRE_HTTPS_HTTP_URL, {
      requireHttps: true,
      fetchImpl: countingFetch,
    });
    throw new Error(
      "benchmark self-check failed: http endpoint with requireHttps did not throw",
    );
  } catch (err) {
    if (!(err instanceof Error) || err.message !== JWKS_REQUIRE_HTTPS_ERROR)
      throw new Error(
        `benchmark self-check failed: http endpoint with requireHttps gave ${err instanceof Error ? JSON.stringify(err.message) : String(err)}`,
      );
  }
  if (fetches !== 0)
    throw new Error(
      `benchmark self-check failed: rejected http endpoint fetched ${fetches} times (expected 0)`,
    );

  // Outside timing: an https endpoint with `requireHttps: true`
  // constructs, and construction itself performs no fetch.
  new JwksKeyStore(JWKS_REQUIRE_HTTPS_HTTPS_URL, {
    requireHttps: true,
    fetchImpl: countingFetch,
  });
  if (fetches !== 0)
    throw new Error(
      `benchmark self-check failed: https endpoint construction fetched ${fetches} times (expected 0)`,
    );

  // The measured store: the same https endpoint, hardened
  // with `requireHttps: true`, restored offline like
  // {@link offlineJwksStore} so no fetch can ever fire.
  const { publicKey } = generateEd25519KeyPair();
  const store = JwksKeyStore.restore(
    {
      v: 1 as const,
      fetchedAtSec: 1_700_000_000,
      keys: [{ ...exportPublicKeyJwk(publicKey), kid: "bench-key" }],
    },
    JWKS_REQUIRE_HTTPS_HTTPS_URL,
    {
      requireHttps: true,
      fetchImpl: async () => {
        throw new Error("benchmark must not fetch (offline store)");
      },
      now: () => 1_700_000_000,
    },
  );
  if (store.resolve("bench-key") === undefined)
    throw new Error(
      "benchmark self-check failed: requireHttps store missed bench-key",
    );
  return measure(() => {
    if (store.resolve("bench-key") === undefined)
      throw new Error(
        "benchmark self-check failed: requireHttps resolve missed bench-key",
      );
  }, ITERATIONS);
}

/**
 * `memoizeKeyResolver` cache hit: the wrapper is primed once, then every
 * measured call must be served from the cache — the self-check asserts
 * the counting underlying resolver was still called exactly once after
 * the whole measured run (warmup included).
 */
function benchmarkMemoizeHit(store: JwksKeyStore): number {
  let underlying = 0;
  const counting = (keyId: string) => {
    underlying++;
    return store.resolve(keyId);
  };
  const memoized = memoizeKeyResolver(counting, {
    ttlSec: 300,
    now: () => 1_700_000_000,
  });
  if (memoized("bench-key") === undefined)
    throw new Error("benchmark self-check failed: priming resolve missed");
  const ops = measure(() => {
    if (memoized("bench-key") === undefined)
      throw new Error("benchmark self-check failed: memoized hit missed");
  }, ITERATIONS);
  if (underlying !== 1)
    throw new Error(
      `benchmark self-check failed: hit path penetrated to the underlying resolver ${underlying} times (expected 1)`,
    );
  return ops;
}

/**
 * `memoizeKeyResolver` cache miss: every call uses an unknown keyid.
 * Unknown keyids are deliberately never cached (see memoizeKeyResolver),
 * so every measured call penetrates to the counting underlying resolver
 * and returns undefined — the steady-state cost of verifying against a
 * keyid the store does not hold. The self-check asserts the underlying
 * call count equals warmup + timed iterations exactly.
 */
function benchmarkMemoizeMiss(store: JwksKeyStore): number {
  let underlying = 0;
  const counting = (keyId: string) => {
    underlying++;
    return store.resolve(keyId);
  };
  const memoized = memoizeKeyResolver(counting, {
    ttlSec: 300,
    now: () => 1_700_000_000,
  });
  const ops = measure(() => {
    if (memoized("bench-unknown") !== undefined)
      throw new Error("benchmark self-check failed: unknown keyid resolved");
  }, ITERATIONS);
  if (underlying !== WARMUP + ITERATIONS)
    throw new Error(
      `benchmark self-check failed: miss path made ${underlying} underlying calls (expected ${WARMUP + ITERATIONS})`,
    );
  return ops;
}

/**
 * `memoizeAsyncKeyResolver` cache hit: the async twin of
 * `benchmarkMemoizeHit` — the wrapper is primed once, then every
 * measured call must be served from the cache. The counting
 * underlying resolver is a plain async function (one microtask hop,
 * no `setImmediate` tick), so the row prices the memoizer wrapper
 * itself rather than a backing store's network cost — the per-request
 * cost a verifier pays when its keys live behind a JWKS endpoint
 * fetched on demand, a Vault, or a KMS. The self-check asserts on
 * every measured pass that the returned key is the pinned `bench-key`
 * object and `stats().hits` grew by exactly one with `misses`
 * unchanged, and after the run that the underlying resolver was
 * still called exactly once (priming only).
 */
async function benchmarkMemoizeAsyncHit(
  store: JwksKeyStore,
): Promise<number> {
  let underlying = 0;
  const benchKey = store.resolve("bench-key");
  if (benchKey === undefined)
    throw new Error("benchmark self-check failed: bench-key missing");
  const counting = async (keyId: string) => {
    underlying++;
    return keyId === "bench-key" ? store.resolve(keyId) : undefined;
  };
  const memoized = memoizeAsyncKeyResolver(counting, {
    ttlSec: 300,
    now: () => 1_700_000_000,
  });
  if ((await memoized("bench-key")) !== benchKey)
    throw new Error("benchmark self-check failed: priming resolve missed");
  const ops = await measureAsync(async () => {
    const before = memoized.stats();
    const resolved = await memoized("bench-key");
    if (resolved !== benchKey)
      throw new Error(
        "benchmark self-check failed: memoized async hit missed",
      );
    const after = memoized.stats();
    if (after.hits !== before.hits + 1 || after.misses !== before.misses)
      throw new Error(
        `benchmark self-check failed: async hit stats moved hits ${before.hits} -> ${after.hits}, misses ${before.misses} -> ${after.misses} (expected exactly +1 hit, no miss)`,
      );
  }, ITERATIONS);
  if (underlying !== 1)
    throw new Error(
      `benchmark self-check failed: async hit path penetrated to the underlying resolver ${underlying} times (expected 1)`,
    );
  return ops;
}

/**
 * `memoizeAsyncKeyResolver` cache miss: the async twin of
 * `benchmarkMemoizeMiss` — every call uses an unknown keyid, which
 * is deliberately never cached, so every measured call penetrates
 * to the counting underlying resolver and returns undefined. The
 * self-check asserts on every measured pass that `stats().misses`
 * grew by exactly one with `hits` unchanged, and after the run that
 * the underlying call count equals warmup + timed iterations
 * exactly, the `misses` counter agrees, and the cache stayed empty.
 * Outside timing the bench pins the two never-cached halves: a
 * rejecting resolver is called again on a second lookup (the
 * rejection was not cached), and the unknown keyid leaves no entry.
 */
async function benchmarkMemoizeAsyncMiss(
  store: JwksKeyStore,
): Promise<number> {
  let underlying = 0;
  const counting = async (keyId: string) => {
    underlying++;
    return keyId === "bench-key" ? store.resolve(keyId) : undefined;
  };
  const memoized = memoizeAsyncKeyResolver(counting, {
    ttlSec: 300,
    now: () => 1_700_000_000,
  });
  const ops = await measureAsync(async () => {
    const before = memoized.stats();
    const resolved = await memoized("bench-unknown");
    if (resolved !== undefined)
      throw new Error(
        "benchmark self-check failed: unknown keyid resolved",
      );
    const after = memoized.stats();
    if (after.misses !== before.misses + 1 || after.hits !== before.hits)
      throw new Error(
        `benchmark self-check failed: async miss stats moved hits ${before.hits} -> ${after.hits}, misses ${before.misses} -> ${after.misses} (expected exactly +1 miss, no hit)`,
      );
  }, ITERATIONS);
  if (underlying !== WARMUP + ITERATIONS)
    throw new Error(
      `benchmark self-check failed: async miss path made ${underlying} underlying calls (expected ${WARMUP + ITERATIONS})`,
    );
  const stats = memoized.stats();
  if (stats.misses !== WARMUP + ITERATIONS || stats.size !== 0)
    throw new Error(
      `benchmark self-check failed: async miss stats ${JSON.stringify(stats)} (expected misses ${WARMUP + ITERATIONS}, size 0)`,
    );
  // Outside timing: a rejecting resolver is never cached — two
  // consecutive lookups must both reach the underlying resolver.
  let rejections = 0;
  const failing = memoizeAsyncKeyResolver(
    async () => {
      rejections++;
      throw new Error("bench: keystore unavailable");
    },
    { ttlSec: 300, now: () => 1_700_000_000 },
  );
  for (let attempt = 0; attempt < 2; attempt++) {
    let rejected = false;
    try {
      await failing("bench-key");
    } catch {
      rejected = true;
    }
    if (!rejected)
      throw new Error(
        "benchmark self-check failed: rejecting resolver resolved",
      );
  }
  if (rejections !== 2)
    throw new Error(
      `benchmark self-check failed: rejecting resolver called ${rejections} times (expected 2 — rejections must not be cached)`,
    );
  return ops;
}

/**
 * Fixed public-JWK fixture for the `jwkThumbprint` path — the three
 * shapes this library exports, with sources that exist independently
 * of this implementation:
 * - ed25519: the RFC 8032 §7.1 Test 1 public key.
 * - P-256: the curve generator point G (SEC 2), as a public JWK.
 * - RSA: the RFC 7638 §3.1 example JWK, verbatim (including its
 *   non-required `alg`/`kid` members, which must not participate).
 */
const THUMBPRINT_FIXTURE = {
  ed25519: {
    kty: "OKP",
    crv: "Ed25519",
    x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
  },
  p256: {
    kty: "EC",
    crv: "P-256",
    x: "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
    y: "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
  },
  rsa: {
    kty: "RSA",
    n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
    e: "AQAB",
    alg: "RS256",
    kid: "2011-04-29",
  },
} as const;

/**
 * Expected thumbprints for the fixture above. The RSA value is the
 * thumbprint published in RFC 7638 §3.1 itself (the same value
 * test/jwkThumbprint.test.ts pins). The ed25519 / P-256 values were
 * computed independently of this implementation (canonical required-
 * member JSON + SHA-256, cross-checked in Python's hashlib, whose
 * RSA output reproduces the RFC value exactly) and are pinned here
 * as literals — never derived from `jwkThumbprint` at bench time.
 */
const THUMBPRINT_EXPECTED = {
  ed25519: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
  p256: "xx0BcA-wMohw8atYDJOe6peGModklG2wRHBlXHMvl0M",
  rsa: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
} as const;

/**
 * `jwkThumbprint` steady state: one measured call derives the
 * thumbprint of each of the three fixture shapes (3 derivations per
 * call) — the per-key cost a JWKS publisher/rotator pays to assign
 * stable keyids. Self-checks run outside timing: every shape must
 * reproduce its pinned expected thumbprint above.
 */
function benchmarkJwkThumbprint(): number {
  for (const shape of ["ed25519", "p256", "rsa"] as const) {
    const tp = jwkThumbprint(THUMBPRINT_FIXTURE[shape]);
    if (tp !== THUMBPRINT_EXPECTED[shape])
      throw new Error(
        `benchmark self-check failed: ${shape} thumbprint ${tp} ` +
          `(expected ${THUMBPRINT_EXPECTED[shape]})`,
      );
  }
  return measure(() => {
    jwkThumbprint(THUMBPRINT_FIXTURE.ed25519);
    jwkThumbprint(THUMBPRINT_FIXTURE.p256);
    jwkThumbprint(THUMBPRINT_FIXTURE.rsa);
  }, ITERATIONS);
}

/** Number of nonces prefilled into the ReplayCache benchmark fixture. */
const REPLAY_PREFILL = 1000;

/**
 * `ReplayCache.check` steady-state hit: the cache is prefilled with
 * REPLAY_PREFILL nonces under a fixed fake clock (no wall clock, no
 * randomness, no network), then every measured call checks a nonce
 * that is already recorded — the replay path a verifier with
 * `requireNonce` takes on a duplicate nonce. Calls rotate over the
 * whole prefilled set so the LRU recency refresh is exercised across
 * entries, not just on one hot key.
 *
 * Self-checks: every prefill call must report not-a-replay; an unseen
 * nonce must report false on first check and true on the second; and
 * after the measured run the stats counters must match the exact
 * number of check calls made (prefill misses + one unseen miss, and
 * the unseen re-check hit + warmup + timed hits).
 */
function benchmarkReplayCacheHit(): number {
  const FIXED_NOW = 1_700_000_000;
  const cache = new ReplayCache({
    maxEntries: 10_000,
    ttlSec: 3600,
    now: () => FIXED_NOW,
  });
  for (let i = 0; i < REPLAY_PREFILL; i++) {
    if (cache.check(`bench-nonce-${i}`) !== false)
      throw new Error(
        `benchmark self-check failed: prefill nonce ${i} reported as replay`,
      );
  }
  if (cache.check("bench-unseen") !== false)
    throw new Error(
      "benchmark self-check failed: unseen nonce reported as replay",
    );
  if (cache.check("bench-unseen") !== true)
    throw new Error(
      "benchmark self-check failed: second check of unseen nonce not a replay",
    );
  let idx = 0;
  const ops = measure(() => {
    const nonce = `bench-nonce-${idx % REPLAY_PREFILL}`;
    idx++;
    if (cache.check(nonce) !== true)
      throw new Error(
        `benchmark self-check failed: prefilled nonce ${nonce} not a replay`,
      );
  }, ITERATIONS);
  const stats = cache.stats();
  const expectedHits = 1 + WARMUP + ITERATIONS;
  const expectedMisses = REPLAY_PREFILL + 1;
  if (
    stats.hits !== expectedHits ||
    stats.misses !== expectedMisses ||
    stats.size !== REPLAY_PREFILL + 1 ||
    stats.evictions !== 0
  )
    throw new Error(
      `benchmark self-check failed: stats ${JSON.stringify(stats)} ` +
        `(expected hits=${expectedHits}, misses=${expectedMisses}, ` +
        `size=${REPLAY_PREFILL + 1}, evictions=0)`,
    );
  return ops;
}

/** Fixed export instant for the ReplayCache export fixture (no wall clock). */
const REPLAY_EXPORT_NOW = 1_700_000_000;
/** TTL of the ReplayCache export fixture, in seconds. */
const REPLAY_EXPORT_TTL_SEC = 3600;
/** Nonce recorded 7,200s before the export instant: expired at export. */
const REPLAY_EXPORT_EXPIRED_NONCE = "bench-export-expired";
/**
 * Hand-pinned live entries of the export fixture at
 * REPLAY_EXPORT_NOW, in LRU (insertion) order — written literally,
 * never derived from `exportSnapshot` itself.
 */
const REPLAY_EXPORT_EXPECTED: Array<[string, string, number]> = [
  ["", "bench-export-first", REPLAY_EXPORT_NOW - 30],
  ["", "bench-export-second", REPLAY_EXPORT_NOW - 20],
  ["", "bench-export-last", REPLAY_EXPORT_NOW - 10],
];

/**
 * Build the fixed ReplayCache export fixture: an injectable clock is
 * walked through the pinned recording instants (the expired nonce
 * first, then the three live nonces at their pinned `seenAt` values)
 * and frozen at REPLAY_EXPORT_NOW, so the cache's map holds four
 * entries of which exactly one is already expired at export time.
 * Every recording must report not-a-replay.
 */
function replayExportFixture(): ReplayCache {
  let clock = REPLAY_EXPORT_NOW - 7200;
  const cache = new ReplayCache({
    maxEntries: 10_000,
    ttlSec: REPLAY_EXPORT_TTL_SEC,
    now: () => clock,
  });
  if (cache.check(REPLAY_EXPORT_EXPIRED_NONCE) !== false)
    throw new Error(
      "benchmark self-check failed: expired-fixture nonce reported as replay",
    );
  for (const [, nonce, seenAt] of REPLAY_EXPORT_EXPECTED) {
    clock = seenAt;
    if (cache.check(nonce) !== false)
      throw new Error(
        `benchmark self-check failed: fixture nonce ${nonce} reported as replay`,
      );
  }
  clock = REPLAY_EXPORT_NOW;
  return cache;
}

/**
 * Pin one exported snapshot against the hand-written expectation:
 * version 2, exactly the live-entry count (the expired entry is
 * filtered out), every entry item by item (keyId scope, nonce and
 * `seenAt`, first and last included), and the expired nonce absent.
 */
function assertReplayExportSnapshot(
  snapshot: ReturnType<ReplayCache["exportSnapshot"]>,
): void {
  if (snapshot.v !== 2)
    throw new Error(
      `benchmark self-check failed: replay exportSnapshot v ${String(snapshot.v)} (expected 2)`,
    );
  if (snapshot.entries.length !== REPLAY_EXPORT_EXPECTED.length)
    throw new Error(
      `benchmark self-check failed: replay exportSnapshot exported ${snapshot.entries.length} entries ` +
        `(expected ${REPLAY_EXPORT_EXPECTED.length} live)`,
    );
  for (let i = 0; i < REPLAY_EXPORT_EXPECTED.length; i++) {
    const entry = snapshot.entries[i]!;
    const [scope, nonce, seenAt] = REPLAY_EXPORT_EXPECTED[i]!;
    if (entry[0] !== scope || entry[1] !== nonce || entry[2] !== seenAt)
      throw new Error(
        `benchmark self-check failed: replay exportSnapshot entries[${i}] ${JSON.stringify(entry)} ` +
          `(expected ${JSON.stringify([scope, nonce, seenAt])})`,
      );
  }
  if (
    snapshot.entries.some(([, nonce]) => nonce === REPLAY_EXPORT_EXPIRED_NONCE)
  )
    throw new Error(
      "benchmark self-check failed: replay exportSnapshot carries the expired nonce",
    );
}

/**
 * `ReplayCache.exportSnapshot` steady state: every measured call
 * re-exports the fixed-clock fixture and re-pins the whole snapshot
 * (see {@link assertReplayExportSnapshot}) — the live-entry filter
 * plus detached `{ v: 2, entries }` assembly a verifier pays when it
 * persists its replay cache before a restart. Outside timing, the
 * detached-copy semantics are asserted (mutating an exported
 * snapshot — entry nonce, `seenAt`, an injected entry, the version —
 * leaves a re-export unchanged) and an empty cache must export
 * `{ v: 2, entries: [] }`.
 */
function benchmarkReplayCacheExportSnapshot(): number {
  const cache = replayExportFixture();
  assertReplayExportSnapshot(cache.exportSnapshot());
  const detached = cache.exportSnapshot();
  detached.entries[0]![1] = "bench-export-forged";
  detached.entries[0]![2] = 0;
  detached.entries.push(["", "bench-export-injected", REPLAY_EXPORT_NOW]);
  (detached as { v: number }).v = 99;
  assertReplayExportSnapshot(cache.exportSnapshot());
  const empty = new ReplayCache({ now: () => REPLAY_EXPORT_NOW }).exportSnapshot();
  if (empty.v !== 2 || empty.entries.length !== 0)
    throw new Error(
      `benchmark self-check failed: empty replay exportSnapshot ${JSON.stringify(empty)} ` +
        `(expected { v: 2, entries: [] })`,
    );
  return measure(() => {
    assertReplayExportSnapshot(cache.exportSnapshot());
  }, ITERATIONS);
}

/** Base instant of the ReplayCache stats fixture (no wall clock). */
const REPLAY_STATS_BASE = 1_700_100_000;
/** TTL of the ReplayCache stats fixture, in seconds. */
const REPLAY_STATS_TTL_SEC = 100;
/** Capacity of the ReplayCache stats fixture. */
const REPLAY_STATS_MAX_ENTRIES = 6;
/** Stats instant: exactly one TTL after the base instant. */
const REPLAY_STATS_NOW = REPLAY_STATS_BASE + REPLAY_STATS_TTL_SEC;
/**
 * Hand-pinned stats of the fixture at REPLAY_STATS_NOW — written
 * literally from the construction script in
 * {@link replayStatsFixture} and cross-checked against the
 * replayStats tests, never derived from `stats()` itself:
 * size counts only the five live entries (the boundary-expired
 * entry still sits in the map), with one hit, seven misses and
 * one LRU eviction accumulated during construction.
 */
const REPLAY_STATS_EXPECTED = { size: 5, hits: 1, misses: 7, evictions: 1 };
/** Live nonces of the stats fixture, recorded 10s before the stats instant. */
const REPLAY_STATS_LIVE_NONCES = [
  "bench-stats-live-00",
  "bench-stats-live-01",
  "bench-stats-live-02",
  "bench-stats-live-03",
];

/**
 * Build the fixed ReplayCache stats fixture: an injectable clock
 * advances only during construction.
 *
 * - At REPLAY_STATS_BASE, `bench-stats-evicted` and
 *   `bench-stats-expired` are recorded (2 misses).
 * - At BASE + 90s, the four live nonces are recorded (4 more
 *   misses; the map is now full at 6), the first live nonce is
 *   checked again (1 hit, refreshing its LRU recency so
 *   `bench-stats-evicted` stays at the head of the map), and
 *   `bench-stats-new` is recorded (1 more miss): making room
 *   LRU-evicts `bench-stats-evicted` — nothing is expired yet
 *   at that instant — (1 eviction).
 * - The clock then advances to REPLAY_STATS_NOW (BASE + TTL)
 *   and stays fixed there: `bench-stats-expired` is now exactly
 *   one TTL old (age >= TTL — the boundary rule the replayStats
 *   tests pin), so it is expired but still sits in the map (no
 *   check has run since, so nothing pruned it), and the five
 *   later nonces are 10 seconds old and live.
 *
 * Every recording must report not-a-replay and the repeat must
 * report a replay.
 */
function replayStatsFixture(): ReplayCache {
  let clock = REPLAY_STATS_BASE;
  const cache = new ReplayCache({
    maxEntries: REPLAY_STATS_MAX_ENTRIES,
    ttlSec: REPLAY_STATS_TTL_SEC,
    now: () => clock,
  });
  for (const nonce of ["bench-stats-evicted", "bench-stats-expired"]) {
    if (cache.check(nonce) !== false)
      throw new Error(
        `benchmark self-check failed: stats-fixture nonce ${nonce} reported as replay`,
      );
  }
  clock = REPLAY_STATS_BASE + REPLAY_STATS_TTL_SEC - 10;
  for (const nonce of REPLAY_STATS_LIVE_NONCES) {
    if (cache.check(nonce) !== false)
      throw new Error(
        `benchmark self-check failed: stats-fixture nonce ${nonce} reported as replay`,
      );
  }
  if (cache.check(REPLAY_STATS_LIVE_NONCES[0]!) !== true)
    throw new Error(
      "benchmark self-check failed: stats-fixture repeat of first live nonce not a replay",
    );
  if (cache.check("bench-stats-new") !== false)
    throw new Error(
      "benchmark self-check failed: stats-fixture nonce bench-stats-new reported as replay",
    );
  clock = REPLAY_STATS_NOW;
  return cache;
}

/**
 * Pin one stats reading of the fixture against the hand-written
 * expectation, item by item, with the `size` getter agreeing.
 */
function assertReplayStats(cache: ReplayCache): void {
  const stats = cache.stats();
  if (
    stats.size !== REPLAY_STATS_EXPECTED.size ||
    stats.hits !== REPLAY_STATS_EXPECTED.hits ||
    stats.misses !== REPLAY_STATS_EXPECTED.misses ||
    stats.evictions !== REPLAY_STATS_EXPECTED.evictions ||
    cache.size !== REPLAY_STATS_EXPECTED.size
  )
    throw new Error(
      `benchmark self-check failed: replay stats ${JSON.stringify(stats)} ` +
        `(expected ${JSON.stringify(REPLAY_STATS_EXPECTED)}, ` +
        `size getter ${cache.size})`,
    );
}

/**
 * `ReplayCache.stats` steady state: every measured call re-reads
 * the observability snapshot of the fixed-clock fixture and
 * re-pins it (see {@link assertReplayStats}) — the live-entry
 * scan against the injected clock plus the detached counter copy
 * a verifier's monitoring pays on every polling tick. `stats()`
 * is a pure read, so the timed loop reuses this one fixture.
 * Outside timing, the detached-copy semantics are asserted
 * (mutating a returned snapshot — every field rewritten to 999 —
 * leaves a re-read unchanged) and an empty cache must report
 * all-zero stats.
 */
function benchmarkReplayCacheStats(): number {
  const cache = replayStatsFixture();
  assertReplayStats(cache);
  const detached = cache.stats();
  detached.size = 999;
  detached.hits = 999;
  detached.misses = 999;
  detached.evictions = 999;
  assertReplayStats(cache);
  const empty = new ReplayCache({ now: () => REPLAY_STATS_NOW }).stats();
  if (
    empty.size !== 0 ||
    empty.hits !== 0 ||
    empty.misses !== 0 ||
    empty.evictions !== 0
  )
    throw new Error(
      `benchmark self-check failed: empty replay stats ${JSON.stringify(empty)} ` +
        `(expected { size: 0, hits: 0, misses: 0, evictions: 0 })`,
    );
  return measure(() => {
    assertReplayStats(cache);
  }, ITERATIONS);
}

/** Base instant of the JwksKeyStore stats fixture (no wall clock). */
const JWKS_STATS_NOW_SEC = 1_700_000_000;
/** TTL of the JwksKeyStore stats fixture, in seconds. */
const JWKS_STATS_TTL_SEC = 300;
/** Endpoint the JwksKeyStore stats fixture fetches from (fake fetch, zero network). */
const JWKS_STATS_URL =
  "https://gateway.example.com/.well-known/jwks.json";
/** Pinned kids of the JwksKeyStore stats fixture (ed25519 / P-256 / RSA). */
const JWKS_STATS_KIDS = [
  "bench-stats-ed25519",
  "bench-stats-p256",
  "bench-stats-rsa",
] as const;
/** Unknown kids resolved against the fixture (counted as misses). */
const JWKS_STATS_UNKNOWN_KIDS = [
  "bench-stats-retired",
  "bench-stats-unknown",
] as const;
/** ETag the scripted endpoint stamps on its first 200. */
const JWKS_STATS_ETAG_V1 = '"bench-stats-v1"';
/** ETag the scripted endpoint stamps on its second (conditional) 200. */
const JWKS_STATS_ETAG_V2 = '"bench-stats-v2"';
/**
 * Hand-pinned stats of the fixture — written literally from the
 * construction script in {@link jwksStatsFixture} and cross-checked
 * against the jwksStats tests, never derived from `stats()` itself:
 * three successful refreshes (two 200s plus the 304, which counts
 * as a refresh), one failed refresh (the 500), three hits (one per
 * pinned kid) and two misses (the unknown kids), two conditional
 * refreshes (the second 200 and the 304 both carried an
 * If-None-Match) and one not-modified (the 304).
 */
const JWKS_STATS_EXPECTED = {
  refreshes: 3,
  refreshFailures: 1,
  hits: 3,
  misses: 2,
  conditionalRefreshes: 2,
  notModified: 1,
  duplicateKids: 0,
  staleResolutions: 0,
};

/**
 * A stub 200 serving `doc` and reporting an `ETag` header (looked
 * up case-insensitively, like the native `Headers`) — the same
 * shape as the conditional-refresh tests use.
 */
function jwksStatsEtagResponse(
  etag: string,
  doc: { keys: unknown[] },
): JwksFetchResponse {
  return {
    ok: true,
    status: 200,
    json: async () => doc,
    headers: {
      get: (name: string) => (name.toLowerCase() === "etag" ? etag : null),
    },
  };
}

/** A 304 response whose `json()` throws if called: a 304 has no body. */
function jwksStatsNotModifiedResponse(): JwksFetchResponse {
  return {
    ok: false,
    status: 304,
    json: async () => {
      throw new Error("json() must not be called on a 304 response");
    },
  };
}

/**
 * Pin the fetch count after one scripted refresh. A module-level
 * helper (rather than an inline literal comparison): an earlier
 * `fetchCalls !== 1` check narrows the counter to the literal `1`
 * in this file's control flow, and a later `fetchCalls !== 2`
 * comparison then trips TS2367 — the `number` parameters here keep
 * the comparison un-narrowed.
 */
function assertJwksStatsFetchCount(
  actual: number,
  expected: number,
  where: string,
): void {
  if (actual !== expected)
    throw new Error(
      `benchmark self-check failed: jwks stats ${where} made ${actual} fetches (expected ${expected})`,
    );
}

/**
 * Build the fixed JwksKeyStore stats fixture: a counting fake fetch
 * scripts four refreshes against one injected clock (frozen at
 * JWKS_STATS_NOW_SEC, so no wall clock is ever read).
 *
 * - Call 1: an unconditional 200 stamping ETag v1 — the first fetch
 *   carries no `If-None-Match` (nothing remembered yet) and the
 *   ETag is remembered at the swap.
 * - Call 2: a 500 — one `refreshFailures`, the old snapshot kept,
 *   and the remembered ETag unmoved (a failed refresh never moves
 *   it).
 * - Call 3: a conditional 200 stamping ETag v2 — the remembered v1
 *   ETag is sent as `If-None-Match` and v2 replaces it.
 * - Call 4: a 304 — conditional on the v2 ETag, the snapshot is
 *   kept and only the freshness timestamp advances.
 *
 * Each pinned kid is then resolved once (three hits) and two
 * unknown kids are resolved (two misses), so seven counters hold
 * non-trivial values and duplicateKids and staleResolutions stay 0
 * (no repeated kid in the fixture, no `maxStaleSec` cutoff set),
 * as pinned in {@link JWKS_STATS_EXPECTED}.
 */
async function jwksStatsFixture(): Promise<JwksKeyStore> {
  const ed25519 = generateEd25519KeyPair();
  const p256 = generateP256KeyPair();
  const rsa = generateRsaPssKeyPair();
  const doc = {
    keys: [
      { ...exportPublicKeyJwk(ed25519.publicKey), kid: JWKS_STATS_KIDS[0] },
      { ...exportPublicKeyJwkP256(p256.publicKey), kid: JWKS_STATS_KIDS[1] },
      { ...exportPublicKeyJwkRsa(rsa.publicKey), kid: JWKS_STATS_KIDS[2] },
    ],
  };
  const calls: { url: string; init: JwksFetchInit | undefined }[] = [];
  let fetchCalls = 0;
  const fetchImpl: JwksFetchImpl = async (url, init) => {
    calls.push({ url, init });
    fetchCalls++;
    const call = fetchCalls;
    if (call === 1) return jwksStatsEtagResponse(JWKS_STATS_ETAG_V1, doc);
    if (call === 2)
      return { ok: false, status: 500, json: async () => ({}) };
    if (call === 3) return jwksStatsEtagResponse(JWKS_STATS_ETAG_V2, doc);
    return jwksStatsNotModifiedResponse();
  };
  const store = new JwksKeyStore(JWKS_STATS_URL, {
    fetchImpl,
    ttlSec: JWKS_STATS_TTL_SEC,
    now: () => JWKS_STATS_NOW_SEC,
  });
  await store.refresh();
  assertJwksStatsFetchCount(fetchCalls, 1, "priming refresh");
  if (calls[0]?.init !== undefined)
    throw new Error(
      `benchmark self-check failed: jwks stats priming fetch ${JSON.stringify(calls[0]?.init)} ` +
        `(expected no init on the first fetch)`,
    );
  let failure: unknown;
  try {
    await store.refresh();
  } catch (err) {
    failure = err;
  }
  if (!(failure instanceof Error) || !/HTTP 500/.test(failure.message))
    throw new Error(
      `benchmark self-check failed: jwks stats failing refresh gave ${JSON.stringify(String(failure))} ` +
        `(expected an HTTP 500 rejection)`,
    );
  assertJwksStatsFetchCount(fetchCalls, 2, "failing refresh");
  await store.refresh();
  assertJwksStatsFetchCount(fetchCalls, 3, "conditional refresh");
  const thirdInit = calls[2]?.init;
  if (thirdInit?.headers?.["If-None-Match"] !== JWKS_STATS_ETAG_V1)
    throw new Error(
      `benchmark self-check failed: jwks stats third fetch init ${JSON.stringify(thirdInit)} ` +
        `(expected If-None-Match ${JWKS_STATS_ETAG_V1})`,
    );
  await store.refresh();
  assertJwksStatsFetchCount(fetchCalls, 4, "fixture");
  const fourthInit = calls[3]?.init;
  if (fourthInit?.headers?.["If-None-Match"] !== JWKS_STATS_ETAG_V2)
    throw new Error(
      `benchmark self-check failed: jwks stats fourth fetch init ${JSON.stringify(fourthInit)} ` +
        `(expected If-None-Match ${JWKS_STATS_ETAG_V2})`,
    );
  for (const kid of JWKS_STATS_KIDS) {
    if (store.resolve(kid) === undefined)
      throw new Error(
        `benchmark self-check failed: jwks stats fixture kid ${JSON.stringify(kid)} does not resolve`,
      );
  }
  for (const kid of JWKS_STATS_UNKNOWN_KIDS) {
    if (store.resolve(kid) !== undefined)
      throw new Error(
        `benchmark self-check failed: jwks stats fixture unknown kid ${JSON.stringify(kid)} resolves`,
      );
  }
  assertJwksStats(store);
  return store;
}

/**
 * Pin one stats reading of the fixture against the hand-written
 * expectation, counter by counter.
 */
function assertJwksStats(store: JwksKeyStore): void {
  const stats = store.stats();
  if (
    stats.refreshes !== JWKS_STATS_EXPECTED.refreshes ||
    stats.refreshFailures !== JWKS_STATS_EXPECTED.refreshFailures ||
    stats.hits !== JWKS_STATS_EXPECTED.hits ||
    stats.misses !== JWKS_STATS_EXPECTED.misses ||
    stats.conditionalRefreshes !== JWKS_STATS_EXPECTED.conditionalRefreshes ||
    stats.notModified !== JWKS_STATS_EXPECTED.notModified ||
    stats.duplicateKids !== JWKS_STATS_EXPECTED.duplicateKids ||
    stats.staleResolutions !== JWKS_STATS_EXPECTED.staleResolutions
  )
    throw new Error(
      `benchmark self-check failed: jwks stats ${JSON.stringify(stats)} ` +
        `(expected ${JSON.stringify(JWKS_STATS_EXPECTED)})`,
    );
}

/**
 * `JwksKeyStore.stats` steady state: every measured call re-reads
 * the observability snapshot of the fixed store and re-pins it (see
 * {@link assertJwksStats}) — the eight-counter detached copy a
 * gateway's monitoring pays on every polling tick. `stats()` is a
 * pure read, so the timed loop reuses this one fixture. Outside
 * timing, the detached-copy semantics are asserted (mutating a
 * returned snapshot — every field rewritten to 999 — leaves a
 * re-read unchanged), an empty store must report all-zero stats,
 * and clearing a second primed store must reset all eight counters
 * (with `size` 0 and `lastRefreshedAt` null).
 */
async function benchmarkJwksKeyStoreStats(): Promise<number> {
  const store = await jwksStatsFixture();
  assertJwksStats(store);
  const detached = store.stats();
  detached.refreshes = 999;
  detached.refreshFailures = 999;
  detached.hits = 999;
  detached.misses = 999;
  detached.conditionalRefreshes = 999;
  detached.notModified = 999;
  detached.duplicateKids = 999;
  detached.staleResolutions = 999;
  assertJwksStats(store);
  const empty = new JwksKeyStore(JWKS_STATS_URL, {
    fetchImpl: async () => {
      throw new Error("benchmark must not fetch (offline store)");
    },
    now: () => JWKS_STATS_NOW_SEC,
  }).stats();
  if (
    empty.refreshes !== 0 ||
    empty.refreshFailures !== 0 ||
    empty.hits !== 0 ||
    empty.misses !== 0 ||
    empty.conditionalRefreshes !== 0 ||
    empty.notModified !== 0 ||
    empty.duplicateKids !== 0 ||
    empty.staleResolutions !== 0
  )
    throw new Error(
      `benchmark self-check failed: empty jwks stats ${JSON.stringify(empty)} ` +
        `(expected all-zero stats)`,
    );
  // Outside timing: clearing a primed store resets all eight
  // counters, so a post-clear stats() reads as a fresh store
  // (the same rule the jwksClear tests pin). A second fixture is
  // primed for this probe so the measured store stays intact.
  const cleared = await jwksStatsFixture();
  cleared.clear();
  const clearedStats = cleared.stats();
  if (
    clearedStats.refreshes !== 0 ||
    clearedStats.refreshFailures !== 0 ||
    clearedStats.hits !== 0 ||
    clearedStats.misses !== 0 ||
    clearedStats.conditionalRefreshes !== 0 ||
    clearedStats.notModified !== 0 ||
    clearedStats.duplicateKids !== 0 ||
    clearedStats.staleResolutions !== 0 ||
    cleared.size !== 0 ||
    cleared.lastRefreshedAt !== null
  )
    throw new Error(
      `benchmark self-check failed: cleared jwks stats ${JSON.stringify(clearedStats)} ` +
        `(expected all-zero stats, size 0, lastRefreshedAt null)`,
    );
  return measure(() => {
    assertJwksStats(store);
  }, ITERATIONS);
}

/** Base instant of the memoized-resolver stats fixture (no wall clock). */
const MEMOIZE_STATS_NOW = 1_700_000_000;
/** TTL of the memoized-resolver stats fixture, in seconds. */
const MEMOIZE_STATS_TTL_SEC = 300;
/** Capacity of the memoized-resolver stats fixture. */
const MEMOIZE_STATS_MAX_ENTRIES = 3;
/** Pinned keyids of the memoized-resolver stats fixture. */
const MEMOIZE_STATS_KIDS = [
  "bench-memoize-stats-k1",
  "bench-memoize-stats-k2",
  "bench-memoize-stats-k3",
  "bench-memoize-stats-k4",
] as const;
/** Keyid the fixture looks up but the store never holds. */
const MEMOIZE_STATS_UNKNOWN_KID = "bench-memoize-stats-missing";
/**
 * Hand-pinned stats of the fixture — written literally from the
 * construction script in {@link memoizeStatsFixture} and
 * cross-checked against the memoizeKeyResolverStats tests, never
 * derived from `stats()` itself: three cached keys, three hits,
 * six misses and one LRU eviction.
 */
const MEMOIZE_STATS_EXPECTED = { size: 3, hits: 3, misses: 6, evictions: 1 };

/**
 * Build the fixed memoized-resolver stats fixture: a counting
 * underlying resolver over a pinned four-key store, wrapped with
 * an injected clock frozen at MEMOIZE_STATS_NOW (no wall clock
 * is ever read). The keys are cheap deterministic secret keys —
 * memoization never inspects key material, so the key shape is
 * irrelevant to the counters (the same approach the
 * memoizeKeyResolverStats tests use).
 *
 * - Resolving k1, k2, k3 fills the three-entry cache (3 misses).
 * - Re-resolving k1, k3, k1 again serves three hits — each hit
 *   refreshes LRU recency but never extends the entry's TTL.
 * - Looking up the unknown kid twice counts two more misses and
 *   caches nothing (unknown keyids are deliberately never cached).
 * - Resolving k4 is the sixth miss: making room LRU-evicts k2
 *   (the head of the map — the hits above moved k1 and k3 to
 *   the tail), so the map holds k3, k1, k4 and one eviction is
 *   counted.
 *
 * Every miss penetrates to the underlying resolver exactly once,
 * so the underlying call count equals the miss count.
 */
function memoizeStatsFixture(): {
  memoized: MemoizedKeyResolver;
  calls: () => number;
} {
  const store = new Map<string, KeyObject>(
    MEMOIZE_STATS_KIDS.map((id) => [
      id,
      createSecretKey(Buffer.from(`memoize-stats-${id}`, "utf8")),
    ]),
  );
  let underlying = 0;
  const counting = (keyId: string): KeyObject | undefined => {
    underlying++;
    return store.get(keyId);
  };
  const memoized = memoizeKeyResolver(counting, {
    ttlSec: MEMOIZE_STATS_TTL_SEC,
    maxEntries: MEMOIZE_STATS_MAX_ENTRIES,
    now: () => MEMOIZE_STATS_NOW,
  });
  const resolve = (keyId: string): void => {
    const resolved = memoized(keyId);
    if (resolved !== store.get(keyId))
      throw new Error(
        `benchmark self-check failed: memoize stats fixture kid ${JSON.stringify(keyId)} ` +
          `resolved to ${resolved === undefined ? "undefined" : "the wrong key"}`,
      );
  };
  for (const kid of MEMOIZE_STATS_KIDS.slice(0, 3)) resolve(kid);
  resolve(MEMOIZE_STATS_KIDS[0]!);
  resolve(MEMOIZE_STATS_KIDS[2]!);
  resolve(MEMOIZE_STATS_KIDS[0]!);
  resolve(MEMOIZE_STATS_UNKNOWN_KID);
  resolve(MEMOIZE_STATS_UNKNOWN_KID);
  resolve(MEMOIZE_STATS_KIDS[3]!);
  assertMemoizeKeyResolverStats(memoized, () => underlying);
  return { memoized, calls: () => underlying };
}

/**
 * Pin one stats reading of the fixture against the hand-written
 * expectation, field by field, with the underlying call count
 * agreeing with the miss count (every miss penetrates exactly
 * once; hits never do).
 */
function assertMemoizeKeyResolverStats(
  memoized: MemoizedKeyResolver,
  calls: () => number,
): void {
  const stats = memoized.stats();
  if (
    stats.size !== MEMOIZE_STATS_EXPECTED.size ||
    stats.hits !== MEMOIZE_STATS_EXPECTED.hits ||
    stats.misses !== MEMOIZE_STATS_EXPECTED.misses ||
    stats.evictions !== MEMOIZE_STATS_EXPECTED.evictions ||
    calls() !== MEMOIZE_STATS_EXPECTED.misses
  )
    throw new Error(
      `benchmark self-check failed: memoize stats ${JSON.stringify(stats)} ` +
        `(expected ${JSON.stringify(MEMOIZE_STATS_EXPECTED)}, ` +
        `underlying calls ${calls()})`,
    );
}

/**
 * `memoizeKeyResolver(...).stats` steady state: every measured call
 * re-reads the observability snapshot of the fixed-clock fixture and
 * re-pins it (see {@link assertMemoizeKeyResolverStats}) — the
 * four-counter detached copy a verifier's monitoring pays on every
 * polling tick. `stats()` is a pure read, so the timed loop reuses
 * this one fixture. Outside timing, the detached-copy semantics are
 * asserted (mutating a returned snapshot — every field rewritten to
 * 999 — leaves a re-read unchanged), a fresh resolver must report
 * all-zero stats, and clearing a second primed fixture must reset
 * all four counters (with `size` 0).
 */
function benchmarkMemoizeKeyResolverStats(): number {
  const { memoized, calls } = memoizeStatsFixture();
  assertMemoizeKeyResolverStats(memoized, calls);
  const detached = memoized.stats();
  detached.size = 999;
  detached.hits = 999;
  detached.misses = 999;
  detached.evictions = 999;
  assertMemoizeKeyResolverStats(memoized, calls);
  const empty = memoizeKeyResolver(() => undefined, {
    now: () => MEMOIZE_STATS_NOW,
  }).stats();
  if (
    empty.size !== 0 ||
    empty.hits !== 0 ||
    empty.misses !== 0 ||
    empty.evictions !== 0
  )
    throw new Error(
      `benchmark self-check failed: empty memoize stats ${JSON.stringify(empty)} ` +
        `(expected { size: 0, hits: 0, misses: 0, evictions: 0 })`,
    );
  // Outside timing: clearing a primed fixture resets all four
  // counters, so a post-clear stats() reads as a fresh resolver
  // (the same rule the memoizeKeyResolverStats tests pin). A
  // second fixture is primed for this probe so the measured
  // fixture stays intact.
  const cleared = memoizeStatsFixture();
  cleared.memoized.clear();
  const clearedStats = cleared.memoized.stats();
  if (
    clearedStats.size !== 0 ||
    clearedStats.hits !== 0 ||
    clearedStats.misses !== 0 ||
    clearedStats.evictions !== 0
  )
    throw new Error(
      `benchmark self-check failed: cleared memoize stats ${JSON.stringify(clearedStats)} ` +
        `(expected all-zero stats)`,
    );
  return measure(() => {
    assertMemoizeKeyResolverStats(memoized, calls);
  }, ITERATIONS);
}

/**
 * Build the fixed memoized-async-resolver stats fixture: the async
 * twin of {@link memoizeStatsFixture} — the same construction
 * script (three keys cached, three hits, two lookups of an unknown
 * keyid that is never cached, a fourth key whose insertion
 * LRU-evicts the oldest entry) over a counting async resolver, so
 * the hand-pinned expectation {@link MEMOIZE_STATS_EXPECTED} is
 * shared verbatim. The keys are the same cheap deterministic
 * secret keys — memoization never inspects key material, so the
 * key shape is irrelevant to the counters.
 *
 * Every miss penetrates to the underlying resolver exactly once,
 * so the underlying call count equals the miss count.
 */
async function memoizeAsyncStatsFixture(): Promise<{
  memoized: MemoizedAsyncKeyResolver;
  calls: () => number;
}> {
  const store = new Map<string, KeyObject>(
    MEMOIZE_STATS_KIDS.map((id) => [
      id,
      createSecretKey(Buffer.from(`memoize-stats-${id}`, "utf8")),
    ]),
  );
  let underlying = 0;
  const counting = async (
    keyId: string,
  ): Promise<KeyObject | undefined> => {
    underlying++;
    return store.get(keyId);
  };
  const memoized = memoizeAsyncKeyResolver(counting, {
    ttlSec: MEMOIZE_STATS_TTL_SEC,
    maxEntries: MEMOIZE_STATS_MAX_ENTRIES,
    now: () => MEMOIZE_STATS_NOW,
  });
  const resolve = async (keyId: string): Promise<void> => {
    const resolved = await memoized(keyId);
    if (resolved !== store.get(keyId))
      throw new Error(
        `benchmark self-check failed: memoize async stats fixture kid ${JSON.stringify(keyId)} ` +
          `resolved to ${resolved === undefined ? "undefined" : "the wrong key"}`,
      );
  };
  for (const kid of MEMOIZE_STATS_KIDS.slice(0, 3)) await resolve(kid);
  await resolve(MEMOIZE_STATS_KIDS[0]!);
  await resolve(MEMOIZE_STATS_KIDS[2]!);
  await resolve(MEMOIZE_STATS_KIDS[0]!);
  await resolve(MEMOIZE_STATS_UNKNOWN_KID);
  await resolve(MEMOIZE_STATS_UNKNOWN_KID);
  await resolve(MEMOIZE_STATS_KIDS[3]!);
  assertMemoizeAsyncKeyResolverStats(memoized, () => underlying);
  return { memoized, calls: () => underlying };
}

/**
 * Pin one stats reading of the async fixture against the same
 * hand-written expectation as the sync twin, field by field, with
 * the underlying call count agreeing with the miss count (every
 * miss penetrates exactly once; hits never do).
 */
function assertMemoizeAsyncKeyResolverStats(
  memoized: MemoizedAsyncKeyResolver,
  calls: () => number,
): void {
  const stats = memoized.stats();
  if (
    stats.size !== MEMOIZE_STATS_EXPECTED.size ||
    stats.hits !== MEMOIZE_STATS_EXPECTED.hits ||
    stats.misses !== MEMOIZE_STATS_EXPECTED.misses ||
    stats.evictions !== MEMOIZE_STATS_EXPECTED.evictions ||
    calls() !== MEMOIZE_STATS_EXPECTED.misses
  )
    throw new Error(
      `benchmark self-check failed: memoize async stats ${JSON.stringify(stats)} ` +
        `(expected ${JSON.stringify(MEMOIZE_STATS_EXPECTED)}, ` +
        `underlying calls ${calls()})`,
    );
}

/**
 * `memoizeAsyncKeyResolver(...).stats` steady state: the async
 * twin of {@link benchmarkMemoizeKeyResolverStats} — every measured
 * call re-reads the observability snapshot of the fixed-clock
 * fixture and re-pins it (see
 * {@link assertMemoizeAsyncKeyResolverStats}) — the four-counter
 * detached copy a verifier's monitoring pays on every polling
 * tick. `stats()` is a pure synchronous read, so the timed loop
 * reuses this one fixture and runs on the sync `measure`. Outside
 * timing, the detached-copy semantics are asserted (mutating a
 * returned snapshot — every field rewritten to 999 — leaves a
 * re-read unchanged), a fresh resolver must report all-zero stats,
 * and clearing a second primed fixture must reset all four
 * counters (with `size` 0).
 */
async function benchmarkMemoizeAsyncKeyResolverStats(): Promise<number> {
  const { memoized, calls } = await memoizeAsyncStatsFixture();
  assertMemoizeAsyncKeyResolverStats(memoized, calls);
  const detached = memoized.stats();
  detached.size = 999;
  detached.hits = 999;
  detached.misses = 999;
  detached.evictions = 999;
  assertMemoizeAsyncKeyResolverStats(memoized, calls);
  const empty = memoizeAsyncKeyResolver(async () => undefined, {
    now: () => MEMOIZE_STATS_NOW,
  }).stats();
  if (
    empty.size !== 0 ||
    empty.hits !== 0 ||
    empty.misses !== 0 ||
    empty.evictions !== 0
  )
    throw new Error(
      `benchmark self-check failed: empty memoize async stats ${JSON.stringify(empty)} ` +
        `(expected { size: 0, hits: 0, misses: 0, evictions: 0 })`,
    );
  // Outside timing: clearing a primed fixture resets all four
  // counters, so a post-clear stats() reads as a fresh resolver
  // (the same rule the memoizeAsyncKeyResolver stats test pins). A
  // second fixture is primed for this probe so the measured
  // fixture stays intact.
  const cleared = await memoizeAsyncStatsFixture();
  cleared.memoized.clear();
  const clearedStats = cleared.memoized.stats();
  if (
    clearedStats.size !== 0 ||
    clearedStats.hits !== 0 ||
    clearedStats.misses !== 0 ||
    clearedStats.evictions !== 0
  )
    throw new Error(
      `benchmark self-check failed: cleared memoize async stats ${JSON.stringify(clearedStats)} ` +
        `(expected all-zero stats)`,
    );
  return measure(() => {
    assertMemoizeAsyncKeyResolverStats(memoized, calls);
  }, ITERATIONS);
}

/** Export instant of the ReplayCache restore fixture (no wall clock). */
const REPLAY_RESTORE_NOW = 1_700_200_000;
/** TTL of the ReplayCache restore fixture, in seconds. */
const REPLAY_RESTORE_TTL_SEC = 3600;
/**
 * Restore instant used only by the outside-timing expiry check:
 * 200 seconds after the export instant, so the oldest fixture
 * entry (3,500 seconds old at export) is 3,700 seconds old there
 * — past the TTL — while the three later entries are still live.
 */
const REPLAY_RESTORE_EXPIRED_AT = REPLAY_RESTORE_NOW + 200;
/**
 * Hand-pinned live entries of the restore fixture at
 * REPLAY_RESTORE_NOW, in LRU (insertion) order — written
 * literally, never derived from `exportSnapshot` itself.
 */
const REPLAY_RESTORE_EXPECTED: Array<[string, string, number]> = [
  ["", "bench-restore-oldest", REPLAY_RESTORE_NOW - 3500],
  ["", "bench-restore-first", REPLAY_RESTORE_NOW - 30],
  ["", "bench-restore-second", REPLAY_RESTORE_NOW - 20],
  ["", "bench-restore-last", REPLAY_RESTORE_NOW - 10],
];
/**
 * Hand-pinned observability reading of a freshly restored fixture
 * cache: all four entries live, and the counters start at zero —
 * a snapshot carries no counters and load-time work is not an
 * eviction (the same rule the replaySnapshot tests pin).
 */
const REPLAY_RESTORE_STATS = { size: 4, hits: 0, misses: 0, evictions: 0 };

/**
 * Build the pinned snapshot for the restore benchmark: an
 * injectable clock is walked through the pinned recording
 * instants and frozen at REPLAY_RESTORE_NOW, the source cache
 * records the four fixture nonces, and its `exportSnapshot()`
 * envelope is the measured input. Every recording must report
 * not-a-replay.
 */
function replayRestoreFixtureSnapshot(): ReturnType<ReplayCache["exportSnapshot"]> {
  let clock = REPLAY_RESTORE_EXPECTED[0]![2];
  const source = new ReplayCache({
    maxEntries: 10_000,
    ttlSec: REPLAY_RESTORE_TTL_SEC,
    now: () => clock,
  });
  for (const [, nonce, seenAt] of REPLAY_RESTORE_EXPECTED) {
    clock = seenAt;
    if (source.check(nonce) !== false)
      throw new Error(
        `benchmark self-check failed: restore-fixture nonce ${nonce} reported as replay`,
      );
  }
  clock = REPLAY_RESTORE_NOW;
  const snapshot = source.exportSnapshot();
  assertReplayRestoreSnapshot(snapshot);
  return snapshot;
}

/**
 * Pin one fixture snapshot against the hand-written expectation:
 * version 2 and every entry item by item (keyId scope, nonce and
 * `seenAt`, first and last included).
 */
function assertReplayRestoreSnapshot(
  snapshot: ReturnType<ReplayCache["exportSnapshot"]>,
): void {
  if (snapshot.v !== 2)
    throw new Error(
      `benchmark self-check failed: replay restore snapshot v ${String(snapshot.v)} (expected 2)`,
    );
  if (snapshot.entries.length !== REPLAY_RESTORE_EXPECTED.length)
    throw new Error(
      `benchmark self-check failed: replay restore snapshot carries ${snapshot.entries.length} entries ` +
        `(expected ${REPLAY_RESTORE_EXPECTED.length})`,
    );
  for (let i = 0; i < REPLAY_RESTORE_EXPECTED.length; i++) {
    const entry = snapshot.entries[i]!;
    const [scope, nonce, seenAt] = REPLAY_RESTORE_EXPECTED[i]!;
    if (entry[0] !== scope || entry[1] !== nonce || entry[2] !== seenAt)
      throw new Error(
        `benchmark self-check failed: replay restore snapshot entries[${i}] ${JSON.stringify(entry)} ` +
          `(expected ${JSON.stringify([scope, nonce, seenAt])})`,
      );
  }
}

/**
 * Pin one freshly restored fixture cache: the `size` getter and
 * the whole `stats()` reading must equal the hand-written
 * expectation (four live entries, counters still at zero — no
 * `check` has run on the restored cache yet).
 */
function assertReplayRestored(cache: ReplayCache): void {
  const stats = cache.stats();
  if (
    cache.size !== REPLAY_RESTORE_STATS.size ||
    stats.size !== REPLAY_RESTORE_STATS.size ||
    stats.hits !== REPLAY_RESTORE_STATS.hits ||
    stats.misses !== REPLAY_RESTORE_STATS.misses ||
    stats.evictions !== REPLAY_RESTORE_STATS.evictions
  )
    throw new Error(
      `benchmark self-check failed: restored replay stats ${JSON.stringify(stats)} ` +
        `(expected ${JSON.stringify(REPLAY_RESTORE_STATS)}, size getter ${cache.size})`,
    );
}

/** Assert that `fn` throws an `Error` whose message matches `pattern`. */
function assertBenchThrows(fn: () => unknown, pattern: RegExp, label: string): void {
  let matched = false;
  try {
    fn();
  } catch (err) {
    matched = err instanceof Error && pattern.test(err.message);
  }
  if (!matched)
    throw new Error(`benchmark self-check failed: ${label} did not throw ${String(pattern)}`);
}

/**
 * `ReplayCache.fromSnapshot` steady state: every measured call
 * restores the pinned snapshot under a clock frozen at the
 * export instant and re-pins the rebuilt cache (see
 * {@link assertReplayRestored}), then checks every restored
 * nonce — each must still report a replay, so the restart does
 * not reopen the replay window — and the hit counter must
 * advance by exactly the entry count. Outside timing, a restore
 * under a clock advanced past the oldest entry's TTL drops
 * exactly that entry (its nonce records as fresh again while a
 * surviving nonce still replays), and corrupt envelopes — an
 * unsupported version and a malformed entry — throw the pinned
 * configuration errors instead of silently disabling replay
 * protection.
 */
function benchmarkReplayCacheFromSnapshot(): number {
  const snapshot = replayRestoreFixtureSnapshot();
  const opts = { ttlSec: REPLAY_RESTORE_TTL_SEC, now: () => REPLAY_RESTORE_NOW };
  const pre = ReplayCache.fromSnapshot(snapshot, opts);
  assertReplayRestored(pre);
  for (const [, nonce] of REPLAY_RESTORE_EXPECTED) {
    if (pre.check(nonce) !== true)
      throw new Error(
        `benchmark self-check failed: restored nonce ${nonce} not a replay`,
      );
  }
  const expired = ReplayCache.fromSnapshot(snapshot, {
    ttlSec: REPLAY_RESTORE_TTL_SEC,
    now: () => REPLAY_RESTORE_EXPIRED_AT,
  });
  if (expired.size !== REPLAY_RESTORE_EXPECTED.length - 1)
    throw new Error(
      `benchmark self-check failed: expired-at-restore size ${expired.size} ` +
        `(expected ${REPLAY_RESTORE_EXPECTED.length - 1})`,
    );
  if (expired.check(REPLAY_RESTORE_EXPECTED[0]![1]) !== false)
    throw new Error(
      "benchmark self-check failed: nonce expired at restore reported as replay",
    );
  if (expired.check(REPLAY_RESTORE_EXPECTED[1]![1]) !== true)
    throw new Error(
      "benchmark self-check failed: surviving nonce after expiry drop not a replay",
    );
  assertBenchThrows(
    () => ReplayCache.fromSnapshot({ v: 3, entries: [] }, opts),
    /invalid snapshot: unsupported snapshot version 3/,
    "wrong-version snapshot",
  );
  assertBenchThrows(
    () => ReplayCache.fromSnapshot({ v: 1, entries: ["bench-restore-first"] }, opts),
    /invalid snapshot: entries\[0\] must be a \[nonce, seenAt\] pair/,
    "malformed-entry snapshot",
  );
  return measure(() => {
    const restored = ReplayCache.fromSnapshot(snapshot, opts);
    assertReplayRestored(restored);
    for (const [, nonce] of REPLAY_RESTORE_EXPECTED) {
      if (restored.check(nonce) !== true)
        throw new Error(
          `benchmark self-check failed: restored nonce ${nonce} not a replay`,
        );
    }
    const stats = restored.stats();
    if (stats.hits !== REPLAY_RESTORE_EXPECTED.length || stats.misses !== 0)
      throw new Error(
        `benchmark self-check failed: restored replay counters ${JSON.stringify(stats)} ` +
          `(expected hits=${REPLAY_RESTORE_EXPECTED.length}, misses=0)`,
      );
  }, ITERATIONS);
}

/** Fixed secret sealing the by-label signed snapshot envelopes (bench-only; never a production secret). */
const REPLAY_SIGNED_BY_LABEL_SECRET = "bench-signed-snapshots-by-label-secret";
/** Fixed instant for the by-label signed snapshot fixture (no wall clock). */
const REPLAY_SIGNED_BY_LABEL_NOW = 1_700_000_000;
/** TTL of the by-label signed snapshot fixture, in seconds. */
const REPLAY_SIGNED_BY_LABEL_TTL_SEC = 3600;
/** Labels of the by-label signed snapshot fixture — the merchant/gateway pair the verifyAllLabels rows use. */
const REPLAY_SIGNED_BY_LABEL_LABELS = ["merchant", "gateway"] as const;
/** Nonces per label in the by-label signed snapshot fixture. */
const REPLAY_SIGNED_BY_LABEL_NONCE_COUNT = 8;
/**
 * Pinned MAC-mismatch refusal for a tampered by-label signed
 * snapshot envelope (the same message the single-label restore
 * throws — restore cannot tell tampering from a wrong secret).
 */
const REPLAY_SIGNED_BY_LABEL_MAC_MISMATCH =
  "ReplayCache: signed snapshot MAC mismatch: the snapshot was tampered with or the secret is wrong";
/**
 * Hand-pinned live entries of each label's snapshot at
 * REPLAY_SIGNED_BY_LABEL_NOW, in LRU (insertion) order — written
 * literally, never derived from `exportSignedSnapshotsByLabel`
 * itself: nonce i (1-based) was recorded (9 - i) * 10 seconds
 * before the export instant, so the entries run from NOW - 80s
 * to NOW - 10s and every entry is live under the 3,600-second
 * TTL at restore time.
 */
const REPLAY_SIGNED_BY_LABEL_EXPECTED: Record<
  (typeof REPLAY_SIGNED_BY_LABEL_LABELS)[number],
  Array<[string, string, number]>
> = {
  merchant: [
    ["", "bench-signed-by-label-merchant-1", REPLAY_SIGNED_BY_LABEL_NOW - 80],
    ["", "bench-signed-by-label-merchant-2", REPLAY_SIGNED_BY_LABEL_NOW - 70],
    ["", "bench-signed-by-label-merchant-3", REPLAY_SIGNED_BY_LABEL_NOW - 60],
    ["", "bench-signed-by-label-merchant-4", REPLAY_SIGNED_BY_LABEL_NOW - 50],
    ["", "bench-signed-by-label-merchant-5", REPLAY_SIGNED_BY_LABEL_NOW - 40],
    ["", "bench-signed-by-label-merchant-6", REPLAY_SIGNED_BY_LABEL_NOW - 30],
    ["", "bench-signed-by-label-merchant-7", REPLAY_SIGNED_BY_LABEL_NOW - 20],
    ["", "bench-signed-by-label-merchant-8", REPLAY_SIGNED_BY_LABEL_NOW - 10],
  ],
  gateway: [
    ["", "bench-signed-by-label-gateway-1", REPLAY_SIGNED_BY_LABEL_NOW - 80],
    ["", "bench-signed-by-label-gateway-2", REPLAY_SIGNED_BY_LABEL_NOW - 70],
    ["", "bench-signed-by-label-gateway-3", REPLAY_SIGNED_BY_LABEL_NOW - 60],
    ["", "bench-signed-by-label-gateway-4", REPLAY_SIGNED_BY_LABEL_NOW - 50],
    ["", "bench-signed-by-label-gateway-5", REPLAY_SIGNED_BY_LABEL_NOW - 40],
    ["", "bench-signed-by-label-gateway-6", REPLAY_SIGNED_BY_LABEL_NOW - 30],
    ["", "bench-signed-by-label-gateway-7", REPLAY_SIGNED_BY_LABEL_NOW - 20],
    ["", "bench-signed-by-label-gateway-8", REPLAY_SIGNED_BY_LABEL_NOW - 10],
  ],
};

/**
 * Build the fixed by-label signed snapshot fixture: one
 * `ReplayCache` per label, each holding eight nonces recorded at
 * the pinned instants above under an injectable clock walked
 * through them and frozen at REPLAY_SIGNED_BY_LABEL_NOW. Every
 * recording must report not-a-replay.
 */
function replaySignedSnapshotsByLabelFixture(): Record<string, ReplayCache> {
  const caches: Record<string, ReplayCache> = {};
  for (const label of REPLAY_SIGNED_BY_LABEL_LABELS) {
    let clock = REPLAY_SIGNED_BY_LABEL_NOW - 90;
    const cache = new ReplayCache({
      maxEntries: 100,
      ttlSec: REPLAY_SIGNED_BY_LABEL_TTL_SEC,
      now: () => clock,
    });
    for (let i = 1; i <= REPLAY_SIGNED_BY_LABEL_NONCE_COUNT; i++) {
      clock =
        REPLAY_SIGNED_BY_LABEL_NOW -
        (REPLAY_SIGNED_BY_LABEL_NONCE_COUNT + 1 - i) * 10;
      const nonce = `bench-signed-by-label-${label}-${i}`;
      if (cache.check(nonce) !== false)
        throw new Error(
          `benchmark self-check failed: fixture nonce ${nonce} reported as replay`,
        );
    }
    clock = REPLAY_SIGNED_BY_LABEL_NOW;
    caches[label] = cache;
  }
  return caches;
}

/**
 * Pin one export-plus-restore pass against the hand-written
 * expectations: every envelope is version 1 with a 64-hex MAC
 * and its snapshot entries exactly the pinned list for that
 * label, every restored cache holds exactly eight live entries,
 * and every restored nonce still reports a replay — so the
 * restart does not reopen either label's replay window — with
 * the hit counter advancing by exactly the entry count per label
 * and zero misses.
 */
function assertReplaySignedSnapshotsByLabel(
  envelopes: Record<string, ReplayCacheSignedSnapshotEnvelope>,
  restored: Record<string, ReplayCache>,
): void {
  for (const label of REPLAY_SIGNED_BY_LABEL_LABELS) {
    const envelope = envelopes[label]!;
    if (envelope.v !== 1)
      throw new Error(
        `benchmark self-check failed: signed snapshot envelope v ${String(envelope.v)} (expected 1)`,
      );
    if (!/^[0-9a-f]{64}$/.test(envelope.mac))
      throw new Error(
        `benchmark self-check failed: signed snapshot envelope mac ${JSON.stringify(envelope.mac)} ` +
          `(expected a 64-character lowercase hex HMAC-SHA256 digest)`,
      );
    const expected = REPLAY_SIGNED_BY_LABEL_EXPECTED[label];
    if (
      JSON.stringify(envelope.snapshot.entries) !== JSON.stringify(expected)
    )
      throw new Error(
        `benchmark self-check failed: signed snapshot entries for ${label} ` +
          `${JSON.stringify(envelope.snapshot.entries)} (expected ${JSON.stringify(expected)})`,
      );
    const cache = restored[label]!;
    if (cache.size !== REPLAY_SIGNED_BY_LABEL_NONCE_COUNT)
      throw new Error(
        `benchmark self-check failed: restored ${label} size ${cache.size} ` +
          `(expected ${REPLAY_SIGNED_BY_LABEL_NONCE_COUNT})`,
      );
    for (const [, nonce] of expected) {
      if (cache.check(nonce) !== true)
        throw new Error(
          `benchmark self-check failed: restored nonce ${nonce} under ${label} not a replay`,
        );
    }
    const stats = cache.stats();
    if (
      stats.hits !== REPLAY_SIGNED_BY_LABEL_NONCE_COUNT ||
      stats.misses !== 0
    )
      throw new Error(
        `benchmark self-check failed: restored ${label} counters ${JSON.stringify(stats)} ` +
          `(expected hits=${REPLAY_SIGNED_BY_LABEL_NONCE_COUNT}, misses=0)`,
      );
  }
}

/**
 * `exportSignedSnapshotsByLabel` steady state: every measured
 * call seals both labels' replay caches into HMAC-signed
 * snapshot envelopes under one fixed secret, JSON round-trips
 * the envelopes (the persisted form a multi-signature
 * deployment writes to disk and reads back), restores both
 * labels, and re-pins the whole pass (see
 * {@link assertReplaySignedSnapshotsByLabel}) — the per-label
 * MAC computation plus the strict envelope validation a
 * cold start pays to carry every label's replay window across
 * a restart, isolated from the single-label `exportSnapshot`
 * row above (unsigned, one cache) and the `fromSnapshot` row
 * (unsigned restore, one cache). Outside timing, the
 * fail-closed half is pinned once: rewriting one label's entry
 * nonce and rewriting one label's `seenAt` each reject the whole
 * batch with the pinned MAC-mismatch message (no partial map
 * escapes), a wrong secret rejects the same way, the input
 * envelopes are untouched by the failed restores, the label
 * namespaces stay partitioned after a good restore (a nonce
 * seen under one label is fresh under the other), and an empty
 * map exports and restores to an empty map.
 */
function benchmarkReplayCacheExportSignedSnapshotsByLabel(): number {
  const caches = replaySignedSnapshotsByLabelFixture();
  const restoreOpts = {
    ttlSec: REPLAY_SIGNED_BY_LABEL_TTL_SEC,
    now: () => REPLAY_SIGNED_BY_LABEL_NOW,
  };
  const envelopes = exportSignedSnapshotsByLabel(
    caches,
    REPLAY_SIGNED_BY_LABEL_SECRET,
  );
  const restoredOnce = ReplayCache.restoreSignedSnapshotsByLabel(
    JSON.parse(JSON.stringify(envelopes)),
    REPLAY_SIGNED_BY_LABEL_SECRET,
    restoreOpts,
  );
  assertReplaySignedSnapshotsByLabel(envelopes, restoredOnce);
  if (restoredOnce.merchant!.check("bench-signed-by-label-gateway-1") !== false)
    throw new Error(
      "benchmark self-check failed: gateway nonce reported as replay under merchant",
    );
  if (restoredOnce.gateway!.check("bench-signed-by-label-merchant-1") !== false)
    throw new Error(
      "benchmark self-check failed: merchant nonce reported as replay under gateway",
    );

  // Outside timing: tamper and wrong secret are rejected, input untouched.
  const before = JSON.stringify(envelopes);
  const tamperedEntry = JSON.parse(JSON.stringify(envelopes)) as Record<
    string,
    ReplayCacheSignedSnapshotEnvelope
  >;
  tamperedEntry.gateway!.snapshot.entries[0]![1] = "bench-signed-by-label-evil";
  const tamperedSeenAt = JSON.parse(JSON.stringify(envelopes)) as Record<
    string,
    ReplayCacheSignedSnapshotEnvelope
  >;
  tamperedSeenAt.merchant!.snapshot.entries[0]![2] = 1;
  for (const attempt of [
    { envelopes: tamperedEntry, secret: REPLAY_SIGNED_BY_LABEL_SECRET },
    { envelopes: tamperedSeenAt, secret: REPLAY_SIGNED_BY_LABEL_SECRET },
    { envelopes, secret: "a-different-secret" },
  ]) {
    let refusal: string | undefined;
    try {
      ReplayCache.restoreSignedSnapshotsByLabel(
        attempt.envelopes,
        attempt.secret,
        restoreOpts,
      );
    } catch (err) {
      refusal = err instanceof Error ? err.message : String(err);
    }
    if (refusal !== REPLAY_SIGNED_BY_LABEL_MAC_MISMATCH)
      throw new Error(
        `benchmark self-check failed: signed snapshot tamper refusal ${JSON.stringify(refusal)} ` +
          `(expected ${JSON.stringify(REPLAY_SIGNED_BY_LABEL_MAC_MISMATCH)})`,
      );
  }
  if (JSON.stringify(envelopes) !== before)
    throw new Error(
      "benchmark self-check failed: a rejected signed restore changed the input envelopes",
    );
  const emptyExported = exportSignedSnapshotsByLabel({}, REPLAY_SIGNED_BY_LABEL_SECRET);
  if (JSON.stringify(emptyExported) !== "{}")
    throw new Error(
      `benchmark self-check failed: empty signed snapshot export ${JSON.stringify(emptyExported)} (expected {})`,
    );
  const emptyRestored = ReplayCache.restoreSignedSnapshotsByLabel(
    {},
    REPLAY_SIGNED_BY_LABEL_SECRET,
    restoreOpts,
  );
  if (JSON.stringify(emptyRestored) !== "{}")
    throw new Error(
      `benchmark self-check failed: empty signed snapshot restore ${JSON.stringify(emptyRestored)} (expected {})`,
    );

  return measure(() => {
    const fresh = exportSignedSnapshotsByLabel(
      caches,
      REPLAY_SIGNED_BY_LABEL_SECRET,
    );
    const wire = JSON.parse(JSON.stringify(fresh)) as Record<
      string,
      ReplayCacheSignedSnapshotEnvelope
    >;
    const restored = ReplayCache.restoreSignedSnapshotsByLabel(
      wire,
      REPLAY_SIGNED_BY_LABEL_SECRET,
      restoreOpts,
    );
    assertReplaySignedSnapshotsByLabel(fresh, restored);
  }, ITERATIONS);
}

/** Fixed instant for the ReplayCache release fixture (no wall clock). */
const REPLAY_RELEASE_NOW = 1_700_000_000;
/** TTL of the ReplayCache release fixture, in seconds. */
const REPLAY_RELEASE_TTL_SEC = 3600;
/**
 * Fixed nonce batch the release benchmark rotates over — eight
 * distinct nonces, so no measured op reuses the nonce the previous
 * op just released and no single-entry cache-line artifact is timed.
 */
const REPLAY_RELEASE_NONCES = [
  "bench-release-0",
  "bench-release-1",
  "bench-release-2",
  "bench-release-3",
  "bench-release-4",
  "bench-release-5",
  "bench-release-6",
  "bench-release-7",
] as const;

/**
 * `ReplayCache.release` steady state: one measured op is the
 * check → release → has combination a gateway runs when a verified
 * request's downstream write failed and the client retries the same
 * request verbatim — record the nonce, forget exactly that nonce,
 * and probe that it is gone. Every measured pass self-checks the
 * flip: the recording `check()` must report first-seen, `release()`
 * must report `true`, and the trailing `has()` must report `false`.
 * The cache is empty again at every op boundary, so the batch
 * rotates forever without growth. Outside timing, the bench asserts
 * that releasing an unseen nonce returns `false` (a release that
 * never succeeds would time an empty path), that a release drops
 * `stats().size` by exactly one while a sibling nonce stays
 * tracked and the hit/miss counters stay untouched, that the
 * released nonce checks in as first-seen again, and that a nonce
 * exactly at its TTL boundary is expired and is not released.
 */
function benchmarkReplayCacheRelease(): number {
  const unseen = new ReplayCache({
    maxEntries: 10_000,
    ttlSec: REPLAY_RELEASE_TTL_SEC,
    now: () => REPLAY_RELEASE_NOW,
  });
  if (unseen.release("bench-release-unseen") !== false)
    throw new Error(
      "benchmark self-check failed: unseen nonce release reported success",
    );
  const unseenStats = unseen.stats();
  if (
    unseenStats.size !== 0 ||
    unseenStats.hits !== 0 ||
    unseenStats.misses !== 0 ||
    unseenStats.evictions !== 0
  )
    throw new Error(
      `benchmark self-check failed: unseen release changed stats ${JSON.stringify(unseenStats)} ` +
        `(expected all zero)`,
    );
  const siblings = new ReplayCache({
    maxEntries: 10_000,
    ttlSec: REPLAY_RELEASE_TTL_SEC,
    now: () => REPLAY_RELEASE_NOW,
  });
  if (
    siblings.check("bench-release-sibling-a") !== false ||
    siblings.check("bench-release-sibling-b") !== false
  )
    throw new Error(
      "benchmark self-check failed: sibling-fixture nonce reported as replay",
    );
  if (siblings.stats().size !== 2)
    throw new Error(
      `benchmark self-check failed: sibling-fixture size ${siblings.stats().size} (expected 2)`,
    );
  if (siblings.release("bench-release-sibling-a") !== true)
    throw new Error(
      "benchmark self-check failed: sibling release reported failure",
    );
  if (siblings.has("bench-release-sibling-a") !== false)
    throw new Error(
      "benchmark self-check failed: released sibling still tracked",
    );
  if (siblings.has("bench-release-sibling-b") !== true)
    throw new Error(
      "benchmark self-check failed: unreleased sibling lost by release",
    );
  const siblingStats = siblings.stats();
  if (
    siblingStats.size !== 1 ||
    siblingStats.hits !== 0 ||
    siblingStats.misses !== 2 ||
    siblingStats.evictions !== 0
  )
    throw new Error(
      `benchmark self-check failed: sibling stats ${JSON.stringify(siblingStats)} ` +
        `(expected { size: 1, hits: 0, misses: 2, evictions: 0 })`,
    );
  if (siblings.check("bench-release-sibling-a") !== false)
    throw new Error(
      "benchmark self-check failed: released nonce did not re-record as first-seen",
    );
  const expired = new ReplayCache({
    maxEntries: 10_000,
    ttlSec: REPLAY_RELEASE_TTL_SEC,
    now: () => REPLAY_RELEASE_NOW,
  });
  if (expired.check("bench-release-expired", REPLAY_RELEASE_NOW) !== false)
    throw new Error(
      "benchmark self-check failed: expired-fixture nonce reported as replay",
    );
  if (
    expired.release(
      "bench-release-expired",
      REPLAY_RELEASE_NOW + REPLAY_RELEASE_TTL_SEC,
    ) !== false
  )
    throw new Error(
      "benchmark self-check failed: nonce at its TTL boundary was released",
    );
  if (
    expired.has(
      "bench-release-expired",
      REPLAY_RELEASE_NOW + REPLAY_RELEASE_TTL_SEC,
    ) !== false
  )
    throw new Error(
      "benchmark self-check failed: nonce at its TTL boundary still tracked",
    );
  const cache = new ReplayCache({
    maxEntries: 10_000,
    ttlSec: REPLAY_RELEASE_TTL_SEC,
    now: () => REPLAY_RELEASE_NOW,
  });
  let idx = 0;
  const ops = measure(() => {
    const nonce = REPLAY_RELEASE_NONCES[idx % REPLAY_RELEASE_NONCES.length]!;
    idx++;
    if (cache.check(nonce) !== false)
      throw new Error(
        `benchmark self-check failed: release-fixture nonce ${nonce} reported as replay`,
      );
    if (cache.release(nonce) !== true)
      throw new Error(
        `benchmark self-check failed: release of ${nonce} reported failure`,
      );
    if (cache.has(nonce) !== false)
      throw new Error(
        `benchmark self-check failed: released nonce ${nonce} still tracked`,
      );
  }, ITERATIONS);
  const stats = cache.stats();
  const expectedMisses = WARMUP + ITERATIONS;
  if (
    stats.size !== 0 ||
    stats.hits !== 0 ||
    stats.misses !== expectedMisses ||
    stats.evictions !== 0
  )
    throw new Error(
      `benchmark self-check failed: release stats ${JSON.stringify(stats)} ` +
        `(expected { size: 0, hits: 0, misses: ${expectedMisses}, evictions: 0 })`,
    );
  return ops;
}

/** Fixed seed for the malformed corpus (same seed as test/parserFuzz). */
const MALFORMED_SEED = 20261005;
/** `created` of the malformed corpus's base signature (fixed, no wall clock). */
const MALFORMED_CREATED = 1_700_000_000;

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface MalformedCase {
  kind: string;
  sigInput: string;
  sig: string;
}

/**
 * Deterministic malformed-input corpus for the rejection path, built
 * with the same generation approach as test/parserFuzz.test.ts (fixed
 * mulberry32 seed, truncations / byte-level mutations / hand-built
 * shapes / printable soup over a valid signed request, plus malformed
 * `signature` values and missing headers). Pathological-size cases
 * (multi-KB labels, thousands of members) are deliberately excluded:
 * the fuzz test already pins their per-call latency, and they would
 * dominate a steady-state throughput number.
 */
function buildMalformedCorpus(
  validInput: string,
  validSig: string,
): MalformedCase[] {
  const rand = mulberry32(MALFORMED_SEED);
  const int = (n: number): number => Math.floor(rand() * n);
  const pick = <T,>(arr: readonly T[]): T => arr[int(arr.length)]!;
  const NASTY = '";=()\\,\' \t\n<>[]{}|~!#$%&*+^`'.split("");
  const mutate = (s: string, edits: number): string => {
    let out = s;
    for (let i = 0; i < edits; i++) {
      const op = int(3);
      if (out.length === 0) {
        out = pick(NASTY);
        continue;
      }
      const pos = int(out.length);
      if (op === 0) out = out.slice(0, pos) + pick(NASTY) + out.slice(pos);
      else if (op === 1) out = out.slice(0, pos) + out.slice(pos + 1);
      else out = out.slice(0, pos) + pick(NASTY) + out.slice(pos + 1);
    }
    return out;
  };
  // Hand-built malformed signature-input shapes (from parserFuzz).
  const SYNTH: readonly string[] = [
    "sig1=",
    'sig1=("a"',
    'sig1=("a" "b"',
    "sig1=(\"a\");created=",
    'sig1=("a");created=abc',
    'sig1=("a");created="yesterday"',
    'sig1="a";created=1',
    'sig1=(("nested"))',
    "sig1=((((",
    'sig1=("unterminated);created=1',
    'sig1=("esc\\',
    'sig1=("bad-escape-\\q");created=1',
    'sig1=("a");created=1\\',
    "=",
    ",",
    "sig1",
    "sig1=;",
    "sig1=( );",
    "sig1=();created=1",
    "sig1=() garbage",
    '"sig1"=("@method");created=1',
    'sig1 = ("@method") ; created = 1',
    'SIG1=("@method");CREATED=1',
    'sig1=("@method");;created=1',
    'sig1=("@method"),,sig2=("@path")',
    'sig1=("@method");created=1,sig2',
    'sig1=("@method");created=1,',
    ',sig1=("@method");created=1',
    'sig1=("@method");keyid=',
    'sig1=("@method");keyid=""',
    'sig1=("@method");keyid="k',
    'sig1=("@method");alg=',
    'sig1=("@method");alg="',
    'sig1=("@method");nonce="\\',
    'sig1=("@method");created=-5',
    'sig1=("@method");created=99999999999999999999999',
    'sig1=("@method");created=0x10',
    'sig1=("@method");created=1.5',
    'sig1=("@method");created=+1',
    'sig1=("@method");created= 1',
    'sig1=("@method");unknown-param',
    'sig1=("@method");=1',
    'sig1=("@method");1=2',
    'sig1=("@CREATE\\d");created=1',
    'sig1=("@method" "@path");created=1',
    'sig1=("@method",);created=1',
    'sig1=(,@method,);created=1',
    'sig1=("@method");created=1;created=2',
    'sig 1=("@method");created=1',
    'sig1 =("@method");created=1',
    'sig-1=("@method");created=1',
    '1sig=("@method");created=1',
    "sig1:=:aGk=:",
    'sig1=("@method");created=1\x00',
  ];
  const SIG_SYNTH: readonly string[] = [
    "sig1=",
    "sig1=:",
    "sig1=::",
    "sig1=:!!!:",
    "sig1=:aGk",
    "sig1=aGk=:",
    "sig1=:aGk=",
    "sig1=:aGk=::extra",
    "sig1=:====:",
    "garbage",
  ];

  const cases: MalformedCase[] = [];
  for (let i = 0; i < 100; i++)
    cases.push({
      kind: "truncation",
      sigInput: validInput.slice(0, int(validInput.length)),
      sig: validSig,
    });
  for (let i = 0; i < 200; i++)
    cases.push({
      kind: "mutation",
      sigInput: mutate(validInput, 1 + int(4)),
      sig: validSig,
    });
  for (const s of SYNTH) cases.push({ kind: "synthetic", sigInput: s, sig: validSig });
  const PRINTABLE = Array.from({ length: 95 }, (_, i) =>
    String.fromCharCode(32 + i),
  );
  const soup = (len: number): string => {
    let s = "";
    for (let i = 0; i < len; i++) s += pick(PRINTABLE);
    return s;
  };
  for (let i = 0; i < 100; i++)
    cases.push({ kind: "soup", sigInput: soup(int(401)), sig: validSig });
  for (const s of SIG_SYNTH)
    cases.push({ kind: "sig-synthetic", sigInput: validInput, sig: s });
  for (let i = 0; i < 100; i++)
    cases.push({
      kind: "sig-mutation",
      sigInput: validInput,
      sig: mutate(validSig, 1 + int(3)),
    });
  cases.push({ kind: "missing-input", sigInput: "", sig: validSig });
  cases.push({ kind: "missing-sig", sigInput: validInput, sig: "" });
  return cases;
}

/**
 * `verifyRequest` rejection-path steady state: measured calls rotate
 * over the fixed malformed corpus, so the mix of parse failures,
 * base-build failures, malformed signature fields and signature
 * mismatches matches the corpus construction on every call.
 *
 * Self-checks (construction consistency, all untimed except the
 * per-call rejection assertion inside the measured loop): the whole
 * corpus is run once before timing — every case must return
 * `{ ok: false, code }` (a throw escapes and fails the bench), the two
 * missing-header cases must carry their exact codes, every
 * sig-synthetic case must fail at the signature field
 * (MALFORMED_SIGNATURE or SIGNATURE_MISMATCH), and
 * MALFORMED_SIGNATURE_INPUT must be the single largest error-code
 * bucket (the corpus is mostly input-side breakage by construction).
 * The measured loop asserts every call rejects, and the rejection
 * count afterwards must equal warmup + timed iterations exactly.
 */
function benchmarkMalformedReject(): { ops: number; corpusSize: number } {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const base: SignedHttpRequest = signRequest(fixture, {
    keyId: "bench-key",
    alg: "ed25519",
    key: privateKey,
    created: MALFORMED_CREATED,
  });
  const corpus = buildMalformedCorpus(
    base.headers["signature-input"]!,
    base.headers["signature"]!,
  );
  const requestFor = (c: MalformedCase): SignedHttpRequest => {
    const headers = { ...base.headers };
    if (c.sigInput !== "") headers["signature-input"] = c.sigInput;
    else delete headers["signature-input"];
    if (c.sig !== "") headers["signature"] = c.sig;
    else delete headers["signature"];
    return { ...fixture, headers };
  };
  const verifyOpts = { key: publicKey, now: MALFORMED_CREATED + 60 };

  const histogram = new Map<string, number>();
  for (const c of corpus) {
    const res = verifyRequest(requestFor(c), verifyOpts);
    if (res.ok || typeof res.code !== "string" || res.code.length === 0)
      throw new Error(
        `benchmark self-check failed: ${c.kind} case was not rejected with a code: ${JSON.stringify(res)}`,
      );
    histogram.set(res.code, (histogram.get(res.code) ?? 0) + 1);
    if (c.kind === "missing-input" && res.code !== "MISSING_SIGNATURE_INPUT")
      throw new Error(
        `benchmark self-check failed: missing-input case gave ${res.code}`,
      );
    if (c.kind === "missing-sig" && res.code !== "MISSING_SIGNATURE")
      throw new Error(
        `benchmark self-check failed: missing-sig case gave ${res.code}`,
      );
    if (
      c.kind === "sig-synthetic" &&
      res.code !== "MALFORMED_SIGNATURE" &&
      res.code !== "SIGNATURE_MISMATCH"
    )
      throw new Error(
        `benchmark self-check failed: sig-synthetic case gave ${res.code}`,
      );
  }
  const malformedInputCount = histogram.get("MALFORMED_SIGNATURE_INPUT") ?? 0;
  for (const [code, count] of histogram) {
    if (code !== "MALFORMED_SIGNATURE_INPUT" && count >= malformedInputCount)
      throw new Error(
        `benchmark self-check failed: code ${code} (${count}) is not below MALFORMED_SIGNATURE_INPUT (${malformedInputCount})`,
      );
  }

  let idx = 0;
  let rejected = 0;
  const ops = measure(() => {
    const res = verifyRequest(requestFor(corpus[idx % corpus.length]!), verifyOpts);
    idx++;
    if (res.ok || typeof res.code !== "string" || res.code.length === 0)
      throw new Error(
        "benchmark self-check failed: malformed corpus case verified ok or without a code",
      );
    rejected++;
  }, ITERATIONS);
  if (rejected !== WARMUP + ITERATIONS)
    throw new Error(
      `benchmark self-check failed: ${rejected} rejections (expected ${WARMUP + ITERATIONS})`,
    );
  return { ops, corpusSize: corpus.length };
}

/**
 * Expected Content-Digest wire values for the shared fixture body
 * (`JSON.stringify({ amount: 100, currency: "USD" })`, 31 bytes),
 * pinned as literals — never derived from `contentDigest` at bench
 * time:
 * - sha-256: the OpenSSL-derived vector for these exact bytes in
 *   test/contentDigestSha256Openssl.test.ts (openssl dgst -sha256).
 * - sha-512: computed outside this library with
 *   `openssl dgst -sha512` and cross-checked with Python hashlib
 *   (both agreed byte-for-byte) on 2026-10-14.
 * The sha-512 self-check additionally pins the pre-existing golden
 * vector from test/golden.test.ts: contentDigest("hello").
 */
const DIGEST_EXPECTED: Record<ContentDigestAlg, string> = {
  "sha-512":
    "sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
  "sha-256": "sha-256=:nRIVtM4I5bjHe8zXwvZzr4LRU7HqvqIqHjxSQnK3jbE=:",
};
const DIGEST_HELLO_SHA512 =
  "sha-512=:m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==:";

/**
 * `contentDigest` steady state over the shared fixture body (31
 * bytes, printed in the bench header): the standalone RFC 9530 body
 * hash, isolated from the sign/verify paths that normally bundle it
 * with an asymmetric signature, so a reader can see what hashing a
 * body costs on its own and how sha-512 compares with sha-256 at
 * this size. Self-checks run outside timing: the fixture body must
 * reproduce the pinned wire value for the algorithm, and the
 * sha-512 path must also reproduce the golden "hello" vector.
 */
function benchmarkContentDigest(alg: ContentDigestAlg): number {
  const actual = contentDigest(fixture.body, alg);
  if (actual !== DIGEST_EXPECTED[alg])
    throw new Error(
      `benchmark self-check failed: contentDigest(fixture, ${alg}) gave ${actual} ` +
        `(expected ${DIGEST_EXPECTED[alg]})`,
    );
  if (alg === "sha-512" && contentDigest("hello") !== DIGEST_HELLO_SHA512)
    throw new Error(
      "benchmark self-check failed: contentDigest(\"hello\") sha-512 golden mismatch",
    );
  return measure(() => {
    contentDigest(fixture.body, alg);
  }, ITERATIONS);
}

/**
 * Fixed mock inbound request for the `fromNodeRequest` path — a plain
 * `IncomingRequestLike` test double, NOT a real server (this path
 * performs zero network I/O and never opens a socket; the
 * `fromNodeResponse` section below is the bench's one loopback
 * exception). Composition,
 * item by item:
 * - method POST, origin-form url "/v1/payments?event=charge.succeeded";
 * - `socket.encrypted` true, so the rebuilt absolute URL is https;
 * - seven header entries: Host with a port (mixed-case name),
 *   Content-Type, Content-Digest (the pinned sha-512 wire value of
 *   the shared fixture body — the adapter passes header values
 *   through unvalidated; it never recomputes digests),
 *   Signature-Input / Signature (pass-through strings in the shapes
 *   `verifyRequest` would later parse), one multi-value
 *   X-Forwarded-For whose first element carries padding whitespace
 *   (exercising the per-element trim + ", " join), and one
 *   `undefined` X-Debug-Skip entry (must be dropped);
 * - trailers in BOTH Node forms, mutually consistent: `rawTrailers`
 *   in wire order with a duplicated X-Dup name (must merge to
 *   "a, b"), and the parsed `trailers` object saying the same thing;
 * - body: the shared 31-byte fixture body, passed as the buffered
 *   second argument exactly as a real handler would after `end`.
 */
const NODE_FIXTURE_REQ: IncomingRequestLike = {
  method: "POST",
  url: "/v1/payments?event=charge.succeeded",
  socket: { encrypted: true },
  headers: {
    Host: "gateway.example.com:8443",
    "Content-Type": "application/json",
    "Content-Digest":
      "sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
    "Signature-Input":
      'sig1=("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="bench-key";alg="ed25519"',
    Signature: "sig1=:dGVzdA==:",
    "X-Forwarded-For": [" 203.0.113.10 ", "10.0.0.8"],
    "X-Debug-Skip": undefined,
  },
  trailers: { "x-checksum": "trailer-value", "x-dup": ["a", "b"] },
  rawTrailers: [
    "X-Checksum", "trailer-value",
    "X-Dup", "a",
    "x-dup", "b",
  ],
};

/**
 * Hand-pinned expected normalization of NODE_FIXTURE_REQ — written
 * out literally from the adapter's documented rules (absolute-URL
 * rebuild from scheme + verbatim host + origin-form path, header
 * names lowercased, multi-value values trimmed and joined with
 * ", ", `undefined` entries dropped, raw trailers merged by
 * lowercased name), never derived from `fromNodeRequest` at bench
 * time.
 */
const NODE_EXPECTED_URL =
  "https://gateway.example.com:8443/v1/payments?event=charge.succeeded";
const NODE_EXPECTED_HEADERS: Record<string, string> = {
  host: "gateway.example.com:8443",
  "content-type": "application/json",
  "content-digest":
    "sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
  "signature-input":
    'sig1=("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="bench-key";alg="ed25519"',
  signature: "sig1=:dGVzdA==:",
  "x-forwarded-for": "203.0.113.10, 10.0.0.8",
};
const NODE_EXPECTED_TRAILERS: Record<string, string> = {
  "x-checksum": "trailer-value",
  "x-dup": "a, b",
};

/** Field-by-field equality of a normalized request against the pins above. */
function assertNodeShape(
  actual: ReturnType<typeof fromNodeRequest>,
  label: string,
): void {
  const fail = (what: string): never => {
    throw new Error(`benchmark self-check failed (${label}): ${what}`);
  };
  if (actual.method !== "POST") fail(`method ${actual.method}`);
  if (actual.url !== NODE_EXPECTED_URL) fail(`url ${actual.url}`);
  if (actual.body !== fixture.body) fail("body did not pass through");
  const headerKeys = Object.keys(actual.headers);
  if (headerKeys.length !== Object.keys(NODE_EXPECTED_HEADERS).length)
    fail(`headers ${JSON.stringify(actual.headers)}`);
  for (const [name, value] of Object.entries(NODE_EXPECTED_HEADERS)) {
    if (actual.headers[name] !== value)
      fail(`header ${name} is ${actual.headers[name]} (expected ${value})`);
  }
  if ("x-debug-skip" in actual.headers) fail("undefined header not dropped");
  if ("Host" in actual.headers) fail("header name not lowercased");
  const trailers = actual.trailers;
  if (trailers === undefined)
    throw new Error(
      `benchmark self-check failed (${label}): trailers missing`,
    );
  const trailerKeys = Object.keys(trailers);
  if (trailerKeys.length !== Object.keys(NODE_EXPECTED_TRAILERS).length)
    fail(`trailers ${JSON.stringify(trailers)}`);
  for (const [name, value] of Object.entries(NODE_EXPECTED_TRAILERS)) {
    if (trailers[name] !== value)
      fail(`trailer ${name} is ${trailers[name]} (expected ${value})`);
  }
}

/**
 * `fromNodeRequest` steady state: the inbound normalization a
 * gateway runs on every received request before `verifyRequest` —
 * header folding, absolute-URL rebuild and trailer carry-over over
 * the fixed mock above. Self-checks run outside timing: the fixture
 * must normalize to the hand-pinned expectation field by field; the
 * parsed-trailers-object form (no `rawTrailers`) must produce the
 * identical result; a disagreeing parsed object must lose to
 * `rawTrailers`; and a trailer-less message must gain no `trailers`
 * field at all. The measured loop additionally pins the rebuilt URL
 * on every call.
 */
function benchmarkFromNodeRequest(): number {
  assertNodeShape(
    fromNodeRequest(NODE_FIXTURE_REQ, fixture.body),
    "raw-trailers fixture",
  );
  assertNodeShape(
    fromNodeRequest(
      { ...NODE_FIXTURE_REQ, rawTrailers: undefined },
      fixture.body,
    ),
    "trailers-object fixture",
  );
  const precedence = fromNodeRequest(
    {
      ...NODE_FIXTURE_REQ,
      trailers: { "x-checksum": "stale-object-value" },
    },
    fixture.body,
  );
  if (precedence.trailers?.["x-checksum"] !== "trailer-value")
    throw new Error(
      "benchmark self-check failed: rawTrailers did not take precedence",
    );
  const bare = fromNodeRequest(
    { ...NODE_FIXTURE_REQ, rawTrailers: undefined, trailers: undefined },
    fixture.body,
  );
  if ("trailers" in bare)
    throw new Error(
      "benchmark self-check failed: trailer-less request gained trailers",
    );
  return measure(() => {
    const r = fromNodeRequest(NODE_FIXTURE_REQ, fixture.body);
    if (r.url !== NODE_EXPECTED_URL)
      throw new Error(
        "benchmark self-check failed: fromNodeRequest rebuilt an unexpected URL",
      );
  }, ITERATIONS);
}

/**
 * Pinned shape of the `fromNodeRequest` + `verifyRequest` trailer
 * benchmark: one ed25519 key pair (generated once, outside timing),
 * one fixture signed outside timing covering `x-checksum;tr`
 * alongside `@method`/`@authority`/`@path`, and a Node-shaped
 * incoming double (mixed-case trailer name, so the measured
 * pass also pays the adapter's lowercasing) rebuilt from the
 * signed headers. The verifier's injected `now` sits 60s after
 * `created`, so no wall clock enters the measured loop. This is
 * the request-side mirror of the `fromNodeResponse` adapt+verify
 * row: the existing `fromNodeRequest` row above times only the
 * normalization, never the `;tr` verification it enables.
 */
const NODE_TRAILER_CREATED = 1_700_000_000;
const NODE_TRAILER_NOW = NODE_TRAILER_CREATED + 60;
const NODE_TRAILER_VALUE = "trailer-value";
const NODE_TRAILER_MISMATCH_CODE = "SIGNATURE_MISMATCH";
const NODE_TRAILER_DROPPED_CODE = "SIGNATURE_BASE_BUILD_FAILED";

/**
 * `fromNodeRequest` (with trailers) + `verifyRequest` steady
 * state: the inbound normalization and verification a webhook
 * receiver runs on every trailer-bound callback. One measured op
 * adapts the incoming double and verifies the `;tr`-covered
 * signature, asserting the adapted trailer value and a passing
 * verification on every pass, so a silently dropped trailer
 * cannot produce a fast-but-meaningless number. Outside timing,
 * the negative halves are pinned once: a forged trailer value
 * reports `SIGNATURE_MISMATCH`, a signature received without its
 * trailers fails closed with `SIGNATURE_BASE_BUILD_FAILED`
 * (never silently verified), and a raw-trailers form beats a
 * stale parsed-trailers object, matching the adapter's
 * precedence rule. Zero network, zero randomness in the
 * measured assertions, no wall clock (every verify instant is
 * injected).
 */
function benchmarkVerifyNodeRequestTrailer(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(
    {
      method: "POST",
      url: "https://hooks.example.com/webhook",
      headers: { "content-type": "application/json" },
      trailers: { "x-checksum": NODE_TRAILER_VALUE },
      body: "hello",
    },
    {
      keyId: "bench-tr-1",
      alg: "ed25519",
      key: privateKey,
      created: NODE_TRAILER_CREATED,
      coveredComponents: ["@method", "@authority", "@path", "x-checksum;tr"],
    },
  );
  const incoming: IncomingRequestLike = {
    method: "POST",
    url: "/webhook",
    socket: { encrypted: true },
    headers: {
      Host: "hooks.example.com",
      "Content-Type": "application/json",
      "Signature-Input": signed.headers["signature-input"] as string,
      Signature: signed.headers["signature"] as string,
    },
    // Mixed-case name exercises the adapter's lowercasing, the same
    // convention it applies to headers.
    trailers: { "X-Checksum": NODE_TRAILER_VALUE },
  };
  const assertTrailerVerify = (where: string): void => {
    const adapted = fromNodeRequest(incoming, "hello");
    if (adapted.trailers?.["x-checksum"] !== NODE_TRAILER_VALUE)
      throw new Error(
        `benchmark self-check failed: fromNodeRequest trailer normalization (${where}) gave ${JSON.stringify(adapted.trailers)}`,
      );
    const res = verifyRequest(adapted, {
      key: publicKey,
      now: NODE_TRAILER_NOW,
    });
    if (!res.ok)
      throw new Error(
        `benchmark self-check failed: ;tr trailer verification (${where}) gave ${JSON.stringify(res)}`,
      );
  };

  // Outside timing: the adapted request verifies with its trailer bound.
  assertTrailerVerify("outside timing");

  // Outside timing: a forged trailer value fails with the pinned code.
  const tampered = fromNodeRequest(
    { ...incoming, trailers: { "x-checksum": "forged-value" } },
    "hello",
  );
  const tamperedRes = verifyRequest(tampered, {
    key: publicKey,
    now: NODE_TRAILER_NOW,
  });
  if (tamperedRes.ok || tamperedRes.code !== NODE_TRAILER_MISMATCH_CODE)
    throw new Error(
      `benchmark self-check failed: forged trailer gave ${JSON.stringify(tamperedRes)}`,
    );

  // Outside timing: a ;tr signature received without its trailers
  // fails closed, never silently verifies.
  const dropped = fromNodeRequest(
    { ...incoming, trailers: undefined },
    "hello",
  );
  const droppedRes = verifyRequest(dropped, {
    key: publicKey,
    now: NODE_TRAILER_NOW,
  });
  if (droppedRes.ok || droppedRes.code !== NODE_TRAILER_DROPPED_CODE)
    throw new Error(
      `benchmark self-check failed: dropped trailer gave ${JSON.stringify(droppedRes)}`,
    );

  // Outside timing: raw trailers beat a stale parsed-trailers object.
  const raw = fromNodeRequest(
    {
      ...incoming,
      trailers: { "x-checksum": "stale-object-value" },
      rawTrailers: ["X-Checksum", NODE_TRAILER_VALUE],
    },
    "hello",
  );
  if (
    raw.trailers?.["x-checksum"] !== NODE_TRAILER_VALUE ||
    !verifyRequest(raw, { key: publicKey, now: NODE_TRAILER_NOW }).ok
  )
    throw new Error(
      "benchmark self-check failed: rawTrailers did not take precedence over the trailers object",
    );

  return measure(() => {
    assertTrailerVerify("measured pass");
  }, ITERATIONS);
}

/**
 * Loopback-signed response for the `fromNodeResponse` path — the
 * gateway-settlement shape a client verifies on every callback: a
 * real `http` server (loopback only, no external network) signs a
 * 200 response covering `@status`, the bound request's `@method`
 * (`;req`), and a settlement trailer (`;tr`), and sends the trailer
 * with `addTrailers` over a chunked response, exactly as the
 * `nodeHttpResponse` test's loopback case does. The signature is
 * created once, outside timing, when the server answers the bench's
 * single client request; the timed loop then re-measures only the
 * client-side work (`fromNodeResponse` + `verifyRequest`) over that
 * captured live response — re-measuring the network per iteration
 * would time TCP loopback, not the adapter, and a live
 * `IncomingMessage` is inert after `end`, so reusing it across
 * passes is sound (the adapter builds a fresh `RequestLike` per
 * call and never mutates the message).
 */
const RESP_CREATED = 1_700_000_000;
const RESP_NOW = RESP_CREATED + 60;
const RESP_STATUS = 200;
const RESP_BODY = JSON.stringify({ settled: true, amount: 100 });
const RESP_TRAILER_NAME = "x-settlement-id";
const RESP_TRAILER_VALUE = "stl_42";
const RESP_COVERED_COMPONENTS: string[] = [
  "@status",
  "@method;req",
  "x-settlement-id;tr",
];

/**
 * `fromNodeResponse` + `verifyRequest` steady state: the
 * response-side normalization and verification a client runs on
 * every gateway-signed settlement callback. Self-checks on every
 * measured pass pin the adapted `@status` (200), the carried-over
 * trailer, and a successful verification requiring `@status`.
 * Asserted outside timing: a response without `statusCode` fails
 * fast with the adapter's pinned message, and transplanting the
 * captured response onto a request with a different method breaks
 * the `;req` binding with a pinned `SIGNATURE_MISMATCH` (the
 * response cannot be replayed against another request).
 */
async function benchmarkFromNodeResponse(): Promise<number> {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const server = createServer((req, res) => {
    const port = (server.address() as AddressInfo).port;
    const request: RequestLike = {
      method: "GET",
      url: `http://127.0.0.1:${port}/settle`,
      headers: { host: `127.0.0.1:${port}` },
    };
    const signed = signResponse(
      {
        status: RESP_STATUS,
        headers: {},
        trailers: { [RESP_TRAILER_NAME]: RESP_TRAILER_VALUE },
        body: RESP_BODY,
      },
      {
        keyId: "gateway-key",
        alg: "ed25519",
        key: privateKey,
        created: RESP_CREATED,
        coveredComponents: RESP_COVERED_COMPONENTS,
        // The bound request is what `@method;req` resolves against;
        // it used to ride inside a signRequest message here until
        // #1283 taught signRequest to refuse `@status` coverage —
        // a response is signed with signResponse, not signRequest.
        request,
      },
    );
    res.writeHead(RESP_STATUS, {
      "content-type": "application/json",
      "signature-input": signed.headers["signature-input"] as string,
      signature: signed.headers["signature"] as string,
    });
    res.addTrailers({ [RESP_TRAILER_NAME]: RESP_TRAILER_VALUE });
    res.end(RESP_BODY);
  });
  try {
    const captured = await new Promise<{
      res: IncomingMessage;
      body: Buffer;
      request: RequestLike;
    }>((resolve, reject) => {
      server.listen(0, "127.0.0.1", () => {
        const port = (server.address() as AddressInfo).port;
        const url = `http://127.0.0.1:${port}/settle`;
        const request: RequestLike = {
          method: "GET",
          url,
          headers: { host: `127.0.0.1:${port}` },
        };
        get(url, (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c: Buffer) => chunks.push(c));
          res.on("end", () => {
            try {
              resolve({ res, body: Buffer.concat(chunks), request });
            } catch (e) {
              reject(e);
            }
          });
          res.on("error", reject);
        }).on("error", reject);
      });
      server.on("error", reject);
    });
    const { res, body, request } = captured;
    const adapted = fromNodeResponse(res, body, { request });
    if (adapted.status !== RESP_STATUS)
      throw new Error(
        `benchmark self-check failed: fromNodeResponse adapted status ${adapted.status}`,
      );
    if (adapted.trailers?.[RESP_TRAILER_NAME] !== RESP_TRAILER_VALUE)
      throw new Error(
        "benchmark self-check failed: fromNodeResponse dropped the settlement trailer",
      );
    if (adapted.request !== request)
      throw new Error(
        "benchmark self-check failed: fromNodeResponse did not attach the bound request",
      );
    let missingStatusThrew = false;
    try {
      fromNodeResponse({ headers: {} }, RESP_BODY, { request });
    } catch (e) {
      missingStatusThrew =
        e instanceof Error &&
        e.message.startsWith("fromNodeResponse: res.statusCode is missing");
    }
    if (!missingStatusThrew)
      throw new Error(
        "benchmark self-check failed: missing statusCode did not fail fast",
      );
    const transplanted = verifyRequest(
      fromNodeResponse(res, body, {
        request: { ...request, method: "POST" },
      }),
      { key: publicKey, now: RESP_NOW },
    );
    if (transplanted.ok || transplanted.code !== "SIGNATURE_MISMATCH")
      throw new Error(
        `benchmark self-check failed: transplanted response verified as ${JSON.stringify(transplanted)}`,
      );
    return measure(() => {
      const r = fromNodeResponse(res, body, { request });
      if (r.status !== RESP_STATUS)
        throw new Error(
          "benchmark self-check failed: fromNodeResponse adapted an unexpected status",
        );
      if (r.trailers?.[RESP_TRAILER_NAME] !== RESP_TRAILER_VALUE)
        throw new Error(
          "benchmark self-check failed: fromNodeResponse dropped the settlement trailer",
        );
      const result = verifyRequest(r, {
        key: publicKey,
        now: RESP_NOW,
        requiredComponents: ["@status"],
      });
      if (!result.ok)
        throw new Error(
          `benchmark self-check failed: loopback response did not verify (${result.code})`,
        );
    }, ITERATIONS);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/**
 * Loopback-signed response for the `fromFetchResponse` path — the
 * fetch-API twin of the `fromNodeResponse` row above, and the shape a
 * `fetch()` client verifies on every gateway-signed settlement
 * callback: a real `http` server (loopback only, no external network)
 * signs a 200 response covering `@status` only, and the bench fetches
 * it once with the global `fetch`, reads the body with `arrayBuffer`
 * (the adapter never touches `res.body`, so the verified bytes are
 * the exact wire bytes), and then re-measures only the client-side
 * work (`fromFetchResponse` + `verifyRequest`) over that captured
 * live `Response` — re-measuring the network per iteration would
 * time TCP loopback, not the adapter, and the adapter builds a fresh
 * `RequestLike` per call without mutating the `Response` or its
 * `Headers`, so reusing it across passes is sound. No trailers are
 * involved: a fetch `Response` carries none, so this row covers
 * `@status` only, exactly as the `nodeHttpFetchResponse` test's
 * loopback case does.
 */
const FETCH_RESP_CREATED = 1_700_000_000;
const FETCH_RESP_NOW = FETCH_RESP_CREATED + 60;
const FETCH_RESP_STATUS = 200;
const FETCH_RESP_BODY = JSON.stringify({ settled: true, amount: 100 });

/**
 * `fromFetchResponse` + `verifyRequest` steady state: the
 * response-side normalization and verification a `fetch()` client
 * runs on every gateway-signed settlement callback. Self-checks on
 * every measured pass pin the adapted `@status` (200) and a
 * successful verification requiring `@status`. Asserted outside
 * timing: a response without `status` fails fast with the adapter's
 * pinned message, and the same signed headers on a 500 response
 * break the `@status` binding with a pinned `SIGNATURE_MISMATCH`
 * (the response cannot be replayed as a different status).
 */
async function benchmarkFromFetchResponse(): Promise<number> {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const server = createServer((req, res) => {
    const signed = signResponse(
      {
        status: FETCH_RESP_STATUS,
        headers: {},
        body: FETCH_RESP_BODY,
      },
      {
        keyId: "gateway-key",
        alg: "ed25519",
        key: privateKey,
        created: FETCH_RESP_CREATED,
        coveredComponents: ["@status"],
      },
    );
    res.writeHead(FETCH_RESP_STATUS, {
      "content-type": "application/json",
      "signature-input": signed.headers["signature-input"] as string,
      signature: signed.headers["signature"] as string,
    });
    res.end(FETCH_RESP_BODY);
  });
  try {
    const captured = await new Promise<{
      res: Response;
      body: Buffer;
      request: RequestLike;
    }>((resolve, reject) => {
      server.listen(0, "127.0.0.1", async () => {
        const port = (server.address() as AddressInfo).port;
        const url = `http://127.0.0.1:${port}/settle`;
        const request: RequestLike = {
          method: "GET",
          url,
          headers: { host: `127.0.0.1:${port}` },
        };
        try {
          const res = await fetch(url);
          const body = Buffer.from(await res.arrayBuffer());
          resolve({ res, body, request });
        } catch (e) {
          reject(e);
        }
      });
      server.on("error", reject);
    });
    const { res, body, request } = captured;
    const adapted = fromFetchResponse(res, body, { request });
    if (adapted.status !== FETCH_RESP_STATUS)
      throw new Error(
        `benchmark self-check failed: fromFetchResponse adapted status ${adapted.status}`,
      );
    const first = verifyRequest(adapted, {
      key: publicKey,
      now: FETCH_RESP_NOW,
      requiredComponents: ["@status"],
    });
    if (!first.ok)
      throw new Error(
        `benchmark self-check failed: loopback fetch response did not verify (${first.code})`,
      );
    let missingStatusThrew = false;
    try {
      fromFetchResponse({ headers: new Headers() }, FETCH_RESP_BODY, {
        request,
      });
    } catch (e) {
      missingStatusThrew =
        e instanceof Error &&
        e.message.startsWith("fromFetchResponse: res.status is missing");
    }
    if (!missingStatusThrew)
      throw new Error(
        "benchmark self-check failed: missing status did not fail fast",
      );
    const tampered = verifyRequest(
      fromFetchResponse(
        // The Response object is only read for status/headers here;
        // the verified bytes are the captured Buffer passed below.
        new Response(FETCH_RESP_BODY, { status: 500, headers: res.headers }),
        body,
        { request },
      ),
      { key: publicKey, now: FETCH_RESP_NOW },
    );
    if (tampered.ok || tampered.code !== "SIGNATURE_MISMATCH")
      throw new Error(
        `benchmark self-check failed: tampered fetch response verified as ${JSON.stringify(tampered)}`,
      );
    return measure(() => {
      const r = fromFetchResponse(res, body, { request });
      if (r.status !== FETCH_RESP_STATUS)
        throw new Error(
          "benchmark self-check failed: fromFetchResponse adapted an unexpected status",
        );
      const result = verifyRequest(r, {
        key: publicKey,
        now: FETCH_RESP_NOW,
        requiredComponents: ["@status"],
      });
      if (!result.ok)
        throw new Error(
          `benchmark self-check failed: loopback fetch response did not verify (${result.code})`,
        );
    }, ITERATIONS);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/**
 * Pinned shape of the `fromFetchRequest` + `verifyRequest` bench: a
 * real fetch `Request` (as a WinterCG / edge / undici gateway hands
 * its handler) carrying a POST to the absolute payment URL with a
 * port-bearing host, a multi-value `x-forwarded-for`, and a pinned
 * sha-512 `content-digest` over the fixed charge body, signed once
 * outside timing with ed25519 covering `@method` / `@authority` /
 * `@path` / `@query` / `content-digest` / `x-forwarded-for`
 * (`created` pinned, verifier `now` injected 60s later). The
 * `content-digest` literal below was computed offline with
 * node:crypto over the pinned body — never derived from the code
 * under test at bench time — so a digest drift fails the bench
 * instead of being self-proved. The `signature-input` literal is
 * likewise fully determined by the pinned inputs (components,
 * `created`, `keyid`, `alg`); only the `signature` value varies per
 * run (fresh key), so it is pinned by shape (`sig1=:` … `:`). A real
 * `Request` carries no `host` header (undici forbids setting it)
 * and no trailers, so the pinned header set has exactly five
 * entries and the adapted request gains no `trailers` field.
 */
const FETCH_REQ_CREATED = 1_700_000_000;
const FETCH_REQ_NOW = FETCH_REQ_CREATED + 60;
const FETCH_REQ_URL =
  "https://gateway.example.com:8443/v1/payments?event=charge.succeeded";
const FETCH_REQ_BODY = JSON.stringify({
  event: "charge.succeeded",
  amount: 100,
  currency: "USD",
});
const FETCH_REQ_DIGEST =
  "sha-512=:HNVWmbXUnoqH1RMasq22LdDHsKH43vb8rLD+X/GKU8w/YY2GtQ4IQWLr3BNiLy84Pus0T1lC5owB39yQZ5H96g==:";
const FETCH_REQ_SIGNATURE_INPUT =
  'sig1=("@method" "@authority" "@path" "@query" "content-digest" "x-forwarded-for");created=1700000000;keyid="bench-fetch-req-1";alg="ed25519"';
const FETCH_REQ_XFF = "203.0.113.10, 10.0.0.8";
const FETCH_REQ_COVERED: string[] = [
  "@method",
  "@authority",
  "@path",
  "@query",
  "content-digest",
  "x-forwarded-for",
];

/** Field-by-field equality of a normalized fetch request against the pins above. */
function assertFetchReqShape(
  actual: ReturnType<typeof fromFetchRequest>,
  label: string,
): void {
  const fail = (what: string): never => {
    throw new Error(`benchmark self-check failed (${label}): ${what}`);
  };
  if (actual.method !== "POST") fail(`method ${actual.method}`);
  if (actual.url !== FETCH_REQ_URL) fail(`url ${actual.url}`);
  if (actual.body !== FETCH_REQ_BODY) fail("body did not pass through");
  if ("trailers" in actual) fail("fetch request gained trailers");
  const headerKeys = Object.keys(actual.headers);
  if (headerKeys.length !== 5)
    fail(`headers ${JSON.stringify(actual.headers)}`);
  if (actual.headers["content-type"] !== "application/json")
    fail(`header content-type is ${actual.headers["content-type"]}`);
  if (actual.headers["content-digest"] !== FETCH_REQ_DIGEST)
    fail(`header content-digest is ${actual.headers["content-digest"]}`);
  if (actual.headers["signature-input"] !== FETCH_REQ_SIGNATURE_INPUT)
    fail(
      `header signature-input is ${actual.headers["signature-input"]}`,
    );
  const signature = actual.headers["signature"];
  if (
    typeof signature !== "string" ||
    !signature.startsWith("sig1=:") ||
    !signature.endsWith(":")
  )
    fail(`header signature has an unexpected shape ${signature}`);
  if (actual.headers["x-forwarded-for"] !== FETCH_REQ_XFF)
    fail(`header x-forwarded-for is ${actual.headers["x-forwarded-for"]}`);
}

/**
 * `fromFetchRequest` + `verifyRequest` steady state: the inbound
 * normalization and verification a fetch-style gateway runs on
 * every signed payment callback — the request-side mirror of the
 * `fromFetchResponse` row, and the twin of the `fromNodeRequest`
 * adapt+verify row for the WinterCG / edge / undici shape. One
 * measured op adapts the real `Request` and verifies it, asserting
 * the hand-pinned normalization and a passing verification on every
 * pass, so a silently dropped header or a broken `@query` binding
 * cannot produce a fast-but-meaningless number. The adapter never
 * consumes the request body, so reusing the one `Request` across
 * passes is sound (the same reuse the `fromFetchResponse` row
 * applies to its captured `Response`). Outside timing, the negative
 * halves are pinned once: a one-byte body tamper breaks the covered
 * `content-digest` with `BODY_DIGEST_MISMATCH`, and an `ftp://`
 * absolute URL fails fast with the adapter's pinned scheme error
 * (cross-checked with `test/adapterScheme.test.ts`). Zero network,
 * zero randomness in the measured assertions, no wall clock (every
 * verify instant is injected).
 */
function benchmarkFromFetchRequest(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(
    {
      method: "POST",
      url: FETCH_REQ_URL,
      headers: {
        "content-type": "application/json",
        "x-forwarded-for": ["203.0.113.10", "10.0.0.8"],
      },
      body: FETCH_REQ_BODY,
    },
    {
      keyId: "bench-fetch-req-1",
      alg: "ed25519",
      key: privateKey,
      created: FETCH_REQ_CREATED,
      coveredComponents: [...FETCH_REQ_COVERED],
    },
  );
  // signRequest echoes the covered multi-value header into
  // signed.headers as the joined value — filter it out, or the wire
  // message would carry x-forwarded-for four times instead of twice
  // (the same trap test/nodeHttpFetchRequest.test.ts documents).
  const headers = new Headers();
  for (const [name, value] of Object.entries(signed.headers)) {
    if (value === undefined || name === "x-forwarded-for") continue;
    headers.set(name, value);
  }
  headers.append("x-forwarded-for", "203.0.113.10");
  headers.append("x-forwarded-for", "10.0.0.8");
  const req = new Request(FETCH_REQ_URL, {
    method: "POST",
    headers,
    body: FETCH_REQ_BODY,
  });

  const assertFetchReqVerify = (where: string): void => {
    const adapted = fromFetchRequest(req, FETCH_REQ_BODY);
    assertFetchReqShape(adapted, where);
    const res = verifyRequest(adapted, {
      key: publicKey,
      now: FETCH_REQ_NOW,
    });
    if (!res.ok)
      throw new Error(
        `benchmark self-check failed: fetch-request verification (${where}) gave ${JSON.stringify(res)}`,
      );
    if (
      JSON.stringify(res.coveredComponents) !==
      JSON.stringify(FETCH_REQ_COVERED)
    )
      throw new Error(
        `benchmark self-check failed: fetch-request covered components (${where}) gave ${JSON.stringify(res.coveredComponents)}`,
      );
  };

  // Outside timing: the adapted request verifies with its pinned shape.
  assertFetchReqVerify("outside timing");

  // Outside timing: a one-byte body tamper breaks the covered digest.
  const tampered = verifyRequest(
    fromFetchRequest(req, `${FETCH_REQ_BODY} `),
    { key: publicKey, now: FETCH_REQ_NOW },
  );
  if (tampered.ok || tampered.code !== "BODY_DIGEST_MISMATCH")
    throw new Error(
      `benchmark self-check failed: tampered fetch-request body gave ${JSON.stringify(tampered)}`,
    );

  // Outside timing: a non-HTTP scheme fails fast with the pinned error.
  let ftpThrew = false;
  try {
    fromFetchRequest(
      {
        method: "POST",
        url: "ftp://api.example.com:8443/v1/charge",
        headers: [],
      },
      FETCH_REQ_BODY,
    );
  } catch (e) {
    ftpThrew =
      e instanceof Error &&
      e.message ===
        'fromFetchRequest: req.url scheme must be "http" or "https", got "ftp"';
  }
  if (!ftpThrew)
    throw new Error(
      "benchmark self-check failed: ftp:// URL did not fail fast with the pinned scheme error",
    );

  return measure(() => {
    const r = fromFetchRequest(req, FETCH_REQ_BODY);
    assertFetchReqShape(r, "measured pass");
    const result = verifyRequest(r, {
      key: publicKey,
      now: FETCH_REQ_NOW,
    });
    if (!result.ok)
      throw new Error(
        `benchmark self-check failed: fetch-request verification (measured pass) gave ${JSON.stringify(result)}`,
      );
  }, ITERATIONS);
}

/**
 * Loopback dual-signed response for the `fromNodeResponse` x
 * `verifyAllLabels` path — the bench variant of the #737 test
 * combination, which the single-label `fromNodeResponse` row above
 * and the plain `verifyAllLabels` rows never measure together: a
 * real `http` server (loopback only, no external network) signs a
 * 200 settlement response twice, merchant first and gateway
 * appended, each label covering `@status` only, exactly as the
 * #737 loopback case does. The signatures are created once,
 * outside timing, when the server answers the bench's single
 * client request; the timed loop then re-measures only the
 * client-side work (`fromNodeResponse` + `verifyAllLabels`) over
 * that captured live response — re-measuring the network per
 * iteration would time TCP loopback, not the adapter, and a live
 * `IncomingMessage` is inert after `end`, so reusing it across
 * passes is sound (the adapter builds a fresh `RequestLike` per
 * call and never mutates the message).
 */

/** Key ids pinned for the dual-signed loopback response row. */
const DUAL_RESP_MERCHANT_KID = "merchant-key";
const DUAL_RESP_GATEWAY_KID = "gateway-key";

/**
 * `fromNodeResponse` + `verifyAllLabels` steady state: the
 * response-side normalization and dual-label verification a client
 * runs on every merchant-and-gateway-signed settlement callback.
 * One measured op adapts the captured loopback response and runs
 * `verifyAllLabels` over it, re-pinning on every pass that both
 * results are ok, in wire order, and that each returned `keyId`
 * equals its label's pinned value. Asserted outside timing: the
 * captured dual-signed response verifies both labels with those
 * keyids, and a divergent pair (merchant signed over status 200,
 * gateway signed over status 500, wire headers merged exactly as
 * the #737 test merges them) fails only the gateway label with
 * `SIGNATURE_MISMATCH` while the merchant label still verifies —
 * the per-label isolation the dual row exists to price.
 */
async function benchmarkFromNodeResponseVerifyAllLabels(): Promise<number> {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  const server = createServer((req, res) => {
    const port = (server.address() as AddressInfo).port;
    const url = `http://127.0.0.1:${port}/settle`;
    const merchantSigned = signResponse(
      { status: RESP_STATUS, headers: {}, body: RESP_BODY },
      {
        keyId: DUAL_RESP_MERCHANT_KID,
        alg: "ed25519",
        key: merchantPrivate,
        created: RESP_CREATED,
        label: "merchant",
        coveredComponents: ["@status"],
      },
    );
    // Signed with signResponse (not signRequest) since #1283: a
    // response covering `@status` is minted on the response side,
    // and the second label is appended with addResponseSignature.
    const dual = addResponseSignature(merchantSigned, {
      keyId: DUAL_RESP_GATEWAY_KID,
      alg: "ed25519",
      key: gatewayPrivate,
      created: RESP_CREATED,
      label: "gateway",
      coveredComponents: ["@status"],
    });
    res.writeHead(RESP_STATUS, {
      "content-type": "application/json",
      "signature-input": dual.headers["signature-input"] as string,
      signature: dual.headers["signature"] as string,
    });
    res.end(RESP_BODY);
  });
  try {
    const captured = await new Promise<{
      res: IncomingMessage;
      body: Buffer;
      request: RequestLike;
    }>((resolve, reject) => {
      server.listen(0, "127.0.0.1", () => {
        const port = (server.address() as AddressInfo).port;
        const url = `http://127.0.0.1:${port}/settle`;
        const request: RequestLike = {
          method: "GET",
          url,
          headers: { host: `127.0.0.1:${port}` },
        };
        get(url, (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c: Buffer) => chunks.push(c));
          res.on("end", () => {
            try {
              resolve({ res, body: Buffer.concat(chunks), request });
            } catch (e) {
              reject(e);
            }
          });
          res.on("error", reject);
        }).on("error", reject);
      });
      server.on("error", reject);
    });
    const { res, body, request } = captured;
    const assertDualOk = (where: string): void => {
      const results = verifyAllLabels(
        fromNodeResponse(res, body, { request }),
        { keys, now: RESP_NOW, requiredComponents: ["@status"] },
      );
      if (
        results.length !== 2 ||
        results[0]?.label !== "merchant" ||
        !results[0]?.ok ||
        results[0]?.keyId !== DUAL_RESP_MERCHANT_KID ||
        results[1]?.label !== "gateway" ||
        !results[1]?.ok ||
        results[1]?.keyId !== DUAL_RESP_GATEWAY_KID
      )
        throw new Error(
          `benchmark self-check failed: fromNodeResponse x verifyAllLabels (${where}) gave ${JSON.stringify(results)}`,
        );
    };
    assertDualOk("outside timing");
    const merchantOnly = signResponse(
      {
        status: RESP_STATUS,
        headers: {},
        body: RESP_BODY,
      },
      {
        keyId: DUAL_RESP_MERCHANT_KID,
        alg: "ed25519",
        key: merchantPrivate,
        created: RESP_CREATED,
        label: "merchant",
        coveredComponents: ["@status"],
      },
    );
    const gatewayDivergent = signResponse(
      {
        status: 500,
        headers: {},
        body: RESP_BODY,
      },
      {
        keyId: DUAL_RESP_GATEWAY_KID,
        alg: "ed25519",
        key: gatewayPrivate,
        created: RESP_CREATED,
        label: "gateway",
        coveredComponents: ["@status"],
      },
    );
    const divergent = fromNodeResponse(
      {
        statusCode: RESP_STATUS,
        headers: {
          "Signature-Input": `${merchantOnly.headers["signature-input"]}, ${gatewayDivergent.headers["signature-input"]}`,
          Signature: `${merchantOnly.headers["signature"]}, ${gatewayDivergent.headers["signature"]}`,
        },
      },
      RESP_BODY,
      { request },
    );
    const divergentResults = verifyAllLabels(divergent, {
      keys,
      now: RESP_NOW,
      requiredComponents: ["@status"],
    });
    if (
      divergentResults.length !== 2 ||
      divergentResults[0]?.label !== "merchant" ||
      !divergentResults[0]?.ok ||
      divergentResults[1]?.label !== "gateway" ||
      divergentResults[1]?.ok ||
      divergentResults[1]?.code !== "SIGNATURE_MISMATCH"
    )
      throw new Error(
        `benchmark self-check failed: divergent dual response gave ${JSON.stringify(divergentResults)} (expected gateway-only SIGNATURE_MISMATCH)`,
      );
    return measure(() => {
      const r = fromNodeResponse(res, body, { request });
      if (r.status !== RESP_STATUS)
        throw new Error(
          "benchmark self-check failed: fromNodeResponse adapted an unexpected status",
        );
      const results = verifyAllLabels(r, {
        keys,
        now: RESP_NOW,
        requiredComponents: ["@status"],
      });
      if (
        results.length !== 2 ||
        results[0]?.label !== "merchant" ||
        !results[0]?.ok ||
        results[0]?.keyId !== DUAL_RESP_MERCHANT_KID ||
        results[1]?.label !== "gateway" ||
        !results[1]?.ok ||
        results[1]?.keyId !== DUAL_RESP_GATEWAY_KID
      )
        throw new Error(
          `benchmark self-check failed: fromNodeResponse x verifyAllLabels (timed) gave ${JSON.stringify(results)}`,
        );
    }, ITERATIONS);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/**
 * Dual-signed request adapter + dual-label verification steady state:
 * the request-side mirror of `benchmarkFromNodeResponseVerifyAllLabels`
 * above, and the bench variant of the #747 test coverage. A real
 * loopback server receives one dual-signed POST (merchant first,
 * gateway appended, both labels covering the default components over
 * the same JSON body), buffers the body, and answers 200; the timed
 * loop then re-measures only the server-side work (`fromNodeRequest`
 * + `verifyAllLabels`) over that captured live request — re-measuring
 * the network per iteration would time TCP loopback, not the adapter,
 * and a live `IncomingMessage` is inert after `end`, so reusing it
 * across passes is sound (the adapter builds a fresh `RequestLike`
 * per call and never mutates the message). Self-checks on every
 * measured pass pin both labels ok with their pinned keyids.
 * Asserted outside timing: flipping the first base64 character of
 * the gateway label's signature fails only that label with
 * `SIGNATURE_MISMATCH` while merchant still verifies.
 */
const DUAL_REQ_CREATED = 1_700_000_000;
const DUAL_REQ_NOW = DUAL_REQ_CREATED + 60;
const DUAL_REQ_BODY = JSON.stringify({ amount: 100, currency: "USD" });
const DUAL_REQ_MERCHANT_KID = "merchant-key";
const DUAL_REQ_GATEWAY_KID = "gateway-key";

async function benchmarkFromNodeRequestVerifyAllLabels(): Promise<number> {
  const {
    publicKey: merchantPublic,
    privateKey: merchantPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: gatewayPublic, privateKey: gatewayPrivate } =
    generateEd25519KeyPair();
  const keys = { merchant: merchantPublic, gateway: gatewayPublic };
  let captured: { req: IncomingRequestLike; body: Buffer } | null = null;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      captured = {
        req: req as unknown as IncomingRequestLike,
        body: Buffer.concat(chunks),
      };
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    });
    req.on("error", () => undefined);
  });
  try {
    const { req, body } = await new Promise<{
      req: IncomingRequestLike;
      body: Buffer;
    }>((resolve, reject) => {
      server.on("error", reject);
      server.listen(0, "127.0.0.1", () => {
        const port = (server.address() as AddressInfo).port;
        const url = `http://127.0.0.1:${port}/webhook?event=push`;
        const merchantSigned = signRequest(
          {
            method: "POST",
            url,
            headers: { "content-type": "application/json" },
            body: DUAL_REQ_BODY,
          },
          {
            keyId: DUAL_REQ_MERCHANT_KID,
            alg: "ed25519",
            key: merchantPrivate,
            created: DUAL_REQ_CREATED,
            label: "merchant",
          },
        );
        const dual = addSignature(merchantSigned, {
          keyId: DUAL_REQ_GATEWAY_KID,
          alg: "ed25519",
          key: gatewayPrivate,
          created: DUAL_REQ_CREATED,
          label: "gateway",
        });
        const client = request(
          url,
          {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "signature-input": dual.headers["signature-input"] as string,
              signature: dual.headers["signature"] as string,
              "content-digest": dual.headers["content-digest"] as string,
            },
          },
          (res) => {
            res.resume();
            res.on("end", () => {
              if (captured === null)
                reject(
                  new Error(
                    "benchmark setup failed: loopback request was not captured",
                  ),
                );
              else resolve(captured);
            });
          },
        );
        client.on("error", reject);
        client.end(DUAL_REQ_BODY);
      });
    });
    const assertDualOk = (where: string): void => {
      const results = verifyAllLabels(fromNodeRequest(req, body), {
        keys,
        now: DUAL_REQ_NOW,
      });
      if (
        results.length !== 2 ||
        results[0]?.label !== "merchant" ||
        !results[0]?.ok ||
        results[0]?.keyId !== DUAL_REQ_MERCHANT_KID ||
        results[1]?.label !== "gateway" ||
        !results[1]?.ok ||
        results[1]?.keyId !== DUAL_REQ_GATEWAY_KID
      )
        throw new Error(
          `benchmark self-check failed: fromNodeRequest x verifyAllLabels (${where}) gave ${JSON.stringify(results)}`,
        );
    };
    assertDualOk("outside timing");
    const rawSignature = req.headers["signature"] as string;
    const tamperedSignature = rawSignature
      .split(", ")
      .map((entry) => {
        if (!entry.startsWith("gateway=:")) return entry;
        const inner = entry.slice("gateway".length + 2, -1);
        const flipped = (inner[0] === "A" ? "B" : "A") + inner.slice(1);
        return `gateway=:${flipped}:`;
      })
      .join(", ");
    const tamperedIncoming: IncomingRequestLike = {
      method: req.method,
      url: req.url,
      socket: { encrypted: false },
      headers: { ...req.headers, signature: tamperedSignature },
    };
    const tamperedResults = verifyAllLabels(
      fromNodeRequest(tamperedIncoming, body),
      { keys, now: DUAL_REQ_NOW },
    );
    if (
      tamperedResults.length !== 2 ||
      !tamperedResults[0]?.ok ||
      tamperedResults[1]?.ok ||
      tamperedResults[1]?.code !== "SIGNATURE_MISMATCH"
    )
      throw new Error(
        `benchmark self-check failed: tampered dual request gave ${JSON.stringify(tamperedResults)} (expected gateway-only SIGNATURE_MISMATCH)`,
      );
    return measure(() => {
      assertDualOk("timed");
    }, ITERATIONS);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/**
 * Dual-signed request adapter + dual-label trailer-bound verification
 * steady state: the bench variant of the #757 test coverage, and the
 * combination of the `benchmarkFromNodeRequestVerifyAllLabels` dual
 * row and the `benchmarkVerifyNodeRequestTrailer` trailer row. A real
 * loopback server receives one dual-signed POST (trailer label
 * first, plain label appended): the trailer label covers `@method` +
 * `x-checksum;tr`, the plain label covers `@method` only, over the
 * same body; the trailer travels as a real HTTP trailer (chunked
 * request + `addTrailers`, mixed-case name, so the measured pass
 * also pays the adapter's lowercasing and raw-trailer precedence).
 * The timed loop re-measures only the server-side work
 * (`fromNodeRequest` + `verifyAllLabels`) over that captured live
 * request — re-measuring the network per iteration would time TCP
 * loopback, not the adapter, and a live `IncomingMessage` is inert
 * after `end`, so reusing it across passes is sound (the adapter
 * builds a fresh `RequestLike` per call and never mutates the
 * message). Self-checks on every measured pass pin both labels ok
 * with their pinned keyids, the trailer label's `x-checksum;tr`
 * coverage, and the plain label NOT claiming trailer coverage.
 * Asserted outside timing: a forged trailer value fails only the
 * trailer label with `SIGNATURE_MISMATCH` while the plain label
 * still verifies, and a request received without its trailers fails
 * only the trailer label with `SIGNATURE_BASE_BUILD_FAILED` while
 * the plain label still verifies.
 */
const DUAL_TR_CREATED = 1_700_000_000;
const DUAL_TR_NOW = DUAL_TR_CREATED + 60;
const DUAL_TR_BODY = "hello";
const DUAL_TR_TRAILER_VALUE = "trailer-value";
const DUAL_TR_TRAILER_KID = "trailer-key";
const DUAL_TR_PLAIN_KID = "plain-key";

async function benchmarkFromNodeRequestVerifyAllLabelsTrailers(): Promise<number> {
  const {
    publicKey: trailerPublic,
    privateKey: trailerPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: plainPublic, privateKey: plainPrivate } =
    generateEd25519KeyPair();
  const keys = { trailer: trailerPublic, plain: plainPublic };
  let captured: { req: IncomingRequestLike; body: Buffer } | null = null;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      captured = {
        req: req as unknown as IncomingRequestLike,
        body: Buffer.concat(chunks),
      };
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    });
    req.on("error", () => undefined);
  });
  try {
    const { req, body } = await new Promise<{
      req: IncomingRequestLike;
      body: Buffer;
    }>((resolve, reject) => {
      server.on("error", reject);
      server.listen(0, "127.0.0.1", () => {
        const port = (server.address() as AddressInfo).port;
        const url = `http://127.0.0.1:${port}/webhook`;
        const trailerSigned = signRequest(
          {
            method: "POST",
            url,
            headers: { "content-type": "application/json" },
            trailers: { "x-checksum": DUAL_TR_TRAILER_VALUE },
            body: DUAL_TR_BODY,
          },
          {
            keyId: DUAL_TR_TRAILER_KID,
            alg: "ed25519",
            key: trailerPrivate,
            created: DUAL_TR_CREATED,
            label: "trailer",
            coveredComponents: ["@method", "x-checksum;tr"],
          },
        );
        const dual = addSignature(trailerSigned, {
          keyId: DUAL_TR_PLAIN_KID,
          alg: "ed25519",
          key: plainPrivate,
          created: DUAL_TR_CREATED,
          label: "plain",
          coveredComponents: ["@method"],
        });
        const client = request(
          url,
          {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "transfer-encoding": "chunked",
              "signature-input": dual.headers["signature-input"] as string,
              signature: dual.headers["signature"] as string,
              // No content-digest: the pinned covered components are
              // `@method` + `x-checksum;tr` / `@method`, so signRequest
              // emits no digest header (same wire shape as the #757
              // test, which sends only the two signature headers).
            },
          },
          (res) => {
            res.resume();
            res.on("end", () => {
              if (captured === null)
                reject(
                  new Error(
                    "benchmark setup failed: loopback request was not captured",
                  ),
                );
              else resolve(captured);
            });
          },
        );
        client.on("error", reject);
        // Chunked write, not end(body): end(body) lets Node set a
        // Content-Length, which disables trailers entirely.
        client.write(DUAL_TR_BODY);
        client.addTrailers({ "X-Checksum": DUAL_TR_TRAILER_VALUE });
        client.end();
      });
    });
    const assertDualTrailerOk = (where: string): void => {
      const adapted = fromNodeRequest(req, body);
      if (adapted.trailers?.["x-checksum"] !== DUAL_TR_TRAILER_VALUE)
        throw new Error(
          `benchmark self-check failed: fromNodeRequest trailer normalization (${where}) gave ${JSON.stringify(adapted.trailers)}`,
        );
      const results = verifyAllLabels(adapted, { keys, now: DUAL_TR_NOW });
      if (
        results.length !== 2 ||
        results[0]?.label !== "trailer" ||
        !results[0]?.ok ||
        results[0]?.keyId !== DUAL_TR_TRAILER_KID ||
        !results[0]?.coveredComponents?.includes("x-checksum;tr") ||
        results[1]?.label !== "plain" ||
        !results[1]?.ok ||
        results[1]?.keyId !== DUAL_TR_PLAIN_KID ||
        results[1]?.coveredComponents?.includes("x-checksum;tr")
      )
        throw new Error(
          `benchmark self-check failed: fromNodeRequest x verifyAllLabels x trailers (${where}) gave ${JSON.stringify(results)}`,
        );
    };
    assertDualTrailerOk("outside timing");
    const baseDouble: IncomingRequestLike = {
      method: req.method,
      url: req.url,
      socket: { encrypted: false },
      headers: req.headers,
    };
    const forgedResults = verifyAllLabels(
      fromNodeRequest(
        {
          ...baseDouble,
          trailers: { "x-checksum": "forged-value" },
        },
        body,
      ),
      { keys, now: DUAL_TR_NOW },
    );
    if (
      forgedResults.length !== 2 ||
      forgedResults[0]?.ok ||
      forgedResults[0]?.code !== "SIGNATURE_MISMATCH" ||
      !forgedResults[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: forged trailer gave ${JSON.stringify(forgedResults)} (expected trailer-only SIGNATURE_MISMATCH)`,
      );
    const droppedResults = verifyAllLabels(
      fromNodeRequest(baseDouble, body),
      { keys, now: DUAL_TR_NOW },
    );
    if (
      droppedResults.length !== 2 ||
      droppedResults[0]?.ok ||
      droppedResults[0]?.code !== "SIGNATURE_BASE_BUILD_FAILED" ||
      !droppedResults[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: dropped trailer gave ${JSON.stringify(droppedResults)} (expected trailer-only SIGNATURE_BASE_BUILD_FAILED)`,
      );
    return measure(() => {
      assertDualTrailerOk("timed");
    }, ITERATIONS);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/**
 * Dual-signed response adapter + dual-label trailer-bound verification
 * steady state: the response-side mirror of
 * `benchmarkFromNodeRequestVerifyAllLabelsTrailers` above, and the
 * bench variant of the #777 test coverage. A real loopback server
 * signs one 200 settlement response twice (trailer label first,
 * plain label appended): the trailer label covers `@status` +
 * `x-checksum;tr`, the plain label covers `@status` only, over the
 * same JSON body; the trailer travels as a real HTTP trailer
 * (`writeHead` + `addTrailers` with a mixed-case name, so the
 * measured pass also pays the adapter's lowercasing and raw-trailer
 * precedence). The timed loop re-measures only the client-side work
 * (`fromNodeResponse` + `verifyAllLabels`) over that captured live
 * response — re-measuring the network per iteration would time TCP
 * loopback, not the adapter, and a live `IncomingMessage` is inert
 * after `end`, so reusing it across passes is sound (the adapter
 * builds a fresh `RequestLike` per call and never mutates the
 * message). Self-checks on every measured pass pin both labels ok
 * with their pinned keyids, the trailer label's `x-checksum;tr`
 * coverage, and the plain label NOT claiming trailer coverage.
 * Asserted outside timing: a forged trailer value fails only the
 * trailer label with `SIGNATURE_MISMATCH` while the plain label
 * still verifies, and a response received without its trailers fails
 * only the trailer label with `SIGNATURE_BASE_BUILD_FAILED` while
 * the plain label still verifies.
 */
const DUAL_RESP_TR_CREATED = 1_700_000_000;
const DUAL_RESP_TR_NOW = DUAL_RESP_TR_CREATED + 60;
const DUAL_RESP_TR_BODY = JSON.stringify({ settled: true, amount: 100 });
const DUAL_RESP_TR_TRAILER_VALUE = "trailer-value";
const DUAL_RESP_TR_TRAILER_KID = "trailer-key";
const DUAL_RESP_TR_PLAIN_KID = "plain-key";

async function benchmarkFromNodeResponseVerifyAllLabelsTrailers(): Promise<number> {
  const {
    publicKey: trailerPublic,
    privateKey: trailerPrivate,
  } = generateEd25519KeyPair();
  const { publicKey: plainPublic, privateKey: plainPrivate } =
    generateEd25519KeyPair();
  const keys = { trailer: trailerPublic, plain: plainPublic };
  const server = createServer((req, res) => {
    const port = (server.address() as AddressInfo).port;
    const url = `http://127.0.0.1:${port}/settle`;
    // Signed with signResponse (not signRequest) since #1283: a
    // response covering `@status` is minted on the response side,
    // and the second label is appended with addResponseSignature.
    const trailerSigned = signResponse(
      {
        status: RESP_STATUS,
        headers: {},
        trailers: { "x-checksum": DUAL_RESP_TR_TRAILER_VALUE },
        body: DUAL_RESP_TR_BODY,
      },
      {
        keyId: DUAL_RESP_TR_TRAILER_KID,
        alg: "ed25519",
        key: trailerPrivate,
        created: DUAL_RESP_TR_CREATED,
        label: "trailer",
        coveredComponents: ["@status", "x-checksum;tr"],
      },
    );
    const dual = addResponseSignature(trailerSigned, {
      keyId: DUAL_RESP_TR_PLAIN_KID,
      alg: "ed25519",
      key: plainPrivate,
      created: DUAL_RESP_TR_CREATED,
      label: "plain",
      coveredComponents: ["@status"],
    });
    res.writeHead(RESP_STATUS, {
      "content-type": "application/json",
      "signature-input": dual.headers["signature-input"] as string,
      signature: dual.headers["signature"] as string,
    });
    res.addTrailers({ "X-Checksum": DUAL_RESP_TR_TRAILER_VALUE });
    res.end(DUAL_RESP_TR_BODY);
  });
  try {
    const captured = await new Promise<{
      res: IncomingMessage;
      body: Buffer;
      request: RequestLike;
    }>((resolve, reject) => {
      server.listen(0, "127.0.0.1", () => {
        const port = (server.address() as AddressInfo).port;
        const url = `http://127.0.0.1:${port}/settle`;
        const request: RequestLike = {
          method: "GET",
          url,
          headers: { host: `127.0.0.1:${port}` },
        };
        get(url, (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c: Buffer) => chunks.push(c));
          res.on("end", () => {
            try {
              resolve({ res, body: Buffer.concat(chunks), request });
            } catch (e) {
              reject(e);
            }
          });
          res.on("error", reject);
        }).on("error", reject);
      });
      server.on("error", reject);
    });
    const { res, body, request } = captured;
    const assertDualTrailerOk = (where: string): void => {
      const adapted = fromNodeResponse(res, body, { request });
      if (adapted.trailers?.["x-checksum"] !== DUAL_RESP_TR_TRAILER_VALUE)
        throw new Error(
          `benchmark self-check failed: fromNodeResponse trailer normalization (${where}) gave ${JSON.stringify(adapted.trailers)}`,
        );
      const results = verifyAllLabels(adapted, {
        keys,
        now: DUAL_RESP_TR_NOW,
        requiredComponents: ["@status"],
      });
      if (
        results.length !== 2 ||
        results[0]?.label !== "trailer" ||
        !results[0]?.ok ||
        results[0]?.keyId !== DUAL_RESP_TR_TRAILER_KID ||
        !results[0]?.coveredComponents?.includes("x-checksum;tr") ||
        results[1]?.label !== "plain" ||
        !results[1]?.ok ||
        results[1]?.keyId !== DUAL_RESP_TR_PLAIN_KID ||
        results[1]?.coveredComponents?.includes("x-checksum;tr")
      )
        throw new Error(
          `benchmark self-check failed: fromNodeResponse x verifyAllLabels x trailers (${where}) gave ${JSON.stringify(results)}`,
        );
    };
    assertDualTrailerOk("outside timing");
    const baseDouble = {
      statusCode: RESP_STATUS,
      headers: res.headers,
    };
    const forgedResults = verifyAllLabels(
      fromNodeResponse(
        {
          ...baseDouble,
          trailers: { "x-checksum": "forged-value" },
        },
        body,
        { request },
      ),
      { keys, now: DUAL_RESP_TR_NOW, requiredComponents: ["@status"] },
    );
    if (
      forgedResults.length !== 2 ||
      forgedResults[0]?.ok ||
      forgedResults[0]?.code !== "SIGNATURE_MISMATCH" ||
      !forgedResults[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: forged trailer gave ${JSON.stringify(forgedResults)} (expected trailer-only SIGNATURE_MISMATCH)`,
      );
    const droppedResults = verifyAllLabels(
      fromNodeResponse(baseDouble, body, { request }),
      { keys, now: DUAL_RESP_TR_NOW, requiredComponents: ["@status"] },
    );
    if (
      droppedResults.length !== 2 ||
      droppedResults[0]?.ok ||
      droppedResults[0]?.code !== "SIGNATURE_BASE_BUILD_FAILED" ||
      !droppedResults[1]?.ok
    )
      throw new Error(
        `benchmark self-check failed: dropped trailer gave ${JSON.stringify(droppedResults)} (expected trailer-only SIGNATURE_BASE_BUILD_FAILED)`,
      );
    return measure(() => {
      assertDualTrailerOk("timed");
    }, ITERATIONS);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/**
 * Loopback end-to-end receive path for `createVerifiedHandler` — the
 * webhook shape a receiver runs on every signed delivery: a real
 * `http` server (loopback only, no external network) wraps the
 * business handler in `createVerifiedHandler` (one ed25519 key,
 * `maxBodyBytes` default, `now` pinned to the signature's `created`
 * + 60s exactly as the `nodeHttpVerifiedHandler` test pins it), and
 * each measured op sends one pre-signed POST and awaits the full
 * 200 response. The request is signed once, outside timing — the
 * rows price the receive path, not the sender's sign cost — and
 * reusing the same signed request across passes is sound: no
 * `replayCache` is configured, so verification succeeds every time
 * and the handler answers from the verified result each time.
 */
const HANDLER_CREATED = 1_700_000_000;
const HANDLER_NOW = HANDLER_CREATED + 60;
const HANDLER_BODY = JSON.stringify({ settled: true, amount: 100 });

/** Minimal POST client for the verified-handler rows: status + raw body. */
async function postToVerifiedHandler(
  port: number,
  headers: Record<string, string | undefined>,
  body: string,
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: "127.0.0.1",
        port,
        path: "/webhook",
        method: "POST",
        headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        );
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

/**
 * Shared harness for the two `createVerifiedHandler` rows: one
 * loopback server, one ed25519 key pair, one pre-signed POST (the
 * `nodeHttpVerifiedHandler` test's wire shape). Returns the port,
 * the signed wire headers, a live count of business-handler calls,
 * and a close that drains connections first so `server.close`
 * cannot hang on a keep-alive socket.
 */
async function startCreateVerifiedHandlerServer(): Promise<{
  port: number;
  signedHeaders: Record<string, string | undefined>;
  calls: () => number;
  close: () => Promise<void>;
}> {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  let calls = 0;
  const server = createServer(
    createVerifiedHandler(
      { key: publicKey, now: HANDLER_NOW },
      (_req, res, result) => {
        calls++;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, keyId: result.keyId ?? null }));
      },
    ),
  );
  await new Promise<void>((resolve) =>
    server.listen(0, "127.0.0.1", resolve),
  );
  const port = (server.address() as AddressInfo).port;
  const signed = signRequest(
    {
      method: "POST",
      url: `http://127.0.0.1:${port}/webhook`,
      headers: { "content-type": "application/json" },
      body: HANDLER_BODY,
    },
    {
      keyId: "gateway-key",
      alg: "ed25519",
      key: privateKey,
      created: HANDLER_CREATED,
    },
  );
  return {
    port,
    signedHeaders: {
      "Content-Type": "application/json",
      "Signature-Input": signed.headers["signature-input"] as string,
      Signature: signed.headers["signature"] as string,
      "Content-Digest": signed.headers["content-digest"] as string,
    },
    calls: () => calls,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/**
 * `createVerifiedHandler` signed-delivery steady state: the whole
 * receive path — body buffering, `fromNodeRequest` adaptation,
 * ed25519 verification, and the 200 branch into the business
 * handler — priced as one HTTP round trip per op. Self-checks on
 * every measured pass pin the 200 status; asserted outside timing:
 * one probe delivery returns 200 with the pinned body and exactly
 * one handler call, and after the timed loop the handler-call
 * count equals 1 + WARMUP + ITERATIONS (every warmup and timed
 * delivery reached the business handler exactly once).
 */
async function benchmarkCreateVerifiedHandler(): Promise<number> {
  const h = await startCreateVerifiedHandlerServer();
  try {
    const probe = await postToVerifiedHandler(
      h.port,
      h.signedHeaders,
      HANDLER_BODY,
    );
    if (
      probe.status !== 200 ||
      probe.body !== JSON.stringify({ ok: true, keyId: "gateway-key" })
    )
      throw new Error(
        `benchmark self-check failed: probe delivery gave ${probe.status} ${JSON.stringify(probe.body)}`,
      );
    if (h.calls() !== 1)
      throw new Error(
        `benchmark self-check failed: probe called the handler ${h.calls()} times (expected 1)`,
      );
    const ops = await measureAsync(async () => {
      const res = await postToVerifiedHandler(
        h.port,
        h.signedHeaders,
        HANDLER_BODY,
      );
      if (res.status !== 200)
        throw new Error(
          `benchmark self-check failed: verified handler answered ${res.status} (expected 200)`,
        );
    }, ITERATIONS);
    if (h.calls() !== 1 + WARMUP + ITERATIONS)
      throw new Error(
        `benchmark self-check failed: handler called ${h.calls()} times (expected ${1 + WARMUP + ITERATIONS})`,
      );
    return ops;
  } finally {
    await h.close();
  }
}

/**
 * `createVerifiedHandler` unsigned-rejection steady state: the
 * 401 half of the receive path — the same loopback server and
 * body, but no signature headers, so the wrapper rejects before
 * the business handler runs. Self-checks on every measured pass
 * pin the 401 status; asserted outside timing: one probe delivery
 * returns 401, and the handler-call count stays 0 through the
 * probe and the whole timed loop.
 */
async function benchmarkCreateVerifiedHandlerUnsigned(): Promise<number> {
  const h = await startCreateVerifiedHandlerServer();
  try {
    const probe = await postToVerifiedHandler(
      h.port,
      { "Content-Type": "application/json" },
      HANDLER_BODY,
    );
    if (probe.status !== 401)
      throw new Error(
        `benchmark self-check failed: unsigned probe gave ${probe.status} (expected 401)`,
      );
    if (h.calls() !== 0)
      throw new Error(
        `benchmark self-check failed: unsigned probe called the handler ${h.calls()} times (expected 0)`,
      );
    const ops = await measureAsync(async () => {
      const res = await postToVerifiedHandler(
        h.port,
        { "Content-Type": "application/json" },
        HANDLER_BODY,
      );
      if (res.status !== 401)
        throw new Error(
          `benchmark self-check failed: unsigned request answered ${res.status} (expected 401)`,
        );
    }, ITERATIONS);
    if (h.calls() !== 0)
      throw new Error(
        `benchmark self-check failed: unsigned loop called the handler ${h.calls()} times (expected 0)`,
      );
    return ops;
  } finally {
    await h.close();
  }
}

/**
 * An async resolver with a real await in the path: one tick, then the
 * key. The bench rows for the async handlers use this shape (the
 * `nodeHttpVerifiedHandlerAsync` test's `tickingResolver`) so the
 * measured op pays the awaited lookup a JWKS / Vault / KMS-backed
 * gateway pays per delivery, not a synchronous return.
 */
function countingAsyncResolver(
  calls: { count: number },
  keyFor: (keyId: string) => KeyObject | undefined,
): AsyncKeyResolver {
  return async (keyId: string) => {
    calls.count++;
    await new Promise<void>((resolve) => setImmediate(resolve));
    return keyFor(keyId);
  };
}

/**
 * Shared harness for the `createVerifiedHandlerAsync` row: the same
 * loopback server and pre-signed POST shape as
 * `startCreateVerifiedHandlerServer`, except the handler is the async
 * twin, the key pair is supplied by the caller (so the caller's
 * counting resolver can close over the public key), and the key comes
 * from a caller-supplied async resolver, so the row prices the
 * awaited lookup. Returns the port, the signed wire headers, a live
 * count of business-handler calls, and a close that drains
 * connections first so `server.close` cannot hang on a keep-alive
 * socket.
 */
async function startCreateVerifiedHandlerAsyncServer(
  keyResolver: AsyncKeyResolver,
  pair: { publicKey: KeyObject; privateKey: KeyObject },
): Promise<{
  port: number;
  signedHeaders: Record<string, string | undefined>;
  calls: () => number;
  close: () => Promise<void>;
}> {
  let calls = 0;
  const server = createServer(
    createVerifiedHandlerAsync(
      { keyResolver, now: HANDLER_NOW },
      (_req, res, result) => {
        calls++;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            label: result.label ?? null,
            keyId: result.keyId ?? null,
          }),
        );
      },
    ),
  );
  await new Promise<void>((resolve) =>
    server.listen(0, "127.0.0.1", resolve),
  );
  const port = (server.address() as AddressInfo).port;
  const signed = signRequest(
    {
      method: "POST",
      url: `http://127.0.0.1:${port}/webhook`,
      headers: { "content-type": "application/json" },
      body: HANDLER_BODY,
    },
    {
      keyId: "gateway-key",
      alg: "ed25519",
      key: pair.privateKey,
      created: HANDLER_CREATED,
    },
  );
  return {
    port,
    signedHeaders: {
      "Content-Type": "application/json",
      "Signature-Input": signed.headers["signature-input"] as string,
      Signature: signed.headers["signature"] as string,
      "Content-Digest": signed.headers["content-digest"] as string,
    },
    calls: () => calls,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/**
 * `createVerifiedHandlerAsync` signed-delivery steady state (backlog
 * #1505): the async twin of `benchmarkCreateVerifiedHandler` — the
 * whole receive path with the key lookup awaited: body buffering,
 * `fromNodeRequest` adaptation, one `setImmediate` tick in the
 * counting async resolver, ed25519 verification, and the 200 branch
 * into the business handler, priced as one HTTP round trip per op.
 * Self-checks on every measured pass pin the 200 status and the
 * exact body (label `sig1`, keyid `gateway-key`); asserted outside
 * timing: one probe delivery returns 200 with that pinned body and
 * exactly one handler call and one resolver call, a throwing async
 * resolver is answered 401 `VERIFICATION_ERROR` (the exact error
 * body, no leak, business handler never called) rather than throwing,
 * and after the timed loop the handler-call count and the
 * resolver-call count both equal 1 + WARMUP + ITERATIONS (every
 * warmup and timed delivery resolved its key exactly once and
 * reached the business handler exactly once).
 */
async function benchmarkCreateVerifiedHandlerAsync(): Promise<number> {
  const pair = generateEd25519KeyPair();
  const resolverCounter = { count: 0 };
  const resolverCalls = () => resolverCounter.count;
  const h = await startCreateVerifiedHandlerAsyncServer(
    countingAsyncResolver(resolverCounter, (keyId) =>
      keyId === "gateway-key" ? pair.publicKey : undefined,
    ),
    pair,
  );
  try {
    const probe = await postToVerifiedHandler(
      h.port,
      h.signedHeaders,
      HANDLER_BODY,
    );
    if (
      probe.status !== 200 ||
      probe.body !==
        JSON.stringify({ ok: true, label: "sig1", keyId: "gateway-key" })
    )
      throw new Error(
        `benchmark self-check failed: async probe delivery gave ${probe.status} ${JSON.stringify(probe.body)}`,
      );
    if (h.calls() !== 1)
      throw new Error(
        `benchmark self-check failed: async probe called the handler ${h.calls()} times (expected 1)`,
      );
    if (resolverCalls() !== 1)
      throw new Error(
        `benchmark self-check failed: async probe called the resolver ${resolverCalls()} times (expected 1)`,
      );
    const throwing = await startCreateVerifiedHandlerAsyncServer(
      async () => {
        await new Promise<void>((resolve) => setImmediate(resolve));
        throw new Error("vault exploded: secret-token-123");
      },
      generateEd25519KeyPair(),
    );
    try {
      const rejected = await postToVerifiedHandler(
        throwing.port,
        throwing.signedHeaders,
        HANDLER_BODY,
      );
      if (
        rejected.status !== 401 ||
        rejected.body !==
          JSON.stringify({
            error: "signature verification failed",
            code: "VERIFICATION_ERROR",
          })
      )
        throw new Error(
          `benchmark self-check failed: throwing-resolver delivery gave ${rejected.status} ${JSON.stringify(rejected.body)} (expected 401 VERIFICATION_ERROR)`,
        );
      if (throwing.calls() !== 0)
        throw new Error(
          `benchmark self-check failed: throwing-resolver delivery called the handler ${throwing.calls()} times (expected 0)`,
        );
    } finally {
      await throwing.close();
    }
    const ops = await measureAsync(async () => {
      const res = await postToVerifiedHandler(
        h.port,
        h.signedHeaders,
        HANDLER_BODY,
      );
      if (
        res.status !== 200 ||
        res.body !==
          JSON.stringify({ ok: true, label: "sig1", keyId: "gateway-key" })
      )
        throw new Error(
          `benchmark self-check failed: async verified handler answered ${res.status} ${JSON.stringify(res.body)} (expected 200 sig1 gateway-key)`,
        );
    }, ITERATIONS);
    if (h.calls() !== 1 + WARMUP + ITERATIONS)
      throw new Error(
        `benchmark self-check failed: async handler called ${h.calls()} times (expected ${1 + WARMUP + ITERATIONS})`,
      );
    if (resolverCalls() !== 1 + WARMUP + ITERATIONS)
      throw new Error(
        `benchmark self-check failed: async resolver called ${resolverCalls()} times (expected ${1 + WARMUP + ITERATIONS})`,
      );
    return ops;
  } finally {
    await h.close();
  }
}

/**
 * Fixed fixture for the `verifiedFetch` end-to-end row (backlog
 * #1107): the client twin of the `createVerifiedHandler` rows — one
 * `verifiedFetch` call per measured op signs the request, fetches
 * it over loopback, and verifies the signed response, so the row
 * prices the whole client round trip a settlement caller pays
 * (request signing + TCP loopback + response verification), not
 * any one half. The gateway signs the same fixed settlement
 * response every time (`VERIFIED_FETCH_RESPONSE_BODY`, status 200,
 * covered `@status` + `content-digest`, the `signResponse`
 * default); the client signs a fixed settlement-instruction POST
 * (`VERIFIED_FETCH_REQUEST_BODY`) with its own ed25519 key. Both
 * key pairs are fresh per bench run, generated once before timing;
 * nothing measured depends on their values and no replay cache is
 * configured, so the pinned `created` / `now` (+60s) / nonce can
 * be reused across passes without a replay rejection.
 */
const VERIFIED_FETCH_CREATED = 1_700_000_000;
const VERIFIED_FETCH_NOW = VERIFIED_FETCH_CREATED + 60;
const VERIFIED_FETCH_KEY_ID = "bench-verified-fetch-1";
const VERIFIED_FETCH_CLIENT_KEY_ID = "bench-verified-fetch-client-1";
const VERIFIED_FETCH_NONCE = "bench-verified-fetch-nonce-1";
const VERIFIED_FETCH_CLIENT_NONCE = "bench-verified-fetch-client-nonce-1";
const VERIFIED_FETCH_REQUEST_BODY = JSON.stringify({
  amount: 10000,
  currency: "USD",
});
const VERIFIED_FETCH_RESPONSE_BODY = JSON.stringify({
  settled: true,
  amount: 10000,
  currency: "USD",
});
/** Tampered form of the settlement response body: one digit flipped. */
const VERIFIED_FETCH_TAMPERED_BODY = VERIFIED_FETCH_RESPONSE_BODY.replace(
  '"amount":10000',
  '"amount":10001',
);

/**
 * Pinned shape of one `verifiedFetch` round trip: the 200 status,
 * the exact settlement body, and the verification identity (label
 * `sig1`, the pinned gateway keyid / `ed25519` / nonce, the pinned
 * `created`, covered `@status content-digest`).
 */
function assertVerifiedFetchRoundTrip(
  result: Awaited<ReturnType<typeof verifiedFetch>>,
  where: string,
): void {
  const v = result.verifyResult;
  if (
    result.response.status !== 200 ||
    result.body !== VERIFIED_FETCH_RESPONSE_BODY ||
    !v.ok ||
    v.label !== "sig1" ||
    v.keyId !== VERIFIED_FETCH_KEY_ID ||
    v.alg !== "ed25519" ||
    v.nonce !== VERIFIED_FETCH_NONCE ||
    v.created !== VERIFIED_FETCH_CREATED ||
    v.coveredComponents?.join(" ") !== "@status content-digest"
  )
    throw new Error(
      `benchmark self-check failed: verifiedFetch ${where} round trip gave ` +
        `${result.response.status} ${JSON.stringify(result.body)} ${JSON.stringify(v)}`,
    );
}

/**
 * Shared harness for the `verifiedFetch` row: one loopback server
 * and one gateway ed25519 key pair. `/settled` signs the fixed
 * settlement response and sends it verbatim; `/tampered` signs the
 * same response but sends the body with one digit flipped, so the
 * `content-digest` header no longer matches the bytes on the wire.
 * The server never verifies the request itself — that direction is
 * the `createVerifiedHandler` rows' job. Returns the port, the
 * gateway public key the client verifies against, and a close that
 * drains connections first so `server.close` cannot hang on a
 * keep-alive socket.
 */
async function startVerifiedFetchServer(): Promise<{
  port: number;
  gatewayPublicKey: KeyObject;
  close: () => Promise<void>;
}> {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const server = createServer((req, res) => {
    const tampered = req.url === "/tampered";
    const signed = signResponse(
      {
        status: 200,
        headers: { "content-type": "application/json" },
        body: VERIFIED_FETCH_RESPONSE_BODY,
      },
      {
        keyId: VERIFIED_FETCH_KEY_ID,
        alg: "ed25519",
        key: privateKey,
        created: VERIFIED_FETCH_CREATED,
        nonce: VERIFIED_FETCH_NONCE,
      },
    );
    res.writeHead(200, {
      "content-type": "application/json",
      "content-digest": signed.headers["content-digest"] as string,
      "signature-input": signed.headers["signature-input"] as string,
      signature: signed.headers["signature"] as string,
    });
    res.end(
      tampered ? VERIFIED_FETCH_TAMPERED_BODY : VERIFIED_FETCH_RESPONSE_BODY,
    );
  });
  await new Promise<void>((resolve) =>
    server.listen(0, "127.0.0.1", resolve),
  );
  const port = (server.address() as AddressInfo).port;
  return {
    port,
    gatewayPublicKey: publicKey,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/**
 * `verifiedFetch` signed round-trip steady state: the whole client
 * path — request signing, the global `fetch` over loopback, body
 * buffering under the default cap, and ed25519 response
 * verification — priced as one HTTP round trip per op. Self-checks
 * on every measured pass pin the 200 status, the exact settlement
 * body, and the verification identity (see
 * {@link assertVerifiedFetchRoundTrip}); asserted outside timing:
 * one probe round trip returns the same pinned fields, and a
 * delivery whose body was flipped after signing throws a
 * `VerifyError` with the pinned `BODY_DIGEST_MISMATCH` code — the
 * row cannot be measuring a path that skips verification.
 */
async function benchmarkVerifiedFetch(): Promise<number> {
  const s = await startVerifiedFetchServer();
  try {
    const clientPair = generateEd25519KeyPair();
    const sign = {
      keyId: VERIFIED_FETCH_CLIENT_KEY_ID,
      alg: "ed25519" as const,
      key: clientPair.privateKey,
      created: VERIFIED_FETCH_CREATED,
      nonce: VERIFIED_FETCH_CLIENT_NONCE,
    };
    const verify = { key: s.gatewayPublicKey, now: VERIFIED_FETCH_NOW };
    const base = `http://127.0.0.1:${s.port}`;
    const init = {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: VERIFIED_FETCH_REQUEST_BODY,
    };
    assertVerifiedFetchRoundTrip(
      await verifiedFetch(`${base}/settled`, init, { sign, verify }),
      "probe",
    );
    let tampered: unknown;
    try {
      await verifiedFetch(`${base}/tampered`, init, { sign, verify });
    } catch (e) {
      tampered = e;
    }
    if (!isVerifyError(tampered) || tampered.code !== "BODY_DIGEST_MISMATCH")
      throw new Error(
        `benchmark self-check failed: tampered verifiedFetch delivery gave ` +
          `${tampered instanceof Error ? `${tampered.name}: ${tampered.message}` : "no throw"} ` +
          `(expected VerifyError BODY_DIGEST_MISMATCH)`,
      );
    const ops = await measureAsync(async () => {
      assertVerifiedFetchRoundTrip(
        await verifiedFetch(`${base}/settled`, init, { sign, verify }),
        "timed",
      );
    }, ITERATIONS);
    return ops;
  } finally {
    await s.close();
  }
}

/**
 * Fixed fixture for the multi-label `verifiedFetch` end-to-end row
 * (backlog #1122): the client twin of the `verifyAllResponseLabels`
 * row — the same loopback settlement response, but dual-signed
 * (merchant ed25519 via `signResponse`, gateway hmac-sha256 appended
 * via `addResponseSignature`) and verified in one `verifiedFetch`
 * call with `verify.verifyAllLabels`, so the row prices the whole
 * client round trip a settlement caller pays for a dual-signed
 * response (request signing + TCP loopback + both label
 * verifications). Labels / keyids / nonces are pinned per label;
 * `created` / `now` (+60s) and the fixed client ed25519 POST reuse
 * the single-label row's pins, so the two rows differ only in the
 * response's second signature and the one-call multi-label verify —
 * the wrapper cost of the second label is what the rows compare.
 * Both key pairs are fresh per bench run, generated once before
 * timing; nothing measured depends on their values and no replay
 * cache is configured, so the pinned nonces can be reused across
 * passes without a replay rejection.
 */
const VERIFIED_FETCH_MULTI_MERCHANT_LABEL = "merchant";
const VERIFIED_FETCH_MULTI_GATEWAY_LABEL = "gateway";
const VERIFIED_FETCH_MULTI_MERCHANT_KEY_ID =
  "bench-verified-fetch-multi-merchant-1";
const VERIFIED_FETCH_MULTI_GATEWAY_KEY_ID =
  "bench-verified-fetch-multi-gateway-1";
const VERIFIED_FETCH_MULTI_MERCHANT_NONCE =
  "bench-verified-fetch-multi-merchant-nonce-1";
const VERIFIED_FETCH_MULTI_GATEWAY_NONCE =
  "bench-verified-fetch-multi-gateway-nonce-1";
/** Gateway hmac secret for the multi-label row (33 bytes, above the `secretKey` 32-byte floor). */
const VERIFIED_FETCH_MULTI_GATEWAY_SECRET =
  "gateway-shared-secret-32-bytes-0!";

/**
 * Pinned shape of one multi-label `verifiedFetch` round trip: the
 * 200 status, the exact settlement body, the aggregate result
 * (`ok`, empty `label`, two per-label results), and each label's own
 * identity in wire order — merchant ed25519 first, gateway
 * hmac-sha256 second — each with its pinned keyid / nonce /
 * `created` and `@status content-digest` covered.
 */
function assertVerifiedFetchMultiLabelRoundTrip(
  result: Awaited<ReturnType<typeof verifiedFetch>>,
  where: string,
): void {
  const v = result.verifyResult;
  const per = result.verifyResults ?? [];
  if (
    result.response.status !== 200 ||
    result.body !== VERIFIED_FETCH_RESPONSE_BODY ||
    !v.ok ||
    v.label !== "" ||
    per.length !== 2 ||
    v.perLabelResults?.length !== 2 ||
    per[0]?.label !== VERIFIED_FETCH_MULTI_MERCHANT_LABEL ||
    per[0]?.keyId !== VERIFIED_FETCH_MULTI_MERCHANT_KEY_ID ||
    per[0]?.alg !== "ed25519" ||
    per[0]?.nonce !== VERIFIED_FETCH_MULTI_MERCHANT_NONCE ||
    per[0]?.created !== VERIFIED_FETCH_CREATED ||
    per[0]?.coveredComponents?.join(" ") !== "@status content-digest" ||
    per[1]?.label !== VERIFIED_FETCH_MULTI_GATEWAY_LABEL ||
    per[1]?.keyId !== VERIFIED_FETCH_MULTI_GATEWAY_KEY_ID ||
    per[1]?.alg !== "hmac-sha256" ||
    per[1]?.nonce !== VERIFIED_FETCH_MULTI_GATEWAY_NONCE ||
    per[1]?.created !== VERIFIED_FETCH_CREATED ||
    per[1]?.coveredComponents?.join(" ") !== "@status content-digest"
  )
    throw new Error(
      `benchmark self-check failed: verifiedFetch multi-label ${where} round trip gave ` +
        `${result.response.status} ${JSON.stringify(result.body)} ${JSON.stringify(v)} ${JSON.stringify(per)}`,
    );
}

/**
 * Shared harness for the multi-label `verifiedFetch` row: one
 * loopback server, one merchant ed25519 key pair, one gateway hmac
 * secret. `/settled` dual-signs the fixed settlement response and
 * sends it verbatim; `/tampered` signs the same response but sends
 * the body with one digit flipped, so the `content-digest` header
 * no longer matches the bytes on the wire. The server never verifies
 * the request itself — that direction is the
 * `createVerifiedHandler` rows' job. Returns the port, the merchant
 * public key and gateway secret the client verifies against, and a
 * close that drains connections first so `server.close` cannot hang
 * on a keep-alive socket.
 */
async function startVerifiedFetchMultiLabelServer(): Promise<{
  port: number;
  merchantPublicKey: KeyObject;
  gatewaySecret: KeyObject;
  close: () => Promise<void>;
}> {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const gatewaySecret = secretKey(VERIFIED_FETCH_MULTI_GATEWAY_SECRET);
  const server = createServer((req, res) => {
    const tampered = req.url === "/tampered";
    const merchantSigned = signResponse(
      {
        status: 200,
        headers: { "content-type": "application/json" },
        body: VERIFIED_FETCH_RESPONSE_BODY,
      },
      {
        keyId: VERIFIED_FETCH_MULTI_MERCHANT_KEY_ID,
        alg: "ed25519",
        key: privateKey,
        created: VERIFIED_FETCH_CREATED,
        nonce: VERIFIED_FETCH_MULTI_MERCHANT_NONCE,
        label: VERIFIED_FETCH_MULTI_MERCHANT_LABEL,
      },
    );
    const dual = addResponseSignature(merchantSigned, {
      keyId: VERIFIED_FETCH_MULTI_GATEWAY_KEY_ID,
      alg: "hmac-sha256",
      key: gatewaySecret,
      created: VERIFIED_FETCH_CREATED,
      nonce: VERIFIED_FETCH_MULTI_GATEWAY_NONCE,
      label: VERIFIED_FETCH_MULTI_GATEWAY_LABEL,
    });
    res.writeHead(200, {
      "content-type": "application/json",
      "content-digest": dual.headers["content-digest"] as string,
      "signature-input": dual.headers["signature-input"] as string,
      signature: dual.headers["signature"] as string,
    });
    res.end(
      tampered ? VERIFIED_FETCH_TAMPERED_BODY : VERIFIED_FETCH_RESPONSE_BODY,
    );
  });
  await new Promise<void>((resolve) =>
    server.listen(0, "127.0.0.1", resolve),
  );
  const port = (server.address() as AddressInfo).port;
  return {
    port,
    merchantPublicKey: publicKey,
    gatewaySecret,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/**
 * Multi-label `verifiedFetch` signed round-trip steady state: the
 * whole client path — request signing, the global `fetch` over
 * loopback, body buffering under the default cap, and dual-label
 * response verification in one `verifiedFetch` call with
 * `verify.verifyAllLabels` — priced as one HTTP round trip per op.
 * Self-checks on every measured pass pin the 200 status, the exact
 * settlement body, and both labels' verification identities (see
 * {@link assertVerifiedFetchMultiLabelRoundTrip}); asserted outside
 * timing: one probe round trip returns the same pinned fields, and
 * a delivery whose body was flipped after signing throws a
 * `VerifyError` with the pinned `BODY_DIGEST_MISMATCH` code — the
 * row cannot be measuring a path that skips verification.
 */
async function benchmarkVerifiedFetchMultiLabel(): Promise<number> {
  const s = await startVerifiedFetchMultiLabelServer();
  try {
    const clientPair = generateEd25519KeyPair();
    const sign = {
      keyId: VERIFIED_FETCH_CLIENT_KEY_ID,
      alg: "ed25519" as const,
      key: clientPair.privateKey,
      created: VERIFIED_FETCH_CREATED,
      nonce: VERIFIED_FETCH_CLIENT_NONCE,
    };
    const verify = {
      verifyAllLabels: {
        keys: {
          [VERIFIED_FETCH_MULTI_MERCHANT_LABEL]: s.merchantPublicKey,
          [VERIFIED_FETCH_MULTI_GATEWAY_LABEL]: s.gatewaySecret,
        },
        requiredLabels: [
          VERIFIED_FETCH_MULTI_MERCHANT_LABEL,
          VERIFIED_FETCH_MULTI_GATEWAY_LABEL,
        ],
        now: VERIFIED_FETCH_NOW,
      },
    };
    const base = `http://127.0.0.1:${s.port}`;
    const init = {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: VERIFIED_FETCH_REQUEST_BODY,
    };
    assertVerifiedFetchMultiLabelRoundTrip(
      await verifiedFetch(`${base}/settled`, init, { sign, verify }),
      "probe",
    );
    let tampered: unknown;
    try {
      await verifiedFetch(`${base}/tampered`, init, { sign, verify });
    } catch (e) {
      tampered = e;
    }
    if (!isVerifyError(tampered) || tampered.code !== "BODY_DIGEST_MISMATCH")
      throw new Error(
        `benchmark self-check failed: tampered verifiedFetch multi-label delivery gave ` +
          `${tampered instanceof Error ? `${tampered.name}: ${tampered.message}` : "no throw"} ` +
          `(expected VerifyError BODY_DIGEST_MISMATCH)`,
      );
    const ops = await measureAsync(async () => {
      assertVerifiedFetchMultiLabelRoundTrip(
        await verifiedFetch(`${base}/settled`, init, { sign, verify }),
        "timed",
      );
    }, ITERATIONS);
    return ops;
  } finally {
    await s.close();
  }
}

/**
 * Shared harness for the `verifiedFetch` redirect-policy row
 * (backlog #1435): two loopback servers — a different port is a
 * different origin. The main server signs the same fixed
 * settlement response as the single-label row on `/target` (via
 * `signResponse` with the pinned gateway keyid / `ed25519` /
 * nonce / `created`), answers `/old` with a same-origin 302 to
 * `/target`, and answers `/old-cross` with a 302 to the second
 * server's `/target`; the second server signs the same response
 * on its own port. Both servers count target hits, so the
 * default-policy steady state can pin that the signed request
 * never reaches a target. Each server's close drains connections
 * first so `server.close` cannot hang on a keep-alive socket.
 */
async function startVerifiedFetchRedirectServers(): Promise<{
  base: string;
  crossBase: string;
  gatewayPublicKey: KeyObject;
  targetHits: () => number;
  crossTargetHits: () => number;
  close: () => Promise<void>;
}> {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  let targetHits = 0;
  let crossTargetHits = 0;
  const sendTarget = (res: ServerResponse): void => {
    const signed = signResponse(
      {
        status: 200,
        headers: { "content-type": "application/json" },
        body: VERIFIED_FETCH_RESPONSE_BODY,
      },
      {
        keyId: VERIFIED_FETCH_KEY_ID,
        alg: "ed25519",
        key: privateKey,
        created: VERIFIED_FETCH_CREATED,
        nonce: VERIFIED_FETCH_NONCE,
      },
    );
    res.writeHead(200, {
      "content-type": "application/json",
      "content-digest": signed.headers["content-digest"] as string,
      "signature-input": signed.headers["signature-input"] as string,
      signature: signed.headers["signature"] as string,
    });
    res.end(VERIFIED_FETCH_RESPONSE_BODY);
  };
  const cross = createServer((_req, res) => {
    crossTargetHits += 1;
    sendTarget(res);
  });
  await new Promise<void>((resolve) =>
    cross.listen(0, "127.0.0.1", resolve),
  );
  const crossBase = `http://127.0.0.1:${(cross.address() as AddressInfo).port}`;
  const main = createServer((req, res) => {
    if (req.url === "/old") {
      res.writeHead(302, { location: "/target" });
      res.end();
      return;
    }
    if (req.url === "/old-cross") {
      res.writeHead(302, { location: `${crossBase}/target` });
      res.end();
      return;
    }
    if (req.url === "/target") {
      targetHits += 1;
      sendTarget(res);
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) =>
    main.listen(0, "127.0.0.1", resolve),
  );
  const base = `http://127.0.0.1:${(main.address() as AddressInfo).port}`;
  return {
    base,
    crossBase,
    gatewayPublicKey: publicKey,
    targetHits: () => targetHits,
    crossTargetHits: () => crossTargetHits,
    close: () =>
      new Promise<void>((resolve) => {
        main.closeAllConnections();
        cross.closeAllConnections();
        let pending = 2;
        const done = () => {
          pending -= 1;
          if (pending === 0) resolve();
        };
        main.close(() => done());
        cross.close(() => done());
      }),
  };
}

/**
 * `verifiedFetch` redirect-policy rejection steady state: the
 * fail-closed default a settlement caller pays when the gateway
 * answers with a redirect — one measured op signs the same
 * settlement-instruction POST as the single-label row and fetches
 * the loopback 302, re-pinning on every pass that the fetch
 * rejects with the `fetch failed` TypeError before the signed
 * request reaches the target. The target-hit count is snapshotted
 * before timing and asserted unchanged after, so the rejection is
 * priced, not the follow — and the row cannot be measuring a path
 * that silently followed (the `benchmarkVerifyRequireCreated`
 * shape: price the rejection, not the success). Asserted outside
 * timing: `"follow"` follows the same-origin 302 and verifies the
 * landing response with `finalUrl` naming the settlement endpoint;
 * a `"follow"` to the cross-origin 302 is refused before any
 * verification runs (the fetch did follow, so the second server
 * was hit once — the documented honest limit, pinned in the
 * count), while the same call with `allowCrossOriginRedirect:
 * true` verifies and reports the cross-origin `finalUrl`; and
 * `"manual"` returns the unsigned 302 itself, which fails
 * verification with `MISSING_SIGNATURE_INPUT` while the target
 * stays unfetched.
 */
async function benchmarkVerifiedFetchRedirect(): Promise<number> {
  const s = await startVerifiedFetchRedirectServers();
  try {
    const clientPair = generateEd25519KeyPair();
    const sign = {
      keyId: VERIFIED_FETCH_CLIENT_KEY_ID,
      alg: "ed25519" as const,
      key: clientPair.privateKey,
      created: VERIFIED_FETCH_CREATED,
      nonce: VERIFIED_FETCH_CLIENT_NONCE,
    };
    const verify = { key: s.gatewayPublicKey, now: VERIFIED_FETCH_NOW };
    const init = {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: VERIFIED_FETCH_REQUEST_BODY,
    };
    // Outside timing: "follow" follows the same-origin 302 and
    // verifies the landing response, with finalUrl naming it.
    const followed = await verifiedFetch(`${s.base}/old`, init, {
      sign,
      verify,
      redirect: "follow",
    });
    assertVerifiedFetchRoundTrip(followed, "followed same-origin redirect");
    if (followed.finalUrl !== `${s.base}/target`)
      throw new Error(
        `benchmark self-check failed: followed redirect finalUrl gave ${followed.finalUrl} (expected ${s.base}/target)`,
      );
    if (s.targetHits() !== 1)
      throw new Error(
        `benchmark self-check failed: same-origin target hit ${s.targetHits()} times after one follow (expected 1)`,
      );
    // Outside timing: "manual" returns the unsigned 302 itself,
    // which fails verification with MISSING_SIGNATURE_INPUT — and
    // the target is never fetched for it.
    let manual: unknown;
    try {
      await verifiedFetch(`${s.base}/old`, init, {
        sign,
        verify,
        redirect: "manual",
      });
    } catch (e) {
      manual = e;
    }
    if (!isVerifyError(manual) || manual.code !== "MISSING_SIGNATURE_INPUT")
      throw new Error(
        `benchmark self-check failed: manual redirect gave ` +
          `${manual instanceof Error ? `${manual.name}: ${manual.message}` : "no throw"} ` +
          `(expected VerifyError MISSING_SIGNATURE_INPUT)`,
      );
    if (s.targetHits() !== 1)
      throw new Error(
        `benchmark self-check failed: manual redirect hit the target ${s.targetHits()} times (expected 1, from the follow probe only)`,
      );
    // Outside timing: a "follow" to the cross-origin 302 is
    // refused before any verification runs — the fetch did follow,
    // so the second server was hit once (the documented honest
    // limit), but the stranger's response is never verified.
    let cross: unknown;
    try {
      await verifiedFetch(`${s.base}/old-cross`, init, {
        sign,
        verify,
        redirect: "follow",
      });
    } catch (e) {
      cross = e;
    }
    if (
      !(cross instanceof Error) ||
      !/verifiedFetch: cross-origin redirect to .* refused/.test(cross.message)
    )
      throw new Error(
        `benchmark self-check failed: cross-origin redirect gave ` +
          `${cross instanceof Error ? `${cross.name}: ${cross.message}` : "no throw"} ` +
          `(expected cross-origin refusal)`,
      );
    if (s.crossTargetHits() !== 1)
      throw new Error(
        `benchmark self-check failed: refused cross-origin redirect hit the second server ${s.crossTargetHits()} times (expected 1)`,
      );
    // Outside timing: the same cross-origin follow with the
    // explicit opt-in verifies and reports the landing URL.
    const crossAllowed = await verifiedFetch(`${s.base}/old-cross`, init, {
      sign,
      verify,
      redirect: "follow",
      allowCrossOriginRedirect: true,
    });
    assertVerifiedFetchRoundTrip(
      crossAllowed,
      "followed cross-origin redirect",
    );
    if (crossAllowed.finalUrl !== `${s.crossBase}/target`)
      throw new Error(
        `benchmark self-check failed: allowed cross-origin redirect finalUrl gave ${crossAllowed.finalUrl} (expected ${s.crossBase}/target)`,
      );
    if (s.crossTargetHits() !== 2)
      throw new Error(
        `benchmark self-check failed: allowed cross-origin redirect hit the second server ${s.crossTargetHits()} times (expected 2)`,
      );
    // The measured steady state: the default policy rejects the
    // 302 before the signed request reaches the target.
    const assertRejected = async (where: string): Promise<void> => {
      let rejected: unknown;
      try {
        await verifiedFetch(`${s.base}/old`, init, { sign, verify });
      } catch (e) {
        rejected = e;
      }
      if (
        !(rejected instanceof TypeError) ||
        !/fetch failed/.test(rejected.message)
      )
        throw new Error(
          `benchmark self-check failed: default-policy verifiedFetch (${where}) gave ` +
            `${rejected instanceof Error ? `${rejected.name}: ${rejected.message}` : "no throw"} ` +
            `(expected TypeError "fetch failed")`,
        );
    };
    await assertRejected("outside timing");
    const targetHitsBefore = s.targetHits();
    const ops = await measureAsync(async () => {
      await assertRejected("measured pass");
    }, ITERATIONS);
    if (s.targetHits() !== targetHitsBefore)
      throw new Error(
        `benchmark self-check failed: default-policy redirect reached the target ${s.targetHits() - targetHitsBefore} times during timing (expected 0)`,
      );
    return ops;
  } finally {
    await s.close();
  }
}

/**
 * Pinned deadline for the `verifiedFetch` timeout row (backlog
 * #1542): 10ms — small enough that the standard 3,200 passes (200
 * warmup + 3000 timed) stay bounded (~32s for the row), large enough
 * to sit well above Node's ~1ms timer granularity, so the deadline
 * fires reliably even on a loaded host. The demo (#1507) pins 50ms
 * as its tiny deadline; the bench uses a smaller one deliberately,
 * because at 50ms the same 3,200 passes would cost ~160s of wall
 * clock for a row whose number is the deadline floor, not CPU. The
 * generous deadline for the outside-timing success half mirrors the
 * demo's 5000ms.
 */
const VERIFIED_FETCH_TIMEOUT_MS = 10;
const VERIFIED_FETCH_TIMEOUT_GENEROUS_MS = 5000;
/** Illegal `timeoutMs` values the timeout row probes (the demo's #1507 set, in probe order). */
const VERIFIED_FETCH_TIMEOUT_ILLEGAL_VALUES: ReadonlyArray<number> = [
  0, -1, 1.5,
];
/** Hand-pinned configuration errors for the illegal `timeoutMs` probes, in the same order. */
const VERIFIED_FETCH_TIMEOUT_ILLEGAL_ERRORS: ReadonlyArray<string> = [
  "verifiedFetch: timeoutMs must be a positive integer number of milliseconds, got 0",
  "verifiedFetch: timeoutMs must be a positive integer number of milliseconds, got -1",
  "verifiedFetch: timeoutMs must be a positive integer number of milliseconds, got 1.5",
];

/**
 * `verifiedFetch` timeout steady state: the fail-closed cost a
 * settlement caller pays when the gateway peer hangs — one measured
 * op signs the same settlement-instruction POST as the single-label
 * row and calls `verifiedFetch` against the loopback settlement
 * endpoint with a hanging `fetchImpl` (it waits on its signal and
 * rejects with the signal's reason, what a real fetch does on
 * abort, and never resolves on its own) under the small pinned
 * `timeoutMs`, re-pinning on every pass that the call rejects with
 * exactly `verifiedFetch: request timed out after 10ms` (never a
 * `VerifyError` — a timeout is not a verification failure) and that
 * the abort reached the fetch through the merged signal. The number
 * is the deadline floor: each pass pays the request signing plus
 * the ~10ms wait, so the row prices the hung-peer bound, not CPU.
 * Asserted outside timing — the demo's (#1507) two halves: a
 * generous deadline lets the same signed settlement round trip over
 * the real loopback server verify normally (the timer is cleared
 * once the fetch settles), and each illegal `timeoutMs` throws its
 * hand-pinned configuration error before any fetch is attempted
 * (the counting fetch is called zero times).
 */
async function benchmarkVerifiedFetchTimeout(): Promise<number> {
  const s = await startVerifiedFetchServer();
  try {
    const clientPair = generateEd25519KeyPair();
    const sign = {
      keyId: VERIFIED_FETCH_CLIENT_KEY_ID,
      alg: "ed25519" as const,
      key: clientPair.privateKey,
      created: VERIFIED_FETCH_CREATED,
      nonce: VERIFIED_FETCH_CLIENT_NONCE,
    };
    const verify = { key: s.gatewayPublicKey, now: VERIFIED_FETCH_NOW };
    const base = `http://127.0.0.1:${s.port}`;
    const init = {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: VERIFIED_FETCH_REQUEST_BODY,
    };
    // Outside timing, half 1 (success): a generous deadline lets
    // the same signed settlement round trip verify normally.
    assertVerifiedFetchRoundTrip(
      await verifiedFetch(`${base}/settled`, init, {
        sign,
        verify,
        timeoutMs: VERIFIED_FETCH_TIMEOUT_GENEROUS_MS,
      }),
      "generous deadline",
    );
    // Outside timing, half 2 (config error): illegal deadlines
    // throw before any fetch is attempted.
    let illegalFetchCalls = 0;
    const countingFetchImpl: VerifiedFetchFn = async () => {
      illegalFetchCalls += 1;
      throw new Error(
        "unreachable: illegal timeoutMs must throw before any fetch",
      );
    };
    const illegalErrors: string[] = [];
    for (const bad of VERIFIED_FETCH_TIMEOUT_ILLEGAL_VALUES) {
      try {
        await verifiedFetch(`${base}/settled`, init, {
          sign,
          verify,
          fetchImpl: countingFetchImpl,
          timeoutMs: bad,
        });
        illegalErrors.push("no error (unexpected)");
      } catch (e) {
        illegalErrors.push(e instanceof Error ? e.message : String(e));
      }
    }
    if (
      illegalErrors.length !==
        VERIFIED_FETCH_TIMEOUT_ILLEGAL_ERRORS.length ||
      illegalErrors.some(
        (message, i) =>
          message !== VERIFIED_FETCH_TIMEOUT_ILLEGAL_ERRORS[i],
      )
    )
      throw new Error(
        `benchmark self-check failed: illegal timeoutMs gave ` +
          `${JSON.stringify(illegalErrors)} (expected ${JSON.stringify(VERIFIED_FETCH_TIMEOUT_ILLEGAL_ERRORS)})`,
      );
    if (illegalFetchCalls !== 0)
      throw new Error(
        `benchmark self-check failed: illegal timeoutMs called the fetch ${illegalFetchCalls} times (expected 0)`,
      );
    // The measured steady state: a hung peer under the small pinned
    // deadline. The URL names the loopback settlement endpoint, but
    // the injected implementation never issues the request — the
    // peer hangs by construction, so only the deadline can end it.
    // The two flags are plain booleans on purpose: the fetchImpl
    // writes them from its own closure, and a captured `AbortSignal`
    // variable read back here would narrow against its reset
    // assignment (the closure write is invisible to the checker).
    let fetchSawSignal = false;
    let fetchSawAbort = false;
    const hangingFetchImpl: VerifiedFetchFn = async (_url, fetchInit) => {
      fetchSawSignal = fetchInit.signal !== undefined;
      await new Promise<never>((_resolve, reject) => {
        fetchInit.signal?.addEventListener(
          "abort",
          () => {
            fetchSawAbort = true;
            reject(fetchInit.signal?.reason ?? new Error("aborted"));
          },
          { once: true },
        );
      });
      throw new Error("unreachable");
    };
    const assertTimedOut = async (where: string): Promise<void> => {
      fetchSawSignal = false;
      fetchSawAbort = false;
      let rejected: unknown;
      try {
        await verifiedFetch(`${base}/settled`, init, {
          sign,
          verify,
          fetchImpl: hangingFetchImpl,
          timeoutMs: VERIFIED_FETCH_TIMEOUT_MS,
        });
      } catch (e) {
        rejected = e;
      }
      if (
        !(rejected instanceof Error) ||
        rejected.message !==
          `verifiedFetch: request timed out after ${VERIFIED_FETCH_TIMEOUT_MS}ms` ||
        isVerifyError(rejected)
      )
        throw new Error(
          `benchmark self-check failed: hung verifiedFetch (${where}) gave ` +
            `${rejected instanceof Error ? `${rejected.name}: ${rejected.message}` : "no throw"} ` +
            `(expected Error "verifiedFetch: request timed out after ${VERIFIED_FETCH_TIMEOUT_MS}ms")`,
        );
      if (!fetchSawSignal || !fetchSawAbort)
        throw new Error(
          `benchmark self-check failed: hung verifiedFetch (${where}) did not deliver the abort to the fetch ` +
            `(signal ${!fetchSawSignal ? "missing" : "not aborted"})`,
        );
    };
    await assertTimedOut("outside timing");
    const ops = await measureAsync(async () => {
      await assertTimedOut("measured pass");
    }, ITERATIONS);
    return ops;
  } finally {
    await s.close();
  }
}

/**
 * Pinned cap for the `verifiedFetch` maxBodyBytes row (backlog
 * #1563): 64 bytes — the demo's (#1561) cap, small enough that the
 * three pinned settlement bodies straddle it: the healthy body fits
 * under it, the at-cap body lands exactly on it, the oversized body
 * passes it. The cap is a bench-only pin, not a library default
 * (the default is 1 MiB).
 */
const VERIFIED_FETCH_MAX_BODY_CAP = 64;
/** Healthy settlement body (44 bytes) for the maxBodyBytes row. */
const VERIFIED_FETCH_MAX_BODY_HEALTHY_BODY =
  '{"settlementId":"bench1","status":"settled"}';
/** Settlement body exactly at the cap (64 bytes): the healthy body with a 10-digit note padded in. */
const VERIFIED_FETCH_MAX_BODY_AT_CAP_BODY =
  '{"settlementId":"bench1","status":"settled","note":"1234567890"}';
/** Oversized settlement body (86 bytes): the healthy body with a 32-digit note. */
const VERIFIED_FETCH_MAX_BODY_OVERSIZED_BODY =
  '{"settlementId":"bench1","status":"settled","note":"12345678901234567890123456789012"}';
/** Nonce the maxBodyBytes row's gateway signatures carry. */
const VERIFIED_FETCH_MAX_BODY_NONCE =
  "bench-verified-fetch-max-body-nonce-1";
/**
 * Hand-pinned rejection for the maxBodyBytes row's oversized body:
 * the exact message `verifiedFetch` throws when the streamed body
 * passes the cap — rejected before verification, not truncated.
 */
const VERIFIED_FETCH_MAX_BODY_ERROR =
  "verifiedFetch: response body exceeds maxBodyBytes (64 bytes); the body is rejected before verification, not truncated";
/** Illegal `maxBodyBytes` values the row probes (the demo's #1561 set, in probe order). */
const VERIFIED_FETCH_MAX_BODY_ILLEGAL_VALUES: ReadonlyArray<number> = [
  0, -1, 1.5,
];
/** Hand-pinned configuration errors for the illegal `maxBodyBytes` probes, in the same order. */
const VERIFIED_FETCH_MAX_BODY_ILLEGAL_ERRORS: ReadonlyArray<string> = [
  "verifiedFetch: maxBodyBytes must be a positive integer number of bytes, got 0",
  "verifiedFetch: maxBodyBytes must be a positive integer number of bytes, got -1",
  "verifiedFetch: maxBodyBytes must be a positive integer number of bytes, got 1.5",
];

/**
 * Shared harness for the `verifiedFetch` maxBodyBytes row: one
 * loopback server and one gateway ed25519 key pair. Three routes
 * sign and send settlement bodies of pinned sizes —
 * `/maxbody-healthy` (44 bytes, under the cap), `/maxbody-at-cap`
 * (64 bytes, exactly at it), `/maxbody-oversized` (86 bytes, past
 * it) — each with its own `content-digest`, so the at-cap body
 * verifies and the oversized body is a correctly signed body the
 * cap rejects before verification (the rejection is purely the cap,
 * never a bad signature). Any other path answers 404 unsigned. The
 * server never verifies the request itself — that direction is the
 * `createVerifiedHandler` rows' job. Returns the port, the gateway
 * public key the client verifies against, and a close that drains
 * connections first so `server.close` cannot hang on a keep-alive
 * socket.
 */
async function startVerifiedFetchMaxBodyBytesServer(): Promise<{
  port: number;
  gatewayPublicKey: KeyObject;
  close: () => Promise<void>;
}> {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const server = createServer((req, res) => {
    const body =
      req.url === "/maxbody-at-cap"
        ? VERIFIED_FETCH_MAX_BODY_AT_CAP_BODY
        : req.url === "/maxbody-oversized"
          ? VERIFIED_FETCH_MAX_BODY_OVERSIZED_BODY
          : req.url === "/maxbody-healthy"
            ? VERIFIED_FETCH_MAX_BODY_HEALTHY_BODY
            : undefined;
    if (body === undefined) {
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("not found");
      return;
    }
    const signed = signResponse(
      {
        status: 200,
        headers: { "content-type": "application/json" },
        body,
      },
      {
        keyId: VERIFIED_FETCH_KEY_ID,
        alg: "ed25519",
        key: privateKey,
        created: VERIFIED_FETCH_CREATED,
        nonce: VERIFIED_FETCH_MAX_BODY_NONCE,
      },
    );
    res.writeHead(200, {
      "content-type": "application/json",
      "content-digest": signed.headers["content-digest"] as string,
      "signature-input": signed.headers["signature-input"] as string,
      signature: signed.headers["signature"] as string,
    });
    res.end(body);
  });
  await new Promise<void>((resolve) =>
    server.listen(0, "127.0.0.1", resolve),
  );
  const port = (server.address() as AddressInfo).port;
  return {
    port,
    gatewayPublicKey: publicKey,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/**
 * Pinned shape of one `verifiedFetch` maxBodyBytes round trip: the
 * 200 status, the exact expected settlement body, and the
 * verification identity (label `sig1`, the pinned gateway keyid /
 * `ed25519` / nonce, the pinned `created`, covered `@status
 * content-digest`).
 */
function assertVerifiedFetchMaxBodyRoundTrip(
  result: Awaited<ReturnType<typeof verifiedFetch>>,
  expectedBody: string,
  where: string,
): void {
  const v = result.verifyResult;
  if (
    result.response.status !== 200 ||
    result.body !== expectedBody ||
    !v.ok ||
    v.label !== "sig1" ||
    v.keyId !== VERIFIED_FETCH_KEY_ID ||
    v.alg !== "ed25519" ||
    v.nonce !== VERIFIED_FETCH_MAX_BODY_NONCE ||
    v.created !== VERIFIED_FETCH_CREATED ||
    v.coveredComponents?.join(" ") !== "@status content-digest"
  )
    throw new Error(
      `benchmark self-check failed: verifiedFetch maxBodyBytes ${where} round trip gave ` +
        `${result.response.status} ${JSON.stringify(result.body)} ${JSON.stringify(v)}`,
    );
}

/**
 * `verifiedFetch` maxBodyBytes steady state (backlog #1563): the
 * fail-closed cost a settlement caller pays when the gateway peer
 * answers with a body past the cap — one measured op signs the same
 * settlement-instruction POST as the single-label row and calls
 * `verifiedFetch` twice against the loopback settlement endpoint
 * through a counting `fetchImpl` that wraps the real loopback fetch
 * and spies on the response stream's `cancel`: first the oversized
 * body (86 bytes over the pinned 64-byte cap), re-pinning on every
 * pass that the call rejects with exactly `verifiedFetch: response
 * body exceeds maxBodyBytes (64 bytes); the body is rejected before
 * verification, not truncated` (never a `VerifyError` — a cap
 * rejection is not a verification failure) and that the reader was
 * cancelled exactly once, after more than the cap but no more than
 * the whole body had been forwarded; then the at-cap body (64
 * bytes), re-pinning on every pass that it verifies and returns the
 * original bytes — the `>`/`>=` boundary, so a cap that quietly
 * became `>=` would turn the row red. The number prices the
 * flood-defense hot path (streaming accumulation to the cap plus one
 * verified round trip), not CPU. Asserted outside timing — the
 * demo's (#1561) halves: the healthy body verifies under the cap,
 * the same two bodies delivered with no stream (the `arrayBuffer()`
 * fallback double, replaying the gateway's own signed headers
 * fetched live from the loopback server) reject / verify the same
 * way, and each illegal `maxBodyBytes` throws its hand-pinned
 * configuration error before any fetch is attempted (the counting
 * fetch is called zero times).
 */
async function benchmarkVerifiedFetchMaxBodyBytes(): Promise<number> {
  if (
    Buffer.byteLength(VERIFIED_FETCH_MAX_BODY_HEALTHY_BODY) >=
      VERIFIED_FETCH_MAX_BODY_CAP ||
    Buffer.byteLength(VERIFIED_FETCH_MAX_BODY_AT_CAP_BODY) !==
      VERIFIED_FETCH_MAX_BODY_CAP ||
    Buffer.byteLength(VERIFIED_FETCH_MAX_BODY_OVERSIZED_BODY) <=
      VERIFIED_FETCH_MAX_BODY_CAP
  )
    throw new Error(
      `benchmark self-check failed: maxBodyBytes fixtures are ` +
        `${Buffer.byteLength(VERIFIED_FETCH_MAX_BODY_HEALTHY_BODY)}/` +
        `${Buffer.byteLength(VERIFIED_FETCH_MAX_BODY_AT_CAP_BODY)}/` +
        `${Buffer.byteLength(VERIFIED_FETCH_MAX_BODY_OVERSIZED_BODY)} bytes ` +
        `(expected under / exactly / over the ${VERIFIED_FETCH_MAX_BODY_CAP}-byte cap)`,
    );
  const s = await startVerifiedFetchMaxBodyBytesServer();
  try {
    const clientPair = generateEd25519KeyPair();
    const sign = {
      keyId: VERIFIED_FETCH_CLIENT_KEY_ID,
      alg: "ed25519" as const,
      key: clientPair.privateKey,
      created: VERIFIED_FETCH_CREATED,
      nonce: VERIFIED_FETCH_CLIENT_NONCE,
    };
    const verify = { key: s.gatewayPublicKey, now: VERIFIED_FETCH_NOW };
    const base = `http://127.0.0.1:${s.port}`;
    const init = {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: VERIFIED_FETCH_REQUEST_BODY,
    };
    // Counting fetch: wraps the real loopback fetch and spies on the
    // response stream's cancel, so the row can pin that the reader
    // is cancelled at the cap (and never cancelled for a body that
    // fits). The wrapper only forwards what the client reads — the
    // stream pulls on demand — so the forwarded count at cancel time
    // is exactly what the client had accumulated when it stopped.
    let fetchCalls = 0;
    const cancelSpy = { cancels: 0, forwardedAtCancel: [] as number[] };
    const countingFetchImpl: VerifiedFetchFn = async (url, fetchInit) => {
      fetchCalls += 1;
      const res = await loopbackFetchImpl(url, fetchInit);
      if (res.body === null || res.body === undefined) return res;
      const reader = res.body.getReader();
      let forwarded = 0;
      const wrapped = new ReadableStream<Uint8Array<ArrayBuffer>>({
        async pull(controller) {
          const { done, value } = await reader.read();
          if (done) {
            controller.close();
            return;
          }
          if (value === undefined) return;
          forwarded += value.length;
          // Narrowing cast: Node's fetch delivers ArrayBuffer-backed
          // chunks, and the wrapper stream is pinned to that type so
          // it satisfies `Response["body"]`.
          controller.enqueue(value as Uint8Array<ArrayBuffer>);
        },
        async cancel(reason) {
          cancelSpy.cancels += 1;
          cancelSpy.forwardedAtCancel.push(forwarded);
          await reader.cancel(reason);
        },
      });
      return {
        status: res.status,
        headers: res.headers,
        body: wrapped,
        arrayBuffer: () => res.arrayBuffer(),
        ...(res.url !== undefined ? { url: res.url } : {}),
      };
    };
    const capped = {
      sign,
      verify,
      fetchImpl: countingFetchImpl,
      maxBodyBytes: VERIFIED_FETCH_MAX_BODY_CAP,
    };
    const assertMaxBodyPass = async (where: string): Promise<void> => {
      const cancelsBefore = cancelSpy.cancels;
      let rejected: unknown;
      try {
        await verifiedFetch(`${base}/maxbody-oversized`, init, capped);
      } catch (e) {
        rejected = e;
      }
      if (
        !(rejected instanceof Error) ||
        rejected.message !== VERIFIED_FETCH_MAX_BODY_ERROR ||
        isVerifyError(rejected)
      )
        throw new Error(
          `benchmark self-check failed: oversized verifiedFetch (${where}) gave ` +
            `${rejected instanceof Error ? `${rejected.name}: ${rejected.message}` : "no throw"} ` +
            `(expected Error ${JSON.stringify(VERIFIED_FETCH_MAX_BODY_ERROR)})`,
        );
      if (cancelSpy.cancels !== cancelsBefore + 1)
        throw new Error(
          `benchmark self-check failed: oversized verifiedFetch (${where}) cancelled the reader ` +
            `${cancelSpy.cancels - cancelsBefore} times (expected 1)`,
        );
      const forwarded =
        cancelSpy.forwardedAtCancel[cancelSpy.forwardedAtCancel.length - 1];
      if (
        forwarded === undefined ||
        forwarded <= VERIFIED_FETCH_MAX_BODY_CAP ||
        forwarded >
          Buffer.byteLength(VERIFIED_FETCH_MAX_BODY_OVERSIZED_BODY)
      )
        throw new Error(
          `benchmark self-check failed: oversized verifiedFetch (${where}) cancelled the reader after forwarding ` +
            `${String(forwarded)} bytes (expected more than ${VERIFIED_FETCH_MAX_BODY_CAP} and at most ` +
            `${Buffer.byteLength(VERIFIED_FETCH_MAX_BODY_OVERSIZED_BODY)})`,
        );
      assertVerifiedFetchMaxBodyRoundTrip(
        await verifiedFetch(`${base}/maxbody-at-cap`, init, capped),
        VERIFIED_FETCH_MAX_BODY_AT_CAP_BODY,
        `${where} at-cap`,
      );
    };
    // Outside timing, half 1 (the measured pair, once, as a probe).
    await assertMaxBodyPass("probe");
    // Outside timing, half 2 (healthy): the under-cap body verifies
    // and returns the original bytes, with no reader cancel.
    const cancelsBeforeHealthy = cancelSpy.cancels;
    assertVerifiedFetchMaxBodyRoundTrip(
      await verifiedFetch(`${base}/maxbody-healthy`, init, capped),
      VERIFIED_FETCH_MAX_BODY_HEALTHY_BODY,
      "probe healthy",
    );
    if (cancelSpy.cancels !== cancelsBeforeHealthy)
      throw new Error(
        `benchmark self-check failed: healthy verifiedFetch cancelled the reader ` +
          `${cancelSpy.cancels - cancelsBeforeHealthy} times (expected 0)`,
      );
    // Outside timing, half 3 (arrayBuffer fallback): the same two
    // bodies delivered with no stream — a double that replays the
    // gateway's own signed headers (fetched live from the loopback
    // server) and serves the bytes through `arrayBuffer()` only.
    // The oversized body rejects with the same pinned message
    // before verification; the at-cap body verifies and returns the
    // original bytes.
    const arrayBufferFetchImpl = (
      bodyText: string,
    ): VerifiedFetchFn => async (url, fetchInit) => {
      const real = await loopbackFetchImpl(url, fetchInit);
      await real.body?.cancel();
      const buf = Buffer.from(bodyText, "utf8");
      return {
        status: real.status,
        headers: real.headers,
        body: null,
        arrayBuffer: async () =>
          buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
        ...(real.url !== undefined ? { url: real.url } : {}),
      };
    };
    let arrayBufferRejected: unknown;
    try {
      await verifiedFetch(`${base}/maxbody-oversized`, init, {
        sign,
        verify,
        fetchImpl: arrayBufferFetchImpl(
          VERIFIED_FETCH_MAX_BODY_OVERSIZED_BODY,
        ),
        maxBodyBytes: VERIFIED_FETCH_MAX_BODY_CAP,
      });
    } catch (e) {
      arrayBufferRejected = e;
    }
    if (
      !(arrayBufferRejected instanceof Error) ||
      arrayBufferRejected.message !== VERIFIED_FETCH_MAX_BODY_ERROR ||
      isVerifyError(arrayBufferRejected)
    )
      throw new Error(
        `benchmark self-check failed: oversized verifiedFetch (arrayBuffer fallback) gave ` +
          `${arrayBufferRejected instanceof Error ? `${arrayBufferRejected.name}: ${arrayBufferRejected.message}` : "no throw"} ` +
          `(expected Error ${JSON.stringify(VERIFIED_FETCH_MAX_BODY_ERROR)})`,
      );
    assertVerifiedFetchMaxBodyRoundTrip(
      await verifiedFetch(`${base}/maxbody-at-cap`, init, {
        sign,
        verify,
        fetchImpl: arrayBufferFetchImpl(
          VERIFIED_FETCH_MAX_BODY_AT_CAP_BODY,
        ),
        maxBodyBytes: VERIFIED_FETCH_MAX_BODY_CAP,
      }),
      VERIFIED_FETCH_MAX_BODY_AT_CAP_BODY,
      "arrayBuffer fallback at-cap",
    );
    // Outside timing, half 4 (config error): illegal caps throw
    // before any fetch is attempted.
    let illegalFetchCalls = 0;
    const illegalCountingFetchImpl: VerifiedFetchFn = async () => {
      illegalFetchCalls += 1;
      throw new Error(
        "unreachable: illegal maxBodyBytes must throw before any fetch",
      );
    };
    const illegalErrors: string[] = [];
    for (const bad of VERIFIED_FETCH_MAX_BODY_ILLEGAL_VALUES) {
      try {
        await verifiedFetch(`${base}/maxbody-at-cap`, init, {
          sign,
          verify,
          fetchImpl: illegalCountingFetchImpl,
          maxBodyBytes: bad,
        });
        illegalErrors.push("no error (unexpected)");
      } catch (e) {
        illegalErrors.push(e instanceof Error ? e.message : String(e));
      }
    }
    if (
      illegalErrors.length !==
        VERIFIED_FETCH_MAX_BODY_ILLEGAL_ERRORS.length ||
      illegalErrors.some(
        (message, i) =>
          message !== VERIFIED_FETCH_MAX_BODY_ILLEGAL_ERRORS[i],
      )
    )
      throw new Error(
        `benchmark self-check failed: illegal maxBodyBytes gave ` +
          `${JSON.stringify(illegalErrors)} (expected ${JSON.stringify(VERIFIED_FETCH_MAX_BODY_ILLEGAL_ERRORS)})`,
      );
    if (illegalFetchCalls !== 0)
      throw new Error(
        `benchmark self-check failed: illegal maxBodyBytes called the fetch ${illegalFetchCalls} times (expected 0)`,
      );
    // The measured steady state: one oversized rejection (streaming
    // path, reader cancelled at the cap) plus one at-cap verified
    // round trip per op.
    const ops = await measureAsync(async () => {
      await assertMaxBodyPass("measured pass");
    }, ITERATIONS);
    if (fetchCalls !== 3 + 2 * (WARMUP + ITERATIONS))
      throw new Error(
        `benchmark self-check failed: maxBodyBytes row made ${fetchCalls} fetches ` +
          `(expected ${3 + 2 * (WARMUP + ITERATIONS)})`,
      );
    if (cancelSpy.cancels !== 1 + WARMUP + ITERATIONS)
      throw new Error(
        `benchmark self-check failed: maxBodyBytes row cancelled the reader ${cancelSpy.cancels} times ` +
          `(expected ${1 + WARMUP + ITERATIONS})`,
      );
    return ops;
  } finally {
    await s.close();
  }
}

/**
 * The global `fetch` as a `VerifiedFetchFn`: the library's own
 * default transport shape — a `Buffer` body is copied into a plain
 * `Uint8Array` because the global fetch's `BodyInit` does not accept
 * a `Buffer` directly under this project's `ArrayBuffer` generics
 * (see `verifiedFetch`'s default branch). The async `verifiedFetch`
 * row injects it explicitly so the measured call does not depend on
 * the ambient global.
 */
const loopbackFetchImpl: VerifiedFetchFn = async (url, init) => {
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
};

/**
 * `verifiedFetch` async-keyResolver steady state (backlog #1506): the
 * async twin of `benchmarkVerifiedFetch` — the same loopback
 * settlement round trip (the client signs the fixed POST, the
 * gateway signs the fixed 200 settlement response), except the
 * response key comes from a counting async resolver (one
 * `setImmediate` tick, the JWKS / Vault / KMS hop a gateway client
 * pays per settlement call) through `verify.verifyAsync`, so the row
 * prices the whole client round trip with the awaited lookup:
 * request signing + TCP loopback + `verifyResponseAsync` (the dry
 * run, then the live verify). The `fetchImpl` is the global `fetch`,
 * injected explicitly so the row does not depend on the ambient
 * global. Both key pairs are fresh per bench run, generated once
 * before timing; nothing measured depends on their values and no
 * replay cache is configured, so the pinned `created` / `now`
 * (+60s) / nonce can be reused across passes without a replay
 * rejection. The dry run never calls the resolver (it verifies a
 * synthetic unsigned response), so the resolver-call count is
 * exactly one per `verifiedFetch` call.
 */
async function benchmarkVerifiedFetchAsync(): Promise<number> {
  const s = await startVerifiedFetchServer();
  try {
    const clientPair = generateEd25519KeyPair();
    const sign = {
      keyId: VERIFIED_FETCH_CLIENT_KEY_ID,
      alg: "ed25519" as const,
      key: clientPair.privateKey,
      created: VERIFIED_FETCH_CREATED,
      nonce: VERIFIED_FETCH_CLIENT_NONCE,
    };
    const resolverCounter = { count: 0 };
    const resolverCalls = () => resolverCounter.count;
    const verify = {
      verifyAsync: {
        keyResolver: countingAsyncResolver(resolverCounter, (keyId) =>
          keyId === VERIFIED_FETCH_KEY_ID ? s.gatewayPublicKey : undefined,
        ),
        now: VERIFIED_FETCH_NOW,
      },
    };
    const base = `http://127.0.0.1:${s.port}`;
    const init = {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: VERIFIED_FETCH_REQUEST_BODY,
    };
    const opts = { sign, verify, fetchImpl: loopbackFetchImpl };
    assertVerifiedFetchRoundTrip(
      await verifiedFetch(`${base}/settled`, init, opts),
      "probe",
    );
    if (resolverCalls() !== 1)
      throw new Error(
        `benchmark self-check failed: async probe called the resolver ${resolverCalls()} times (expected 1)`,
      );
    let tampered: unknown;
    try {
      await verifiedFetch(`${base}/tampered`, init, opts);
    } catch (e) {
      tampered = e;
    }
    if (!isVerifyError(tampered) || tampered.code !== "BODY_DIGEST_MISMATCH")
      throw new Error(
        `benchmark self-check failed: tampered async verifiedFetch delivery gave ` +
          `${tampered instanceof Error ? `${tampered.name}: ${tampered.message}` : "no throw"} ` +
          `(expected VerifyError BODY_DIGEST_MISMATCH)`,
      );
    if (resolverCalls() !== 2)
      throw new Error(
        `benchmark self-check failed: tampered async delivery called the resolver ${resolverCalls()} times (expected 2)`,
      );
    const throwingCounter = { count: 0 };
    let rejected: unknown;
    try {
      await verifiedFetch(`${base}/settled`, init, {
        sign,
        verify: {
          verifyAsync: {
            keyResolver: async () => {
              throwingCounter.count++;
              await new Promise<void>((resolve) => setImmediate(resolve));
              throw new Error("vault exploded: secret-token-123");
            },
            now: VERIFIED_FETCH_NOW,
          },
        },
        fetchImpl: loopbackFetchImpl,
      });
    } catch (e) {
      rejected = e;
    }
    if (
      !isVerifyError(rejected) ||
      rejected.code !== "VERIFICATION_ERROR" ||
      rejected.reason !== "key resolver threw an error" ||
      rejected.message.includes("secret-token-123")
    )
      throw new Error(
        `benchmark self-check failed: throwing-resolver async verifiedFetch delivery gave ` +
          `${rejected instanceof Error ? `${rejected.name}: ${rejected.message}` : "no throw"} ` +
          `(expected VerifyError VERIFICATION_ERROR "key resolver threw an error", no leak)`,
      );
    if (throwingCounter.count !== 1)
      throw new Error(
        `benchmark self-check failed: throwing async resolver was called ${throwingCounter.count} times (expected 1)`,
      );
    const ops = await measureAsync(async () => {
      assertVerifiedFetchRoundTrip(
        await verifiedFetch(`${base}/settled`, init, opts),
        "timed",
      );
    }, ITERATIONS);
    if (resolverCalls() !== 2 + WARMUP + ITERATIONS)
      throw new Error(
        `benchmark self-check failed: async resolver called ${resolverCalls()} times (expected ${2 + WARMUP + ITERATIONS})`,
      );
    return ops;
  } finally {
    await s.close();
  }
}

/**
 * Fixed fixture for the `createVerifiedFetchHandler` end-to-end row
 * (backlog #1150): the fetch twin of the `createVerifiedHandler`
 * rows — no TCP server, no loopback: the handler is called
 * in-process with a standard fetch `Request`, so the row prices the
 * receive path an edge / WinterCG webhook receiver runs (body
 * buffering under the default cap, `fromFetchRequest` adaptation,
 * ed25519 verification, the 200 branch into the business handler,
 * and the `signResponses` response signing the demo #1144 shows).
 * The request is signed once, outside timing — the row prices the
 * receive path, not the sender's sign cost — and reusing the same
 * signed request across passes is sound: no `replayCache` is
 * configured, so verification succeeds every time. Each measured
 * pass builds a fresh `Request` from the same signed wire headers
 * and body (a `Request` body stream is consumed by the first call,
 * so the object cannot be reused). The client signs the
 * settlement-instruction POST with its own ed25519 key; the server
 * signs the settlement response with its own ed25519 key under
 * `signResponses` (one label, `sig1`, the default covered
 * `@status` + `content-digest`). Both key pairs are fresh per bench
 * run, generated once before timing; nothing measured depends on
 * their values.
 */
const FETCH_HANDLER_CREATED = 1_700_000_000;
const FETCH_HANDLER_NOW = FETCH_HANDLER_CREATED + 60;
const FETCH_HANDLER_URL = "http://127.0.0.1/webhook";
const FETCH_HANDLER_CLIENT_KEY_ID = "bench-fetch-handler-client-1";
const FETCH_HANDLER_SERVER_KEY_ID = "bench-fetch-handler-server-1";
const FETCH_HANDLER_CLIENT_NONCE = "bench-fetch-handler-client-nonce-1";
const FETCH_HANDLER_SERVER_NONCE = "bench-fetch-handler-server-nonce-1";
const FETCH_HANDLER_REQUEST_BODY = JSON.stringify({
  amount: 10000,
  currency: "USD",
});
/** Pinned 200 body: the business handler echoes the verified keyid. */
const FETCH_HANDLER_RESPONSE_BODY = JSON.stringify({
  ok: true,
  keyId: FETCH_HANDLER_CLIENT_KEY_ID,
});

/** Pinned shape of one fetch-handler round trip: the 200 status, the exact settlement body, and the response signature headers present. */
function assertFetchHandlerRoundTrip(
  res: Response,
  body: string,
  where: string,
): void {
  if (
    res.status !== 200 ||
    body !== FETCH_HANDLER_RESPONSE_BODY ||
    res.headers.get("signature-input") === null ||
    res.headers.get("signature") === null
  )
    throw new Error(
      `benchmark self-check failed: createVerifiedFetchHandler ${where} round trip gave ` +
        `${res.status} ${JSON.stringify(body)} ` +
        `signature-input=${res.headers.get("signature-input") ?? "missing"} ` +
        `signature=${res.headers.get("signature") === null ? "missing" : "present"}`,
    );
}

/**
 * Shared harness for the `createVerifiedFetchHandler` row: one
 * handler, one client ed25519 key pair signing the request, one
 * server ed25519 key pair signing the response. Returns the
 * handler, the signed wire headers, the same headers with one
 * base64 character of the signature flipped (the demo's flip, so
 * the value stays well-formed and the failure is the cryptographic
 * check), a live count of business-handler calls, and the server
 * public key the probe verifies the response signature against.
 */
function buildFetchHandlerFixture(): {
  handler: (req: Request) => Promise<Response>;
  signedHeaders: Record<string, string>;
  tamperedHeaders: Record<string, string>;
  calls: () => number;
  serverPublicKey: KeyObject;
} {
  const clientPair = generateEd25519KeyPair();
  const serverPair = generateEd25519KeyPair();
  let calls = 0;
  const handler = createVerifiedFetchHandler(
    { key: clientPair.publicKey, now: FETCH_HANDLER_NOW },
    (_req, result) => {
      calls += 1;
      return new Response(
        JSON.stringify({ ok: true, keyId: result.keyId ?? null }),
        {
          status: 200,
          headers: { "content-type": "application/json" },
        },
      );
    },
    {
      signResponses: [
        {
          key: serverPair.privateKey,
          alg: "ed25519",
          keyId: FETCH_HANDLER_SERVER_KEY_ID,
          created: FETCH_HANDLER_CREATED,
          nonce: FETCH_HANDLER_SERVER_NONCE,
        },
      ],
    },
  );
  const signed = signRequest(
    {
      method: "POST",
      url: FETCH_HANDLER_URL,
      headers: { "content-type": "application/json" },
      body: FETCH_HANDLER_REQUEST_BODY,
    },
    {
      keyId: FETCH_HANDLER_CLIENT_KEY_ID,
      alg: "ed25519",
      key: clientPair.privateKey,
      created: FETCH_HANDLER_CREATED,
      nonce: FETCH_HANDLER_CLIENT_NONCE,
    },
  );
  const signedHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    "Signature-Input": signed.headers["signature-input"] as string,
    Signature: signed.headers["signature"] as string,
    "Content-Digest": signed.headers["content-digest"] as string,
  };
  const tamperedSignature = (
    signed.headers["signature"] as string
  ).replace(/=:([A-Za-z0-9+/])/, (_match, c: string) =>
    `=:${c === "A" ? "B" : "A"}`,
  );
  return {
    handler,
    signedHeaders,
    tamperedHeaders: { ...signedHeaders, Signature: tamperedSignature },
    calls: () => calls,
    serverPublicKey: serverPair.publicKey,
  };
}

/**
 * `createVerifiedFetchHandler` signed-delivery steady state: the
 * whole in-process receive path — a fresh `Request` per op from the
 * pre-signed wire headers, body buffering, `fromFetchRequest`
 * adaptation, ed25519 verification, the 200 branch into the
 * business handler, and the `signResponses` response signing —
 * priced as one handler call per op, with no TCP and no loopback.
 * Self-checks on every measured pass pin the 200 status, the exact
 * settlement body, and the response signature headers present;
 * asserted outside timing: one probe round trip returns the same
 * pinned fields and its response signature verifies in-process
 * (`verifyResponse`: label `sig1`, the pinned server keyid /
 * `ed25519` / nonce / `created`, covered `@status content-digest`),
 * a tampered-signature request is answered 401 with the pinned
 * `SIGNATURE_MISMATCH` code and never reaches the business
 * handler, and after the timed loop the handler-call count equals
 * 1 + WARMUP + ITERATIONS (every warmup and timed delivery
 * reached the business handler exactly once).
 */
async function benchmarkCreateVerifiedFetchHandler(): Promise<number> {
  const f = buildFetchHandlerFixture();
  const toFetchRequest = (
    headers: Record<string, string>,
    body: string,
  ): Request =>
    new Request(FETCH_HANDLER_URL, {
      method: "POST",
      headers,
      body,
    });
  const probe = await f.handler(
    toFetchRequest(f.signedHeaders, FETCH_HANDLER_REQUEST_BODY),
  );
  const probeBody = await probe.text();
  assertFetchHandlerRoundTrip(probe, probeBody, "probe");
  if (f.calls() !== 1)
    throw new Error(
      `benchmark self-check failed: probe called the handler ${f.calls()} times (expected 1)`,
    );
  const probeHeaders: Record<string, string> = {};
  probe.headers.forEach((value, name) => {
    probeHeaders[name] = value;
  });
  const probeResponseLike: HttpResponseLike = {
    status: probe.status,
    headers: probeHeaders,
    body: probeBody,
  };
  const verified = verifyResponse(probeResponseLike, {
    key: f.serverPublicKey,
    now: FETCH_HANDLER_NOW,
  });
  if (
    !verified.ok ||
    verified.label !== "sig1" ||
    verified.keyId !== FETCH_HANDLER_SERVER_KEY_ID ||
    verified.alg !== "ed25519" ||
    verified.nonce !== FETCH_HANDLER_SERVER_NONCE ||
    verified.created !== FETCH_HANDLER_CREATED ||
    verified.coveredComponents?.join(" ") !== "@status content-digest"
  )
    throw new Error(
      `benchmark self-check failed: probe response signature gave ${JSON.stringify(verified)} ` +
        `(expected ok sig1 ${FETCH_HANDLER_SERVER_KEY_ID} ed25519 ${FETCH_HANDLER_SERVER_NONCE} ${FETCH_HANDLER_CREATED} @status content-digest)`,
    );
  const tampered = await f.handler(
    toFetchRequest(f.tamperedHeaders, FETCH_HANDLER_REQUEST_BODY),
  );
  const tamperedBody = await tampered.text();
  let tamperedCode = "";
  try {
    const parsed = JSON.parse(tamperedBody) as { code?: unknown };
    tamperedCode = typeof parsed.code === "string" ? parsed.code : "";
  } catch {
    tamperedCode = "";
  }
  if (tampered.status !== 401 || tamperedCode !== "SIGNATURE_MISMATCH")
    throw new Error(
      `benchmark self-check failed: tampered probe gave ${tampered.status} ${JSON.stringify(tamperedBody)} (expected 401 SIGNATURE_MISMATCH)`,
    );
  if (f.calls() !== 1)
    throw new Error(
      `benchmark self-check failed: tampered probe called the handler ${f.calls()} times (expected 1)`,
    );
  const ops = await measureAsync(async () => {
    const res = await f.handler(
      toFetchRequest(f.signedHeaders, FETCH_HANDLER_REQUEST_BODY),
    );
    assertFetchHandlerRoundTrip(res, await res.text(), "timed");
  }, ITERATIONS);
  if (f.calls() !== 1 + WARMUP + ITERATIONS)
    throw new Error(
      `benchmark self-check failed: handler called ${f.calls()} times (expected ${1 + WARMUP + ITERATIONS})`,
    );
  return ops;
}

/** Pinned 200 body for the async fetch-handler row: the business handler echoes the verified label and keyid. */
const FETCH_HANDLER_ASYNC_RESPONSE_BODY = JSON.stringify({
  ok: true,
  label: "sig1",
  keyId: FETCH_HANDLER_CLIENT_KEY_ID,
});

/** Pinned shape of one async fetch-handler round trip: the 200 status, the exact settlement body, and the response signature headers present. */
function assertFetchHandlerAsyncRoundTrip(
  res: Response,
  body: string,
  where: string,
): void {
  if (
    res.status !== 200 ||
    body !== FETCH_HANDLER_ASYNC_RESPONSE_BODY ||
    res.headers.get("signature-input") === null ||
    res.headers.get("signature") === null
  )
    throw new Error(
      `benchmark self-check failed: createVerifiedFetchHandlerAsync ${where} round trip gave ` +
        `${res.status} ${JSON.stringify(body)} ` +
        `signature-input=${res.headers.get("signature-input") ?? "missing"} ` +
        `signature=${res.headers.get("signature") === null ? "missing" : "present"}`,
    );
}

/**
 * Shared harness for the `createVerifiedFetchHandlerAsync` row: the
 * async twin of `buildFetchHandlerFixture` — the client key pair is
 * supplied by the caller (so the caller's counting resolver can close
 * over the public key), one server ed25519 key pair signing the
 * response. Returns the handler, the signed wire headers, the same
 * headers with one base64 character of the signature flipped (the
 * demo's flip, so the value stays well-formed and the failure is the
 * cryptographic check), a live count of business-handler calls, and
 * the server public key the probe verifies the response signature
 * against.
 */
function buildFetchHandlerAsyncFixture(
  keyResolver: AsyncKeyResolver,
  clientPair: { publicKey: KeyObject; privateKey: KeyObject },
): {
  handler: (req: Request) => Promise<Response>;
  signedHeaders: Record<string, string>;
  tamperedHeaders: Record<string, string>;
  calls: () => number;
  serverPublicKey: KeyObject;
} {
  const serverPair = generateEd25519KeyPair();
  let calls = 0;
  const handler = createVerifiedFetchHandlerAsync(
    { keyResolver, now: FETCH_HANDLER_NOW },
    (_req, result) => {
      calls += 1;
      return new Response(
        JSON.stringify({
          ok: true,
          label: result.label ?? null,
          keyId: result.keyId ?? null,
        }),
        {
          status: 200,
          headers: { "content-type": "application/json" },
        },
      );
    },
    {
      signResponses: [
        {
          key: serverPair.privateKey,
          alg: "ed25519",
          keyId: FETCH_HANDLER_SERVER_KEY_ID,
          created: FETCH_HANDLER_CREATED,
          nonce: FETCH_HANDLER_SERVER_NONCE,
        },
      ],
    },
  );
  const signed = signRequest(
    {
      method: "POST",
      url: FETCH_HANDLER_URL,
      headers: { "content-type": "application/json" },
      body: FETCH_HANDLER_REQUEST_BODY,
    },
    {
      keyId: FETCH_HANDLER_CLIENT_KEY_ID,
      alg: "ed25519",
      key: clientPair.privateKey,
      created: FETCH_HANDLER_CREATED,
      nonce: FETCH_HANDLER_CLIENT_NONCE,
    },
  );
  const signedHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    "Signature-Input": signed.headers["signature-input"] as string,
    Signature: signed.headers["signature"] as string,
    "Content-Digest": signed.headers["content-digest"] as string,
  };
  const tamperedSignature = (
    signed.headers["signature"] as string
  ).replace(/=:([A-Za-z0-9+/])/, (_match, c: string) =>
    `=:${c === "A" ? "B" : "A"}`,
  );
  return {
    handler,
    signedHeaders,
    tamperedHeaders: { ...signedHeaders, Signature: tamperedSignature },
    calls: () => calls,
    serverPublicKey: serverPair.publicKey,
  };
}

/**
 * `createVerifiedFetchHandlerAsync` signed-delivery steady state
 * (backlog #1505): the async twin of
 * `benchmarkCreateVerifiedFetchHandler` — the whole in-process
 * receive path with the key lookup awaited: a fresh `Request` per op
 * from the pre-signed wire headers, body buffering,
 * `fromFetchRequest` adaptation, one `setImmediate` tick in the
 * counting async resolver, ed25519 verification, the 200 branch
 * into the business handler, and the `signResponses` response
 * signing, priced as one handler call per op, with no TCP and no
 * loopback. Self-checks on every measured pass pin the 200 status,
 * the exact settlement body, and the response signature headers
 * present; asserted outside timing: one probe round trip returns the
 * same pinned fields and its response signature verifies in-process
 * (`verifyResponse`: label `sig1`, the pinned server keyid /
 * `ed25519` / nonce / `created`, covered `@status content-digest`),
 * a throwing async resolver is answered 401 `VERIFICATION_ERROR`
 * (the exact error body, no leak, business handler never called)
 * rather than throwing, a tampered-signature request is answered
 * 401 with the pinned `SIGNATURE_MISMATCH` code without ever
 * reaching the business handler (the resolver still runs once for
 * it — key resolution precedes the crypto check — so the resolver
 * count steps to 2 there), and after the timed loop the
 * handler-call count equals 1 + WARMUP + ITERATIONS while the
 * resolver-call count equals 2 + WARMUP + ITERATIONS (every warmup
 * and timed delivery resolved its key exactly once and reached the
 * business handler exactly once).
 */
async function benchmarkCreateVerifiedFetchHandlerAsync(): Promise<number> {
  const clientPair = generateEd25519KeyPair();
  const resolverCounter = { count: 0 };
  const resolverCalls = () => resolverCounter.count;
  const f = buildFetchHandlerAsyncFixture(
    countingAsyncResolver(resolverCounter, (keyId) =>
      keyId === FETCH_HANDLER_CLIENT_KEY_ID
        ? clientPair.publicKey
        : undefined,
    ),
    clientPair,
  );
  const toFetchRequest = (
    headers: Record<string, string>,
    body: string,
  ): Request =>
    new Request(FETCH_HANDLER_URL, {
      method: "POST",
      headers,
      body,
    });
  const probe = await f.handler(
    toFetchRequest(f.signedHeaders, FETCH_HANDLER_REQUEST_BODY),
  );
  const probeBody = await probe.text();
  assertFetchHandlerAsyncRoundTrip(probe, probeBody, "probe");
  if (f.calls() !== 1)
    throw new Error(
      `benchmark self-check failed: async probe called the handler ${f.calls()} times (expected 1)`,
    );
  if (resolverCalls() !== 1)
    throw new Error(
      `benchmark self-check failed: async probe called the resolver ${resolverCalls()} times (expected 1)`,
    );
  const probeHeaders: Record<string, string> = {};
  probe.headers.forEach((value, name) => {
    probeHeaders[name] = value;
  });
  const probeResponseLike: HttpResponseLike = {
    status: probe.status,
    headers: probeHeaders,
    body: probeBody,
  };
  const verified = verifyResponse(probeResponseLike, {
    key: f.serverPublicKey,
    now: FETCH_HANDLER_NOW,
  });
  if (
    !verified.ok ||
    verified.label !== "sig1" ||
    verified.keyId !== FETCH_HANDLER_SERVER_KEY_ID ||
    verified.alg !== "ed25519" ||
    verified.nonce !== FETCH_HANDLER_SERVER_NONCE ||
    verified.created !== FETCH_HANDLER_CREATED ||
    verified.coveredComponents?.join(" ") !== "@status content-digest"
  )
    throw new Error(
      `benchmark self-check failed: async probe response signature gave ${JSON.stringify(verified)} ` +
        `(expected ok sig1 ${FETCH_HANDLER_SERVER_KEY_ID} ed25519 ${FETCH_HANDLER_SERVER_NONCE} ${FETCH_HANDLER_CREATED} @status content-digest)`,
    );
  const throwing = buildFetchHandlerAsyncFixture(
    async () => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      throw new Error("vault exploded: secret-token-123");
    },
    generateEd25519KeyPair(),
  );
  const rejected = await throwing.handler(
    toFetchRequest(throwing.signedHeaders, FETCH_HANDLER_REQUEST_BODY),
  );
  const rejectedBody = await rejected.text();
  if (
    rejected.status !== 401 ||
    rejectedBody !==
      JSON.stringify({
        error: "signature verification failed",
        code: "VERIFICATION_ERROR",
      })
  )
    throw new Error(
      `benchmark self-check failed: async throwing-resolver delivery gave ${rejected.status} ${JSON.stringify(rejectedBody)} (expected 401 VERIFICATION_ERROR)`,
    );
  if (throwing.calls() !== 0)
    throw new Error(
      `benchmark self-check failed: async throwing-resolver delivery called the handler ${throwing.calls()} times (expected 0)`,
    );
  const tampered = await f.handler(
    toFetchRequest(f.tamperedHeaders, FETCH_HANDLER_REQUEST_BODY),
  );
  const tamperedBody = await tampered.text();
  let tamperedCode = "";
  try {
    const parsed = JSON.parse(tamperedBody) as { code?: unknown };
    tamperedCode = typeof parsed.code === "string" ? parsed.code : "";
  } catch {
    tamperedCode = "";
  }
  if (tampered.status !== 401 || tamperedCode !== "SIGNATURE_MISMATCH")
    throw new Error(
      `benchmark self-check failed: async tampered probe gave ${tampered.status} ${JSON.stringify(tamperedBody)} (expected 401 SIGNATURE_MISMATCH)`,
    );
  if (f.calls() !== 1)
    throw new Error(
      `benchmark self-check failed: async tampered probe called the handler ${f.calls()} times (expected 1)`,
    );
  if (resolverCalls() !== 2)
    throw new Error(
      `benchmark self-check failed: async tampered probe left the resolver at ${resolverCalls()} calls (expected 2)`,
    );
  const ops = await measureAsync(async () => {
    const res = await f.handler(
      toFetchRequest(f.signedHeaders, FETCH_HANDLER_REQUEST_BODY),
    );
    assertFetchHandlerAsyncRoundTrip(res, await res.text(), "timed");
  }, ITERATIONS);
  if (f.calls() !== 1 + WARMUP + ITERATIONS)
    throw new Error(
      `benchmark self-check failed: async handler called ${f.calls()} times (expected ${1 + WARMUP + ITERATIONS})`,
    );
  if (resolverCalls() !== 2 + WARMUP + ITERATIONS)
    throw new Error(
      `benchmark self-check failed: async resolver called ${resolverCalls()} times (expected ${2 + WARMUP + ITERATIONS})`,
    );
  return ops;
}

/**
 * Per-curve JWK round-trip steady state: for one key shape, a measured
 * call runs `exportPublicKeyJwk*` on a fixed public key, pushes the
 * JWK through a JSON stringify/parse round trip (the wire form a JWKS
 * document actually travels in), and re-imports it with
 * `importPublicKeyJwk*` — the key-distribution work a publisher pays
 * when serializing a key set and a verifier pays when loading one,
 * for the shapes the generic ed25519-only `exportPublicKeyJwk` does
 * not cover.
 *
 * Fixture caliber (fixed, stated here as the backlog requires): one
 * fresh key pair per shape, generated ONCE before timing with the
 * library's own generators — P-256 / P-384 / P-521 via
 * generateP256KeyPair / generateP384KeyPair / generateP521KeyPair,
 * RSA via generateRsaPssKeyPair (2048-bit modulus, the library
 * default; the RSA JWK carries no `alg`, so this one round trip
 * serves both `rsa-pss-sha512` and `rsa-v1_5-sha256`). The keys are
 * random per bench run, but nothing measured depends on their values
 * and the only assertion is the round-trip property below — no wall
 * clock, no network.
 *
 * Self-check (outside timing): the re-imported key's SPKI DER
 * encoding — produced by node:crypto directly, independently of the
 * JWK helpers — must equal the original public key's DER
 * byte-for-byte, for every shape.
 *
 * The optional `checkJwk` hook runs on every exported JWK — the
 * outside-timing pass and every measured pass — for shapes whose
 * wire form carries a hand-pinned shape worth re-pinning per call
 * (the ed25519 OKP shape; see {@link benchmarkJwkRoundTripEd25519}).
 * The four EC / RSA rows pass no hook and keep their original
 * measured shape.
 */
function benchmarkJwkRoundTrip(
  shape: string,
  publicKey: KeyObject,
  exportJwk: (key: KeyObject) => unknown,
  importJwk: (jwk: unknown) => KeyObject,
  checkJwk?: (jwk: unknown) => void,
): number {
  const originalDer = publicKey.export({ format: "der", type: "spki" });
  const exported = exportJwk(publicKey);
  checkJwk?.(exported);
  const revived = importJwk(JSON.parse(JSON.stringify(exported)));
  const revivedDer = revived.export({ format: "der", type: "spki" });
  if (!originalDer.equals(revivedDer))
    throw new Error(
      `benchmark self-check failed: ${shape} JWK round trip changed the key ` +
        `(re-imported DER ${revivedDer.length} bytes, original ${originalDer.length} bytes)`,
    );
  return measure(() => {
    const jwk = exportJwk(publicKey);
    checkJwk?.(jwk);
    importJwk(JSON.parse(JSON.stringify(jwk)));
  }, ITERATIONS);
}

/** Fixed `created` for the ed25519 JWK path's outside-timing sign → verify. */
const JWK_ED25519_CREATED = 1_700_000_000;

/**
 * Hand-pinned shape of the ed25519 public JWK the generic
 * `exportPublicKeyJwk` must produce on every call: exactly the
 * RFC 8037 OKP form a JWKS document distributes for the library's
 * default algorithm — `kty` "OKP", `crv` "Ed25519", a non-empty
 * base64url `x`, and no private `d` field (public-key distribution
 * only). Written out here, never derived from the exported value
 * the bench is checking.
 */
function checkEd25519Jwk(jwk: unknown): void {
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk))
    throw new Error(
      "benchmark self-check failed: ed25519 JWK round trip exported a non-object JWK",
    );
  const o = jwk as Record<string, unknown>;
  if (o["kty"] !== "OKP")
    throw new Error(
      `benchmark self-check failed: ed25519 JWK kty ${JSON.stringify(o["kty"])} (expected "OKP")`,
    );
  if (o["crv"] !== "Ed25519")
    throw new Error(
      `benchmark self-check failed: ed25519 JWK crv ${JSON.stringify(o["crv"])} (expected "Ed25519")`,
    );
  if ("d" in o)
    throw new Error(
      'benchmark self-check failed: ed25519 JWK carries private material ("d")',
    );
  if (typeof o["x"] !== "string" || o["x"].length === 0)
    throw new Error(
      "benchmark self-check failed: ed25519 JWK x is missing or empty",
    );
}

/**
 * ed25519 JWK round-trip steady state: the generic
 * `exportPublicKeyJwk` → JSON stringify/parse → `importPublicKeyJwk`
 * round trip over one fixed ed25519 key pair — the key-distribution
 * work a JWKS publisher pays when serializing the library's default
 * algorithm and a verifier pays when loading it, in the OKP JWK
 * shape the JWKS documentation distributes. The EC / RSA rows above
 * cover the per-curve helpers; this row covers the generic pair the
 * PEM row does not (PEM is the other encoding of the same key).
 *
 * Fixture caliber (fixed, stated here as the backlog requires):
 * one ed25519 key pair generated ONCE before timing with the
 * library's own `generateEd25519KeyPair`. The key is random per
 * bench run, but nothing measured depends on its value and no
 * assertion names a random value — no wall clock, no network.
 *
 * Self-checks: every measured pass re-exports the JWK and re-pins
 * its shape item by item via {@link checkEd25519Jwk} before
 * re-importing (through the shared {@link benchmarkJwkRoundTrip}
 * helper, whose outside-timing SPKI DER equality also applies);
 * outside timing, the re-imported public key must verify a
 * signature made with the original private key over the shared
 * fixture (created pinned at JWK_ED25519_CREATED, verified at
 * created+60) — the same sign → verify assertion shape the PEM
 * round-trip row makes for its re-imported keys.
 */
function benchmarkJwkRoundTripEd25519(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const revived = importPublicKeyJwk(
    JSON.parse(JSON.stringify(exportPublicKeyJwk(publicKey))),
  );
  const signed = signRequest(fixture, {
    keyId: "bench-key",
    alg: "ed25519",
    key: privateKey,
    created: JWK_ED25519_CREATED,
  });
  const verified = verifyRequest(signed, {
    key: revived,
    now: JWK_ED25519_CREATED + 60,
  });
  if (!verified.ok)
    throw new Error(
      `benchmark self-check failed: ed25519 JWK round-trip sign → verify gave ` +
        `${verified.code}: ${verified.reason}`,
    );
  return benchmarkJwkRoundTrip(
    "ed25519",
    publicKey,
    exportPublicKeyJwk,
    importPublicKeyJwk,
    checkEd25519Jwk,
  );
}

/** Fixed `created` for the symmetric JWK path's outside-timing sign → verify. */
const SYMMETRIC_JWK_CREATED = 1_700_000_000;

/**
 * Hand-pinned shape of the HMAC `oct` JWK the symmetric exporters
 * must produce on every call: exactly the RFC 7518 §6.4 form a JWKS
 * document distributes for an HMAC shared secret — `kty` "oct", a
 * non-empty base64url `k`, the pinned `kid` and `alg`, and no `d`
 * member (`oct` keys carry the secret in `k` only). Written out
 * here, never derived from the exported value the bench is checking.
 */
function checkSymmetricJwk(
  jwk: unknown,
  alg: "HS256" | "HS512",
  kid: string,
): void {
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk))
    throw new Error(
      `benchmark self-check failed: ${alg} oct JWK round trip exported a non-object JWK`,
    );
  const o = jwk as Record<string, unknown>;
  if (o["kty"] !== "oct")
    throw new Error(
      `benchmark self-check failed: ${alg} oct JWK kty ${JSON.stringify(o["kty"])} (expected "oct")`,
    );
  if (typeof o["k"] !== "string" || o["k"].length === 0)
    throw new Error(
      `benchmark self-check failed: ${alg} oct JWK k is missing or empty`,
    );
  if (!/^[A-Za-z0-9_-]+$/.test(o["k"]))
    throw new Error(
      `benchmark self-check failed: ${alg} oct JWK k is not unpadded base64url`,
    );
  if ("d" in o)
    throw new Error(
      `benchmark self-check failed: ${alg} oct JWK carries a "d" member`,
    );
  if (o["kid"] !== kid)
    throw new Error(
      `benchmark self-check failed: ${alg} oct JWK kid ${JSON.stringify(o["kid"])} (expected ${JSON.stringify(kid)})`,
    );
  if (o["alg"] !== alg)
    throw new Error(
      `benchmark self-check failed: ${alg} oct JWK alg ${JSON.stringify(o["alg"])} (expected ${JSON.stringify(alg)})`,
    );
}

/**
 * One HMAC `oct` JWK round trip over a fixed secret: export → JSON
 * stringify/parse → import, pinning the exported shape via
 * {@link checkSymmetricJwk} and the recovered secret bytes — the
 * re-imported key's JWK `k` must equal the exported one
 * byte-for-byte (the same byte-identity assertion
 * `test/hmacJwk.test.ts` makes). Returns the re-imported key so the
 * caller can additionally sign → verify with it outside timing.
 */
function symmetricJwkRoundTripOnce(
  secret: KeyObject,
  alg: "HS256" | "HS512",
  kid: string,
): KeyObject {
  const jwk = exportSymmetricKeyJwk(secret, { alg, kid });
  checkSymmetricJwk(jwk, alg, kid);
  const revived = importSymmetricKeyJwk(JSON.parse(JSON.stringify(jwk)));
  const revivedJwk = revived.export({ format: "jwk" }) as unknown as Record<
    string,
    unknown
  >;
  if (revivedJwk["k"] !== jwk.k)
    throw new Error(
      `benchmark self-check failed: ${alg} oct JWK round trip changed the secret ` +
        `(re-imported k differs from the exported k)`,
    );
  return revived;
}

/**
 * Symmetric JWK round-trip steady state: the HMAC counterpart of
 * the per-curve rows above — `exportSymmetricKeyJwk` → JSON
 * stringify/parse → `importSymmetricKeyJwk` over two fixed secrets,
 * 32 bytes under HS256 and 64 bytes under HS512 (the per-use floors
 * `assertHmacSecretLength` enforces, so the measured path can never
 * be a below-floor key), in one measured pass — the key-distribution
 * work a gateway pays when it ships an HMAC secret to a verifier as
 * a JWKS `oct` entry and the verifier pays when it loads it, for
 * both HMAC uses the library supports.
 *
 * Fixture caliber (fixed, stated here as the backlog requires):
 * two secrets built once before timing with `secretKey` over
 * `Buffer.alloc` bytes (`0x42` × 32, `0x43` × 64) — deterministic,
 * no randomness, no wall clock, no network.
 *
 * Self-checks: every measured pass re-exports both JWKs and re-pins
 * their shapes item by item via {@link checkSymmetricJwk} before
 * re-importing, and compares each re-imported key's `k` against the
 * exported one (see {@link symmetricJwkRoundTripOnce}); outside
 * timing, the re-imported HS256 key must complete a sign → verify
 * over the shared fixture (created pinned at
 * SYMMETRIC_JWK_CREATED, verified at created+60).
 */
function benchmarkSymmetricJwkRoundTrip(): number {
  const secret256 = secretKey(Buffer.alloc(32, 0x42));
  const secret512 = secretKey(Buffer.alloc(64, 0x43));
  const revived256 = symmetricJwkRoundTripOnce(
    secret256,
    "HS256",
    "bench-hmac-256",
  );
  symmetricJwkRoundTripOnce(secret512, "HS512", "bench-hmac-512");
  const signed = signRequest(fixture, {
    keyId: "bench-hmac",
    alg: "hmac-sha256",
    key: revived256,
    created: SYMMETRIC_JWK_CREATED,
  });
  const verified = verifyRequest(signed, {
    key: revived256,
    now: SYMMETRIC_JWK_CREATED + 60,
  });
  if (!verified.ok)
    throw new Error(
      `benchmark self-check failed: symmetric JWK round-trip sign → verify gave ` +
        `${verified.code}: ${verified.reason}`,
    );
  return measure(() => {
    symmetricJwkRoundTripOnce(secret256, "HS256", "bench-hmac-256");
    symmetricJwkRoundTripOnce(secret512, "HS512", "bench-hmac-512");
  }, ITERATIONS);
}

/**
 * Hand-pinned first lines (PEM type headers) for the PEM round-trip
 * path: `exportPublicKeyPem` exports in SPKI form, whose PEM header
 * is `-----BEGIN PUBLIC KEY-----`, and `exportPrivateKeyPem`
 * exports in PKCS#8 form, whose PEM header is
 * `-----BEGIN PRIVATE KEY-----` — the formats written literally in
 * `src/keys.ts` (spki / pkcs8), the same expectations the CLI demo
 * pins as DEMO_PEM_PUBLIC_HEADER / DEMO_PEM_PRIVATE_HEADER. Written
 * out here, never derived from the exported text the bench is
 * checking.
 */
const PEM_PUBLIC_HEADER = "-----BEGIN PUBLIC KEY-----";
const PEM_PRIVATE_HEADER = "-----BEGIN PRIVATE KEY-----";
/** Fixed `created` for the PEM path's outside-timing sign → verify. */
const PEM_CREATED = 1_700_000_000;

/**
 * One PEM round trip over a fixed ed25519 key pair: export both
 * PEMs and re-import both keys, asserting the two hand-pinned type
 * headers and that the re-imported public key's JWK thumbprint
 * (RFC 7638, over the generic `exportPublicKeyJwk` form) equals the
 * original public key's — the fingerprint identity check a receiver
 * runs before trusting a re-imported key. Returns the re-imported
 * pair so the caller can additionally sign → verify with it outside
 * timing.
 */
function pemRoundTripOnce(
  publicKey: KeyObject,
  privateKey: KeyObject,
  expectedThumbprint: string,
  label: string,
): { revivedPublic: KeyObject; revivedPrivate: KeyObject } {
  const pemPublic = exportPublicKeyPem(publicKey);
  const pemPrivate = exportPrivateKeyPem(privateKey);
  const publicHeader = pemPublic.split("\n")[0] ?? "";
  const privateHeader = pemPrivate.split("\n")[0] ?? "";
  if (publicHeader !== PEM_PUBLIC_HEADER)
    throw new Error(
      `benchmark self-check failed (${label}): public PEM header ` +
        `${JSON.stringify(publicHeader)} (expected ${JSON.stringify(PEM_PUBLIC_HEADER)})`,
    );
  if (privateHeader !== PEM_PRIVATE_HEADER)
    throw new Error(
      `benchmark self-check failed (${label}): private PEM header ` +
        `${JSON.stringify(privateHeader)} (expected ${JSON.stringify(PEM_PRIVATE_HEADER)})`,
    );
  const revivedPublic = importPublicKey(pemPublic);
  const revivedPrivate = importPrivateKey(pemPrivate);
  const revivedThumbprint = jwkThumbprint(exportPublicKeyJwk(revivedPublic));
  if (revivedThumbprint !== expectedThumbprint)
    throw new Error(
      `benchmark self-check failed (${label}): re-imported public key ` +
        `thumbprint ${revivedThumbprint} (expected ${expectedThumbprint})`,
    );
  return { revivedPublic, revivedPrivate };
}

/**
 * PEM round-trip steady state: one measured call exports the fixed
 * ed25519 pair as PEM (SPKI public / PKCS#8 private) and re-imports
 * both keys — the key-handover work a signer pays when shipping
 * keys to a gateway / KMS / peer verifier as PEM files and the
 * receiver pays when loading them, in the encoding the JWK
 * round-trip rows above do not cover.
 *
 * Fixture caliber (fixed, stated here as the backlog requires):
 * one ed25519 key pair — the same shape the CLI demo's PEM segment
 * round-trips — generated ONCE before timing with the library's own
 * `generateEd25519KeyPair`. The key is random per bench run, but
 * nothing measured depends on its value: the only assertions are
 * the round-trip properties (pinned PEM type headers, thumbprint
 * identity) and the outside-timing sign → verify below — no wall
 * clock, no network, no assertion on a random value.
 *
 * Self-checks: every measured pass re-runs the full round trip with
 * its header and thumbprint assertions (see `pemRoundTripOnce`);
 * outside timing, the keys re-imported by one such round trip must
 * complete a sign → verify over the shared fixture (created pinned
 * at PEM_CREATED, verified at created+60).
 */
function benchmarkPemRoundTrip(): number {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const expectedThumbprint = jwkThumbprint(exportPublicKeyJwk(publicKey));
  const { revivedPublic, revivedPrivate } = pemRoundTripOnce(
    publicKey,
    privateKey,
    expectedThumbprint,
    "outside timing",
  );
  const signed = signRequest(fixture, {
    keyId: "bench-key",
    alg: "ed25519",
    key: revivedPrivate,
    created: PEM_CREATED,
  });
  const verified = verifyRequest(signed, {
    key: revivedPublic,
    now: PEM_CREATED + 60,
  });
  if (!verified.ok)
    throw new Error(
      `benchmark self-check failed: PEM round-trip sign → verify gave ` +
        `${verified.code}: ${verified.reason}`,
    );
  return measure(() => {
    pemRoundTripOnce(publicKey, privateKey, expectedThumbprint, "measured pass");
  }, ITERATIONS);
}

/**
 * Private JWK import steady state: the key-loading work a gateway
 * pays when a rotated signing key arrives as a private JWK — the
 * import side the public-key JWK round-trip rows never time (they
 * move public keys only; the demo's private-JWK segment #1300 shows
 * the export without timing the import).
 *
 * Fixture caliber (fixed, stated here as the backlog requires): one
 * ed25519 key pair and one P-256 key pair, generated ONCE before
 * timing with the library's own generators; the private JWKs are
 * exported once outside timing (`exportPrivateKeyJwk` for ed25519,
 * `exportPrivateKeyJwkP256` for P-256) and pinned as JSON strings —
 * the wire form a key arrives in. The keys are random per bench run,
 * but nothing measured depends on their values — no wall clock, no
 * network.
 *
 * Self-check (outside timing): each re-imported private key's PKCS#8
 * DER encoding — produced by node:crypto directly, independently of
 * the JWK helpers — must equal the original private key's DER
 * byte-for-byte, for both shapes. The wrong-curve rejections are
 * pinned outside timing too: `exportPrivateKeyJwkP384` on the P-256
 * key, `exportPrivateKeyJwk` on the P-256 key (ed25519-only), and
 * `importPrivateKeyJwk` on the ed25519 JWK with its `crv` retargeted
 * to P-256 must all throw with their pinned message substrings.
 */
function benchmarkImportPrivateKeyJwk(): number {
  const ed = generateEd25519KeyPair();
  const p256 = generateP256KeyPair();
  const edPrivateJwk = exportPrivateKeyJwk(ed.privateKey);
  const edPrivateJwkJson = JSON.stringify(edPrivateJwk);
  const p256PrivateJwkJson = JSON.stringify(
    exportPrivateKeyJwkP256(p256.privateKey),
  );
  const assertImported = (where: string): void => {
    const edRevived = importPrivateKeyJwk(JSON.parse(edPrivateJwkJson));
    const p256Revived = importPrivateKeyJwk(JSON.parse(p256PrivateJwkJson));
    if (
      edRevived.type !== "private" ||
      edRevived.asymmetricKeyType !== "ed25519"
    )
      throw new Error(
        `benchmark self-check failed: importPrivateKeyJwk ed25519 (${where}) gave ` +
          `type=${String(edRevived.type)} asymmetricKeyType=${String(edRevived.asymmetricKeyType)}`,
      );
    if (
      p256Revived.type !== "private" ||
      p256Revived.asymmetricKeyType !== "ec" ||
      p256Revived.asymmetricKeyDetails?.namedCurve !== "prime256v1"
    )
      throw new Error(
        `benchmark self-check failed: importPrivateKeyJwk P-256 (${where}) gave ` +
          `type=${String(p256Revived.type)} asymmetricKeyType=${String(p256Revived.asymmetricKeyType)} ` +
          `curve=${String(p256Revived.asymmetricKeyDetails?.namedCurve)}`,
      );
  };

  // Outside timing: the full round trip — each re-imported private
  // key's PKCS#8 DER equals the original's byte-for-byte.
  assertImported("outside timing");
  const edDer = ed.privateKey.export({ format: "der", type: "pkcs8" });
  const p256Der = p256.privateKey.export({ format: "der", type: "pkcs8" });
  if (
    !edDer.equals(
      importPrivateKeyJwk(JSON.parse(edPrivateJwkJson)).export({
        format: "der",
        type: "pkcs8",
      }),
    ) ||
    !p256Der.equals(
      importPrivateKeyJwk(JSON.parse(p256PrivateJwkJson)).export({
        format: "der",
        type: "pkcs8",
      }),
    )
  )
    throw new Error(
      "benchmark self-check failed: importPrivateKeyJwk round trip changed a private key",
    );

  // Outside timing: wrong-curve export/import rejections.
  const wrongCurve: ReadonlyArray<{
    name: string;
    run: () => unknown;
    message: string;
  }> = [
    {
      name: "exportPrivateKeyJwkP384 on a P-256 key",
      run: () => exportPrivateKeyJwkP384(p256.privateKey),
      message: "expected a P-384 private KeyObject",
    },
    {
      name: "exportPrivateKeyJwk on a P-256 key",
      run: () => exportPrivateKeyJwk(p256.privateKey),
      message: "expected an ed25519 private KeyObject",
    },
    {
      name: "importPrivateKeyJwk with retargeted crv",
      run: () => importPrivateKeyJwk({ ...edPrivateJwk, crv: "P-256" }),
      message: 'expected crv "Ed25519"',
    },
  ];
  for (const bad of wrongCurve) {
    let thrown: unknown;
    try {
      bad.run();
    } catch (e) {
      thrown = e;
    }
    if (!(thrown instanceof Error) || !thrown.message.includes(bad.message))
      throw new Error(
        `benchmark self-check failed: ${bad.name} did not throw "${bad.message}" ` +
          `(got ${thrown instanceof Error ? JSON.stringify(thrown.message) : "no throw"})`,
      );
  }

  return measure(() => {
    assertImported("measured pass");
  }, ITERATIONS);
}

/**
 * P-256 private JWK export steady state: the key-handing-over work a
 * signer pays when a P-256 signing key leaves as JSON — the export
 * side the private-JWK import row never times (it only re-imports
 * JWKs exported outside timing; the demo's private-JWK segment #1300
 * shows the export without timing it either).
 *
 * Fixture caliber (fixed, stated here as the backlog requires): one
 * P-256 key pair generated ONCE before timing with the library's own
 * generator; the exported JWK is pinned once outside timing as a JSON
 * string — the export is deterministic for a fixed key, so the pinned
 * string is a real expectation, not a snapshot of a random value. No
 * wall clock, no network.
 *
 * Self-check (outside timing): the wrong-curve rejections —
 * `exportPrivateKeyJwkP256` on the ed25519 key and
 * `exportPrivateKeyJwkP384` on the P-256 key must both throw with
 * their pinned message substrings.
 */
function benchmarkExportPrivateKeyJwkP256(): number {
  const { privateKey } = generateP256KeyPair();
  const expectedJwkJson = JSON.stringify(exportPrivateKeyJwkP256(privateKey));
  const edPrivate = generateEd25519KeyPair().privateKey;
  const wrongCurve: ReadonlyArray<{
    name: string;
    run: () => unknown;
    message: string;
  }> = [
    {
      name: "exportPrivateKeyJwkP256 on an ed25519 key",
      run: () => exportPrivateKeyJwkP256(edPrivate),
      message: "expected a P-256 private KeyObject",
    },
    {
      name: "exportPrivateKeyJwkP384 on a P-256 key",
      run: () => exportPrivateKeyJwkP384(privateKey),
      message: "expected a P-384 private KeyObject",
    },
  ];
  for (const bad of wrongCurve) {
    let thrown: unknown;
    try {
      bad.run();
    } catch (e) {
      thrown = e;
    }
    if (!(thrown instanceof Error) || !thrown.message.includes(bad.message))
      throw new Error(
        `benchmark self-check failed: ${bad.name} did not throw "${bad.message}" ` +
          `(got ${thrown instanceof Error ? JSON.stringify(thrown.message) : "no throw"})`,
      );
  }
  return measure(() => {
    const exported = exportPrivateKeyJwkP256(privateKey);
    if (JSON.stringify(exported) !== expectedJwkJson)
      throw new Error(
        "benchmark self-check failed: exportPrivateKeyJwkP256 diverged from the pinned JWK",
      );
  }, ITERATIONS);
}

/**
 * Fixed key-shape fixture set for the key self-description paths:
 * one key of each of the six shapes the helpers support — a 32-byte
 * HMAC secret, ed25519, P-256, P-384, P-521 and RSA-2048 — generated
 * ONCE per calling benchmark with the library's own generators. The
 * keys are random per bench run, but nothing measured depends on their
 * values — no wall clock, no network.
 */
function keyShapeFixtures(): {
  secret: KeyObject;
  ed25519: KeyObject;
  p256: KeyObject;
  p384: KeyObject;
  p521: KeyObject;
  rsa: KeyObject;
} {
  return {
    secret: secretKey(Buffer.alloc(32, 0x2a)),
    ed25519: generateEd25519KeyPair().privateKey,
    p256: generateP256KeyPair().privateKey,
    p384: generateP384KeyPair().privateKey,
    p521: generateP521KeyPair().privateKey,
    rsa: generateRsaPssKeyPair().privateKey,
  };
}

/**
 * Hand-pinned expectations for the key self-description paths, one
 * entry per supported key shape — written out literally from the
 * helpers' documented contracts (`describeKey` in src/keys.ts names a
 * secret "a secret (symmetric) key" and each asymmetric shape by type
 * and curve; `inferAlgFromKeyShape` maps a secret to hmac-sha256, the
 * lowest HMAC floor, and each asymmetric shape to its matching
 * algorithm; `algMatchesKeyShape` accepts exactly the matching pair
 * and rejects the cross-shape pair listed as `mismatchAlg`), never
 * derived from the helpers at bench time.
 */
function keyShapeExpectations(
  keys: ReturnType<typeof keyShapeFixtures>,
): ReadonlyArray<{
  name: string;
  key: KeyObject;
  description: string;
  alg: SignAlg;
  mismatchAlg: string;
}> {
  return [
    {
      name: "secret",
      key: keys.secret,
      description: "a secret (symmetric) key",
      alg: "hmac-sha256",
      mismatchAlg: "ed25519",
    },
    {
      name: "ed25519",
      key: keys.ed25519,
      description: "an asymmetric ed25519 key",
      alg: "ed25519",
      mismatchAlg: "hmac-sha256",
    },
    {
      name: "P-256",
      key: keys.p256,
      description: "an asymmetric ec key (prime256v1)",
      alg: "ecdsa-p256-sha256",
      mismatchAlg: "ecdsa-p384-sha384",
    },
    {
      name: "P-384",
      key: keys.p384,
      description: "an asymmetric ec key (secp384r1)",
      alg: "ecdsa-p384-sha384",
      mismatchAlg: "ecdsa-p521-sha512",
    },
    {
      name: "P-521",
      key: keys.p521,
      description: "an asymmetric ec key (secp521r1)",
      alg: "ecdsa-p521-sha512",
      mismatchAlg: "rsa-pss-sha512",
    },
    {
      name: "RSA",
      key: keys.rsa,
      description: "an asymmetric rsa key",
      alg: "rsa-pss-sha512",
      mismatchAlg: "ecdsa-p256-sha256",
    },
  ];
}

/**
 * `describeKey` steady state: the key-naming work a gateway pays
 * whenever it writes a key's shape into a configuration error — the
 * human-readable description the sign and verify sides share, timed
 * here over one fixed key of each of the six supported shapes so the
 * per-shape string-building cost is visible apart from the JWK
 * round-trip rows that move keys as JSON.
 *
 * Fixture caliber: the shared six-shape set from
 * {@link keyShapeFixtures}, generated once outside timing; the
 * expected descriptions are hand-pinned in
 * {@link keyShapeExpectations} and re-checked on every measured pass.
 * Zero network, zero randomness, no wall-clock assertions.
 */
function benchmarkDescribeKey(): number {
  const expected = keyShapeExpectations(keyShapeFixtures());
  return measure(() => {
    for (const e of expected) {
      const actual = describeKey(e.key);
      if (actual !== e.description)
        throw new Error(
          `benchmark self-check failed: describeKey(${e.name}) gave ${JSON.stringify(actual)} ` +
            `(expected ${JSON.stringify(e.description)})`,
        );
    }
  }, ITERATIONS);
}

/**
 * `inferAlgFromKeyShape` steady state: the algorithm-inference work a
 * gateway pays when a signature arrives with no `alg` and the key's
 * shape is the only signal — the single key-shape→alg mapping both
 * sides share, timed here over one fixed key of each of the six
 * supported shapes so the per-shape dispatch cost is visible apart
 * from the `algFallback: "infer"` verify rows that bundle it with
 * base building and crypto.
 *
 * Fixture caliber: the shared six-shape set from
 * {@link keyShapeFixtures}, generated once outside timing; the
 * expected algorithms are hand-pinned in
 * {@link keyShapeExpectations} and re-checked on every measured pass.
 * Outside timing, an unmappable shape (a secp256k1 EC key) must throw
 * a configuration error naming this helper. Zero network, zero
 * randomness, no wall-clock assertions.
 */
function benchmarkInferAlgFromKeyShape(): number {
  const expected = keyShapeExpectations(keyShapeFixtures());
  const secp256k1 = generateKeyPairSync("ec", { namedCurve: "secp256k1" });
  let thrown: unknown;
  try {
    inferAlgFromKeyShape(secp256k1.privateKey);
  } catch (e) {
    thrown = e;
  }
  if (
    !(thrown instanceof Error) ||
    !thrown.message.includes(
      "inferAlgFromKeyShape: cannot infer an algorithm",
    )
  )
    throw new Error(
      `benchmark self-check failed: inferAlgFromKeyShape on a secp256k1 key did not throw ` +
        `"inferAlgFromKeyShape: cannot infer an algorithm" ` +
        `(got ${thrown instanceof Error ? JSON.stringify(thrown.message) : "no throw"})`,
    );
  return measure(() => {
    for (const e of expected) {
      const actual = inferAlgFromKeyShape(e.key);
      if (actual !== e.alg)
        throw new Error(
          `benchmark self-check failed: inferAlgFromKeyShape(${e.name}) gave ${JSON.stringify(actual)} ` +
            `(expected ${JSON.stringify(e.alg)})`,
        );
    }
  }, ITERATIONS);
}

/**
 * `algMatchesKeyShape` steady state: the algorithm-to-key-shape
 * compatibility check the sign side runs fail-fast before any crypto
 * and the verify side runs under the `algFallback: "infer"` opt-in —
 * the shared predicate that keeps the two sides from ever drifting
 * apart, timed here over one fixed key of each of the six supported
 * shapes with both a matching and a cross-shape algorithm per key, so
 * the true/false dispatch cost is visible apart from the verify rows
 * that bundle it with base building and crypto.
 *
 * Fixture caliber: the shared six-shape set from
 * {@link keyShapeFixtures}, generated once outside timing; the match
 * matrix is hand-pinned in {@link keyShapeExpectations} and re-checked
 * on every measured pass. Outside timing, an unknown algorithm matches
 * no key. Zero network, zero randomness, no wall-clock assertions.
 */
function benchmarkAlgMatchesKeyShape(): number {
  const keys = keyShapeFixtures();
  const expected = keyShapeExpectations(keys);
  if (algMatchesKeyShape("ed448", keys.ed25519))
    throw new Error(
      "benchmark self-check failed: unknown alg ed448 matched an ed25519 key",
    );
  return measure(() => {
    for (const e of expected) {
      if (!algMatchesKeyShape(e.alg, e.key))
        throw new Error(
          `benchmark self-check failed: algMatchesKeyShape(${e.alg}, ${e.name}) was false (expected true)`,
        );
      if (algMatchesKeyShape(e.mismatchAlg, e.key))
        throw new Error(
          `benchmark self-check failed: algMatchesKeyShape(${e.mismatchAlg}, ${e.name}) was true (expected false)`,
        );
    }
  }, ITERATIONS);
}

/**
 * Fixed covered set for the `buildSignatureBase` path — the same
 * set the bench header names for the sign/verify scenarios
 * (`@method @authority @path content-digest`).
 */
const BASE_COMPONENTS = [
  "@method",
  "@authority",
  "@path",
  "content-digest",
] as const;

/** Fixed signature parameters for the base path (no wall clock). */
const BASE_PARAMS: SignatureParams = {
  created: 1_700_000_000,
  keyid: "bench-key",
  alg: "ed25519",
};

/**
 * Fixed request for the base path: the shared bench fixture (same
 * method / URL / body shape as every other path), with the
 * `content-digest` header the covered set resolves — its value is
 * the pinned sha-512 wire value of the fixture body from
 * DIGEST_EXPECTED above, written out literally here.
 */
const BASE_REQUEST: RequestLike = {
  method: fixture.method,
  url: fixture.url,
  headers: {
    "content-type": "application/json",
    "content-digest":
      "sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
  },
  body: fixture.body,
};

/**
 * Hand-written expected signature base for BASE_REQUEST /
 * BASE_COMPONENTS / BASE_PARAMS — written out literally from the
 * RFC 9421 §2.5 rules (one `"id": value` line per covered component:
 * method uppercased, authority lowercased host, path alone, the
 * digest header value verbatim; then the `@signature-params` line
 * with parameters in created / keyid / alg order), in the same
 * hand-pinned style as the golden vector in test/golden.test.ts.
 * Never derived from `buildSignatureBase` at bench time.
 */
const BASE_EXPECTED =
  `"@method": POST\n` +
  `"@authority": api.example.com\n` +
  `"@path": /v1/payments\n` +
  `"content-digest": sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:\n` +
  `"@signature-params": ("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="bench-key";alg="ed25519"`;

/**
 * `buildSignatureBase` steady state: the pure string-building step
 * every sign and verify pays before any cryptography — resolving
 * each covered component against the fixture request and
 * serializing the `"@signature-params"` line. Isolated here so a
 * reader can see what base construction costs on its own and how
 * much of a sign/verify number is cryptography versus base
 * building. Self-check outside timing: the built base must equal
 * BASE_EXPECTED byte-for-byte; the measured loop re-pins the full
 * text on every call. Zero network, zero randomness, no wall-clock
 * assertions.
 */
function benchmarkBuildSignatureBase(): number {
  const actual = buildSignatureBase(
    [...BASE_COMPONENTS],
    BASE_REQUEST,
    BASE_PARAMS,
  );
  if (actual !== BASE_EXPECTED)
    throw new Error(
      `benchmark self-check failed: buildSignatureBase gave ${JSON.stringify(actual)} ` +
        `(expected ${JSON.stringify(BASE_EXPECTED)})`,
    );
  return measure(() => {
    const base = buildSignatureBase(
      [...BASE_COMPONENTS],
      BASE_REQUEST,
      BASE_PARAMS,
    );
    if (base !== BASE_EXPECTED)
      throw new Error(
        "benchmark self-check failed: buildSignatureBase diverged from the pinned base text",
      );
  }, ITERATIONS);
}

/** Fixed `created` for the signRequest fixture (no wall clock). */
const SIGNREQ_CREATED = 1_700_000_000;
/**
 * Hand-pinned label expectation for the signRequest path — written
 * here as a literal, independently of the sign call below (which
 * omits `label`, so the value on the wire is the library's default
 * `sig1`): changing this expectation alone must fail the bench.
 */
const SIGNREQ_EXPECTED_LABEL = "sig1";
/**
 * Hand-pinned full `signature-input` value for the signRequest
 * fixture — written out literally from the RFC 9421 §2.3
 * serialization (the fixed four covered components named in the
 * bench header, parameters in created / keyid / alg order), in
 * the same hand-pinned style as BASE_EXPECTED above. Never
 * derived from `signRequest` at bench time.
 */
const SIGNREQ_EXPECTED_INPUT =
  'sig1=("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="bench-key";alg="ed25519"';
/**
 * Pinned failure code for the tampered signRequest fixture —
 * written here as a literal, from the verify contract: changing
 * the body after signing leaves the signature itself intact but
 * breaks the covered `content-digest`, so the code is
 * BODY_DIGEST_MISMATCH (the same pin the CLI demo's curve
 * segments and the ecdsa test suites use for a one-byte body
 * tamper).
 */
const SIGNREQ_TAMPERED_CODE = "BODY_DIGEST_MISMATCH";
/** Tampered body for the signRequest fixture: amount 100 -> 101. */
const SIGNREQ_TAMPERED_BODY = JSON.stringify({
  amount: 101,
  currency: "USD",
});

/**
 * Fixed fixture for the `signRequest` end-to-end path: one
 * ed25519 key pair generated once at bench start (outside
 * timing; the key is random per bench run, but nothing measured
 * or asserted depends on its value — ed25519 signing is
 * deterministic per key/message, and the only pinned wire
 * shapes are the label, the `signature-input` value and the
 * 64-byte signature length), signing the shared fixture with
 * `created` pinned at SIGNREQ_CREATED and verifying at
 * created+60 — no wall clock, zero network.
 */
function buildSignRequestFixture(): {
  signOpts: Parameters<typeof signRequest>[1];
  verifyOpts: {
    key: ReturnType<typeof generateEd25519KeyPair>["publicKey"];
    now: number;
  };
} {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  return {
    signOpts: {
      keyId: "bench-key",
      alg: "ed25519",
      key: privateKey,
      created: SIGNREQ_CREATED,
    },
    verifyOpts: { key: publicKey, now: SIGNREQ_CREATED + 60 },
  };
}

/**
 * Shape checks every signed output of the signRequest fixture
 * must pass, on the outside-timing pass and on every measured
 * pass alike: both signature headers present, the
 * `signature-input` value equal to the hand-pinned
 * SIGNREQ_EXPECTED_INPUT byte-for-byte, the label list exactly
 * [SIGNREQ_EXPECTED_LABEL], the `content-digest` header equal
 * to the pinned fixture digest carried by BASE_REQUEST, and the
 * `signature` value a single `sig1=:base64:` member decoding to
 * the 64 bytes an ed25519 signature occupies. No key or
 * signature bytes are ever printed.
 */
function checkSignedShape(signed: SignedHttpRequest, label: string): void {
  const input = signed.headers["signature-input"];
  const signature = signed.headers["signature"];
  if (typeof input !== "string" || typeof signature !== "string")
    throw new Error(
      `benchmark self-check failed (${label}): signRequest output is missing a signature header`,
    );
  if (input !== SIGNREQ_EXPECTED_INPUT)
    throw new Error(
      `benchmark self-check failed (${label}): signature-input ${JSON.stringify(input)} ` +
        `(expected ${JSON.stringify(SIGNREQ_EXPECTED_INPUT)})`,
    );
  const labels = listSignatureLabels(input);
  if (labels.length !== 1 || labels[0] !== SIGNREQ_EXPECTED_LABEL)
    throw new Error(
      `benchmark self-check failed (${label}): labels ${JSON.stringify(labels)} ` +
        `(expected ["${SIGNREQ_EXPECTED_LABEL}"])`,
    );
  if (signed.headers["content-digest"] !== BASE_REQUEST.headers["content-digest"])
    throw new Error(
      `benchmark self-check failed (${label}): content-digest diverged from the pinned fixture digest`,
    );
  const m = /^sig1=:([A-Za-z0-9+/=]+):$/.exec(signature);
  if (m === null || Buffer.from(m[1]!, "base64").length !== 64)
    throw new Error(
      `benchmark self-check failed (${label}): signature is not a single 64-byte ed25519 member`,
    );
}

/**
 * Exhaustive outside-timing assertion for the signRequest
 * fixture: a fresh signed request passes the shape checks, is
 * verified by `verifyRequest` with the pinned identity (label /
 * keyid / alg), and the same request with its body tampered by
 * one byte (amount 100 -> 101, the demo/test tamper shape) is
 * rejected with the pinned SIGNREQ_TAMPERED_CODE.
 */
function assertSignRequestFixture(
  fx: ReturnType<typeof buildSignRequestFixture>,
): void {
  const signed = signRequest(fixture, fx.signOpts);
  checkSignedShape(signed, "outside timing");
  const verified = verifyRequest(signed, fx.verifyOpts);
  if (
    !verified.ok ||
    verified.label !== SIGNREQ_EXPECTED_LABEL ||
    verified.keyId !== "bench-key" ||
    verified.alg !== "ed25519"
  )
    throw new Error(
      `benchmark self-check failed: verifyRequest(signRequest) gave ${JSON.stringify(verified)}`,
    );
  const tampered: SignedHttpRequest = { ...signed, body: SIGNREQ_TAMPERED_BODY };
  const rejected = verifyRequest(tampered, fx.verifyOpts);
  if (rejected.ok || rejected.code !== SIGNREQ_TAMPERED_CODE)
    throw new Error(
      `benchmark self-check failed: tampered signRequest output gave ${JSON.stringify(rejected)} ` +
        `(expected code ${SIGNREQ_TAMPERED_CODE})`,
    );
}

/**
 * `signRequest` end-to-end steady state: one measured call is
 * one complete signing of the shared fixture — signature-base
 * construction, the ed25519 cryptography and the
 * `signature-input` / `signature` header serialization — the
 * total a signer pays per request, isolated as its own checked
 * row. The per-algorithm scenario rows at the top of the bench
 * also time `signRequest`, but they discard the output
 * unchecked; here every measured pass re-pins the full output
 * shape (see checkSignedShape), and the verify / tamper
 * assertions run exhaustively outside timing (in the
 * PEM-round-trip row's style, so the measured number stays the
 * sign cost alone, not a sign+verify pair). Zero network, the
 * only randomness is the one key pair generated outside timing,
 * no wall-clock assertions, no key bytes printed.
 */
function benchmarkSignRequest(): number {
  const fx = buildSignRequestFixture();
  assertSignRequestFixture(fx);
  return measure(() => {
    const signed = signRequest(fixture, fx.signOpts);
    checkSignedShape(signed, "measured pass");
  }, ITERATIONS);
}

/**
 * Fixed dual-label wire fixture for the standalone-parser paths —
 * written out literally here, NOT produced by `signRequest` at
 * bench time, so the expected parse shapes pinned below are
 * checked against the wire text itself:
 * - `signature-input`: two members. `merchant` covers
 *   `@method @authority @path content-digest` with parameters
 *   created=1700000000, keyid="merchant-key", alg="ed25519",
 *   nonce="bench-nonce" (no expires). `gateway` covers
 *   `@method @authority content-type` with parameters
 *   created=1700000060, expires=1700003600, keyid="gateway-key",
 *   alg="hmac-sha256" (no nonce).
 * - `signature`: the `merchant` member is the base64 of the 16
 *   bytes 0,1,…,15; the `gateway` member is the base64 of the
 *   11 ASCII bytes `hello-world`. Neither value is a real
 *   signature — the parsers never verify, they only decode.
 */
const PARSER_INPUT =
  'merchant=("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="merchant-key";alg="ed25519";nonce="bench-nonce", ' +
  'gateway=("@method" "@authority" "content-type");created=1700000060;expires=1700003600;keyid="gateway-key";alg="hmac-sha256"';
const PARSER_SIG =
  "merchant=:AAECAwQFBgcICQoLDA0ODw==:, gateway=:aGVsbG8td29ybGQ=:";

/** Hand-pinned parse shapes for the fixture above. */
const PARSER_EXPECTED_LABELS = ["merchant", "gateway"] as const;
const PARSER_EXPECTED_MERCHANT_COMPONENTS = [
  "@method",
  "@authority",
  "@path",
  "content-digest",
] as const;
const PARSER_EXPECTED_GATEWAY_COMPONENTS = [
  "@method",
  "@authority",
  "content-type",
] as const;
const PARSER_EXPECTED_MERCHANT_BYTES = Buffer.from([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
]);
const PARSER_EXPECTED_GATEWAY_BYTES = Buffer.from("hello-world", "utf8");

/**
 * Hand-pinned malformed set for the standalone parsers: every entry
 * must throw, with a message containing the pinned substring.
 * (The two `parseSignatureField` shape cases report "not present"
 * because that parser's only failure mode is finding no
 * `:base64:` member for the label — pinned as its actual contract.)
 */
const PARSER_MALFORMED: ReadonlyArray<{
  name: string;
  run: () => unknown;
  message: string;
}> = [
  {
    name: "listSignatureLabels empty value",
    run: () => listSignatureLabels(""),
    message: "malformed Signature-Input member",
  },
  {
    name: "listSignatureLabels trailing empty member",
    run: () => listSignatureLabels('sig1=("@method");created=1, ,'),
    message: "malformed Signature-Input member",
  },
  {
    name: "parseSignatureInput unknown label",
    run: () => parseSignatureInput(PARSER_INPUT, "missing"),
    message: "not present in Signature-Input",
  },
  {
    name: "parseSignatureInput unterminated inner list",
    run: () => parseSignatureInput('sig1=("a"', "sig1"),
    message: "unterminated inner list",
  },
  {
    name: "parseSignatureInput missing inner list",
    run: () => parseSignatureInput('sig1="a";created=1', "sig1"),
    message: "expected inner list",
  },
  {
    name: "parseSignatureField unknown label",
    run: () => parseSignatureField(PARSER_SIG, "missing"),
    message: "not present in Signature field",
  },
  {
    name: "parseSignatureField non-base64 member value",
    run: () => parseSignatureField("merchant=:!!!:", "merchant"),
    message: "not present in Signature field",
  },
  {
    name: "parseSignatureField member without colons",
    run: () => parseSignatureField("merchant=aGk=", "merchant"),
    message: "not present in Signature field",
  },
];

function assertParserComponents(
  actual: readonly string[],
  expected: readonly string[],
  what: string,
): void {
  if (
    actual.length !== expected.length ||
    actual.some((v, i) => v !== expected[i])
  )
    throw new Error(
      `benchmark self-check failed: ${what} parsed to ${JSON.stringify(actual)} ` +
        `(expected ${JSON.stringify(expected)})`,
    );
}

/**
 * Outside-timing self-checks for the standalone-parser fixture:
 * the label list, both members' component lists and every pinned
 * parameter, both members' decoded bytes, and the whole malformed
 * set (each entry must throw with its pinned message substring).
 */
function assertParserFixture(): void {
  const labels = listSignatureLabels(PARSER_INPUT);
  assertParserComponents(labels, PARSER_EXPECTED_LABELS, "label list");

  const merchant = parseSignatureInput(PARSER_INPUT, "merchant");
  if (merchant.label !== "merchant")
    throw new Error("benchmark self-check failed: merchant label mismatch");
  assertParserComponents(
    merchant.componentIds,
    PARSER_EXPECTED_MERCHANT_COMPONENTS,
    "merchant components",
  );
  if (
    merchant.params.created !== 1700000000 ||
    merchant.params.keyid !== "merchant-key" ||
    merchant.params.alg !== "ed25519" ||
    merchant.params.nonce !== "bench-nonce" ||
    merchant.params.expires !== undefined
  )
    throw new Error(
      `benchmark self-check failed: merchant params ${JSON.stringify(merchant.params)}`,
    );

  const gateway = parseSignatureInput(PARSER_INPUT, "gateway");
  if (gateway.label !== "gateway")
    throw new Error("benchmark self-check failed: gateway label mismatch");
  assertParserComponents(
    gateway.componentIds,
    PARSER_EXPECTED_GATEWAY_COMPONENTS,
    "gateway components",
  );
  if (
    gateway.params.created !== 1700000060 ||
    gateway.params.expires !== 1700003600 ||
    gateway.params.keyid !== "gateway-key" ||
    gateway.params.alg !== "hmac-sha256" ||
    gateway.params.nonce !== undefined
  )
    throw new Error(
      `benchmark self-check failed: gateway params ${JSON.stringify(gateway.params)}`,
    );

  if (!parseSignatureField(PARSER_SIG, "merchant").equals(PARSER_EXPECTED_MERCHANT_BYTES))
    throw new Error(
      "benchmark self-check failed: merchant signature bytes mismatch",
    );
  if (!parseSignatureField(PARSER_SIG, "gateway").equals(PARSER_EXPECTED_GATEWAY_BYTES))
    throw new Error(
      "benchmark self-check failed: gateway signature bytes mismatch",
    );

  for (const bad of PARSER_MALFORMED) {
    let thrown: unknown;
    try {
      bad.run();
    } catch (e) {
      thrown = e;
    }
    if (!(thrown instanceof Error) || !thrown.message.includes(bad.message))
      throw new Error(
        `benchmark self-check failed: ${bad.name} did not throw "${bad.message}" ` +
          `(got ${thrown instanceof Error ? JSON.stringify(thrown.message) : "no throw"})`,
      );
  }
}

/**
 * Standalone-parser steady states: each measured call runs ONE of
 * the three parsers over the valid dual-label fixture above (the
 * three are reported as separate rows, matching the table) and
 * re-pins the core of its expected result on every call. This is
 * the pre-screening work a gateway does before any cryptography —
 * splitting labels, parsing one member's covered components and
 * parameters, decoding one member's signature bytes — isolated
 * from the end-to-end `verifyRequest` paths that bundle it with
 * base building and crypto. Zero network, zero randomness, no
 * wall-clock assertions.
 */
function benchmarkListSignatureLabels(): number {
  assertParserFixture();
  return measure(() => {
    const labels = listSignatureLabels(PARSER_INPUT);
    if (
      labels.length !== 2 ||
      labels[0] !== "merchant" ||
      labels[1] !== "gateway"
    )
      throw new Error(
        "benchmark self-check failed: listSignatureLabels diverged from the pinned labels",
      );
  }, ITERATIONS);
}

function benchmarkParseSignatureInput(): number {
  assertParserFixture();
  return measure(() => {
    const parsed = parseSignatureInput(PARSER_INPUT, "merchant");
    if (
      parsed.componentIds.length !== 4 ||
      parsed.componentIds[3] !== "content-digest" ||
      parsed.params.created !== 1700000000 ||
      parsed.params.keyid !== "merchant-key" ||
      parsed.params.nonce !== "bench-nonce"
    )
      throw new Error(
        "benchmark self-check failed: parseSignatureInput diverged from the pinned shape",
      );
  }, ITERATIONS);
}

function benchmarkParseSignatureField(): number {
  assertParserFixture();
  return measure(() => {
    const bytes = parseSignatureField(PARSER_SIG, "merchant");
    if (!bytes.equals(PARSER_EXPECTED_MERCHANT_BYTES))
      throw new Error(
        "benchmark self-check failed: parseSignatureField diverged from the pinned bytes",
      );
  }, ITERATIONS);
}

/**
 * Fixed corpus for the `canonicalizeStructuredFieldValue` path —
 * six values written out literally here, covering the three shapes
 * the function tries (Dictionary, then List, then Item) and the
 * normalization boundaries a gateway's `;sf` values actually hit.
 * Every expected serialization is hand-pinned below from the
 * RFC 8941 §4 strict-serialization rules (and matches the values
 * pinned independently in test/sfComponent.test.ts) — never
 * derived from `canonicalizeStructuredFieldValue` at bench time:
 * - dict-decimal: a Dictionary whose second member is a Decimal —
 *   decimals serialize with exactly three fractional digits
 *   (`1.5` → `1.500`); the Integer member is already canonical.
 * - dict-params-inner-list: a Dictionary with sloppy spacing,
 *   member parameters, and an Inner List — separators collapse
 *   to `, ` between members and `;` with no space before each
 *   parameter, inner-list items join with a single space.
 * - list-strings: a List of two Strings — the member separator
 *   collapses to `, ` regardless of the wire spacing.
 * - item-decimal: a lone Decimal Item — same three-digit rule.
 * - item-leading-zero-int: a lone Integer Item with leading
 *   zeros — integers serialize as the bare number (`007` → `7`).
 * - dict-byte-sequence: a Dictionary member holding a Byte
 *   Sequence with a Boolean parameter — the base64 is re-encoded
 *   canonically (this value is already canonical, so input and
 *   expectation coincide) and `?0` stays `?0`.
 */
const SF_FIXTURE: ReadonlyArray<{
  name: string;
  input: string;
  expected: string;
}> = [
  {
    name: "dict-decimal",
    input: "limit=1500, remaining=1.5",
    expected: "limit=1500, remaining=1.500",
  },
  {
    name: "dict-params-inner-list",
    input: "a=1,  b=2;x=1;  y=2, c=(a   b  c)",
    expected: "a=1, b=2;x=1;y=2, c=(a b c)",
  },
  {
    name: "list-strings",
    input: '"a" ,  "b"',
    expected: '"a", "b"',
  },
  {
    name: "item-decimal",
    input: "1.5",
    expected: "1.500",
  },
  {
    name: "item-leading-zero-int",
    input: "007",
    expected: "7",
  },
  {
    name: "dict-byte-sequence",
    input: "sig=:aGVsbG8=:;x=?0",
    expected: "sig=:aGVsbG8=:;x=?0",
  },
];

/**
 * `canonicalizeStructuredFieldValue` steady state: one measured
 * call is one pass over the whole six-value SF_FIXTURE corpus
 * (6 canonicalizations per op) — the parse-as-Dictionary/List/Item
 * plus strict-reserialize work every `;sf` covered component pays
 * on the signer and the verifier, isolated from the end-to-end
 * `;sf` verify path that bundles it with base building and
 * cryptography. Self-checks: every corpus entry is verified
 * against its hand-pinned expectation outside timing first, and
 * the measured loop re-pins every entry's result on every pass.
 * Zero network, zero randomness, no wall-clock assertions.
 */
function benchmarkCanonicalizeStructuredFieldValue(): number {
  for (const entry of SF_FIXTURE) {
    const actual = canonicalizeStructuredFieldValue(entry.input);
    if (actual !== entry.expected)
      throw new Error(
        `benchmark self-check failed: ${entry.name} canonicalized to ${JSON.stringify(actual)} ` +
          `(expected ${JSON.stringify(entry.expected)})`,
      );
  }
  return measure(() => {
    for (const entry of SF_FIXTURE) {
      const actual = canonicalizeStructuredFieldValue(entry.input);
      if (actual !== entry.expected)
        throw new Error(
          `benchmark self-check failed: ${entry.name} canonicalization diverged from the pinned serialization`,
        );
    }
  }, ITERATIONS);
}

/**
 * Fixed corpus for the `;sf` type-registry path — eight values, each
 * carrying the registered type a gateway would pin for that field
 * (see `structuredFieldTypes`, backlog #839), chosen so the two
 * routes under comparison agree on the serialization while
 * differing in the work paid:
 * - dictionary values resolve on the first trial attempt under the
 *   default order, so both routes pay one parse.
 * - list values fail the Dictionary trial first, then succeed as
 *   List — the default route pays two attempts, the registry route
 *   pays one.
 * - item values are the ambiguous cases: a bare token resolves as
 *   a Dictionary bare key under the default order, while a lone
 *   decimal and a leading-zero integer resolve as single-member
 *   Lists — the registry pins the field's true Item type and
 *   skips the trial order entirely, landing on the same
 *   serialization.
 * Every expected serialization is hand-pinned from the RFC 8941
 * §4 strict-serialization rules and matches the values pinned
 * independently in test/structuredFieldTypes.test.ts — never
 * derived from either canonicalizer at bench time. A registered
 * type that does not fit its value fails closed: `a=1` registered
 * as "list" throws (asserted outside timing below), so a
 * corrupted registry entry aborts the bench run instead of
 * silently timing a wrong result.
 */
const SF_REGISTRY_FIXTURE: ReadonlyArray<{
  name: string;
  input: string;
  registryType: StructuredFieldType;
  expected: string;
}> = [
  {
    name: "dict-decimal",
    input: "limit=1500, remaining=1.5",
    registryType: "dictionary",
    expected: "limit=1500, remaining=1.500",
  },
  {
    name: "dict-params-inner-list",
    input: "a=1,  b=2;x=1;  y=2, c=(a   b  c)",
    registryType: "dictionary",
    expected: "a=1, b=2;x=1;y=2, c=(a b c)",
  },
  {
    name: "list-strings",
    input: '"a" ,  "b"',
    registryType: "list",
    expected: '"a", "b"',
  },
  {
    name: "list-inner",
    input: "(a b c)",
    registryType: "list",
    expected: "(a b c)",
  },
  {
    name: "item-decimal",
    input: "1.5",
    registryType: "item",
    expected: "1.500",
  },
  {
    name: "item-token",
    input: "a",
    registryType: "item",
    expected: "a",
  },
  {
    name: "item-leading-zero-int",
    input: "007",
    registryType: "item",
    expected: "7",
  },
  {
    name: "dict-byte-sequence",
    input: "sig=:aGVsbG8=:;x=?0",
    registryType: "dictionary",
    expected: "sig=:aGVsbG8=:;x=?0",
  },
];

/**
 * Shared self-check for both `;sf` registry-corpus rows: every
 * entry must canonicalize to its pinned expectation under BOTH
 * routes (default trial order and direct registry parse), and a
 * value registered under a type that does not fit it must fail
 * closed. Run outside timing by both benchmark functions, so a
 * corrupted registry entry aborts the bench run before any
 * number is printed.
 */
function checkSfRegistryFixture(): void {
  for (const entry of SF_REGISTRY_FIXTURE) {
    const viaTrial = canonicalizeStructuredFieldValue(entry.input);
    if (viaTrial !== entry.expected)
      throw new Error(
        `benchmark self-check failed: ${entry.name} trial-order canonicalized to ${JSON.stringify(viaTrial)} ` +
          `(expected ${JSON.stringify(entry.expected)})`,
      );
    const viaRegistry = canonicalizeStructuredFieldValueAs(
      entry.input,
      entry.registryType,
    );
    if (viaRegistry !== entry.expected)
      throw new Error(
        `benchmark self-check failed: ${entry.name} registry canonicalized to ${JSON.stringify(viaRegistry)} ` +
          `(expected ${JSON.stringify(entry.expected)})`,
      );
  }
  let wrongTypeThrown: unknown;
  try {
    canonicalizeStructuredFieldValueAs("a=1", "list");
  } catch (e) {
    wrongTypeThrown = e;
  }
  if (
    !(wrongTypeThrown instanceof Error) ||
    !wrongTypeThrown.message.includes("not a valid List")
  )
    throw new Error(
      "benchmark self-check failed: wrong ;sf registry type did not fail closed",
    );
}

/**
 * Default trial order over the registry corpus: one measured call
 * is one pass over all eight SF_REGISTRY_FIXTURE values (8
 * canonicalizations per op), each paying the Dictionary-then-List-
 * then-Item trial sequence. Self-checked outside timing by
 * {@link checkSfRegistryFixture} and re-pinned on every pass.
 */
function benchmarkCanonicalizeStructuredFieldValueRegistryCorpus(): number {
  checkSfRegistryFixture();
  return measure(() => {
    for (const entry of SF_REGISTRY_FIXTURE) {
      const actual = canonicalizeStructuredFieldValue(entry.input);
      if (actual !== entry.expected)
        throw new Error(
          `benchmark self-check failed: ${entry.name} trial-order canonicalization diverged from the pinned serialization`,
        );
    }
  }, ITERATIONS);
}

/**
 * Direct registry parse over the same corpus: one measured call
 * is one pass over all eight SF_REGISTRY_FIXTURE values (8
 * canonicalizations per op), each paying exactly one parse under
 * its registered type — no failed trial attempts. The gap to the
 * trial-order row above is the registry's saved work. Self-checked
 * outside timing by {@link checkSfRegistryFixture} and re-pinned
 * on every pass; a corrupted registered type throws in the
 * self-check, so the row can never silently time a wrong parse.
 */
function benchmarkCanonicalizeStructuredFieldValueAsRegistry(): number {
  checkSfRegistryFixture();
  return measure(() => {
    for (const entry of SF_REGISTRY_FIXTURE) {
      const actual = canonicalizeStructuredFieldValueAs(
        entry.input,
        entry.registryType,
      );
      if (actual !== entry.expected)
        throw new Error(
          `benchmark self-check failed: ${entry.name} registry canonicalization diverged from the pinned serialization`,
        );
    }
  }, ITERATIONS);
}

/**
 * Fixed corpus for the `serializeDictionaryMemberValue` path —
 * one multi-member Dictionary value written out literally here,
 * plus a fixed six-key extraction set covering the member shapes
 * a gateway's `;key` components actually select. Every expected
 * serialization is hand-pinned below from the RFC 8941 §4.1.2
 * member-serialization rules — the member value WITHOUT its
 * Dictionary key, parameters still attached — and matches the
 * values pinned independently in test/keyComponent.test.ts (the
 * `a` / `b` / `c` / `d` members of its DICT fixture and the
 * `n=1.5` decimal case) and test/sfComponent.test.ts (the Byte
 * Sequence member's canonical form) — never derived from
 * `serializeDictionaryMemberValue` at bench time:
 * - a: an Integer member, already canonical → `1`.
 * - b: a member carrying parameters → `2;x=1;y=2` (the
 *   parameters stay attached to the extracted member value).
 * - n: a Decimal member → `1.500` (exactly three fractional
 *   digits, the same rule the `;sf` corpus pins).
 * - sig: a Byte Sequence member with a Boolean parameter →
 *   `:aGVsbG8=:;x=?0` (base64 re-encoded canonically).
 * - c: an Inner List member → `(a b c)`.
 * - d: a bare key — a Boolean-true member serializes as `?1`,
 *   the key itself is not included.
 */
const DICT_MEMBER_VALUE =
  "a=1, b=2;x=1;y=2, n=1.5, sig=:aGVsbG8=:;x=?0, c=(a b c), d";
const DICT_MEMBER_FIXTURE: ReadonlyArray<{
  key: string;
  expected: string;
}> = [
  { key: "a", expected: "1" },
  { key: "b", expected: "2;x=1;y=2" },
  { key: "n", expected: "1.500" },
  { key: "sig", expected: ":aGVsbG8=:;x=?0" },
  { key: "c", expected: "(a b c)" },
  { key: "d", expected: "?1" },
];

/**
 * `serializeDictionaryMemberValue` steady state: one measured
 * call is one pass over the whole fixed key set (6 extractions
 * per op, each re-parsing the whole Dictionary value — that is
 * the function's actual contract, there is no incremental API)
 * — the single-member extraction every `;key` covered component
 * pays on the signer and the verifier, isolated from the
 * end-to-end `;key` verify path and from the whole-value
 * `canonicalizeStructuredFieldValue` path above, whose cost
 * covers reserializing every member rather than one. Self-checks:
 * every fixture entry is verified against its hand-pinned
 * expectation outside timing first, a missing key (`zzz`) must
 * throw "not present" outside timing, and the measured loop
 * re-pins every entry's result on every pass. Zero network, zero
 * randomness, no wall-clock assertions.
 */
function benchmarkSerializeDictionaryMemberValue(): number {
  for (const entry of DICT_MEMBER_FIXTURE) {
    const actual = serializeDictionaryMemberValue(
      DICT_MEMBER_VALUE,
      entry.key,
    );
    if (actual !== entry.expected)
      throw new Error(
        `benchmark self-check failed: member ${entry.key} serialized to ${JSON.stringify(actual)} ` +
          `(expected ${JSON.stringify(entry.expected)})`,
      );
  }
  let missingThrown: unknown;
  try {
    serializeDictionaryMemberValue(DICT_MEMBER_VALUE, "zzz");
  } catch (e) {
    missingThrown = e;
  }
  if (
    !(missingThrown instanceof Error) ||
    !missingThrown.message.includes("not present")
  )
    throw new Error(
      `benchmark self-check failed: missing key did not throw "not present" ` +
        `(got ${missingThrown instanceof Error ? JSON.stringify(missingThrown.message) : "no throw"})`,
    );
  return measure(() => {
    for (const entry of DICT_MEMBER_FIXTURE) {
      const actual = serializeDictionaryMemberValue(
        DICT_MEMBER_VALUE,
        entry.key,
      );
      if (actual !== entry.expected)
        throw new Error(
          `benchmark self-check failed: member ${entry.key} extraction diverged from the pinned serialization`,
        );
    }
  }, ITERATIONS);
}

/**
 * Fixed corpus for the `serializeSignatureParams` path — five
 * (componentIds, params) cases spanning zero to four covered
 * components and parameter sets from three members up to all
 * six. Every expected serialization is hand-pinned below from
 * the serializer's contract — the inner list is the covered
 * component ids in canonical wire form (quoted base, then
 * `;req` / `;tr` / `;name=` / `;key=` parameters), followed by
 * the signature parameters in the fixed order created, expires,
 * keyid, alg, nonce, tag, with string values quoted and
 * backslash / quote characters escaped — and matches values
 * pinned independently elsewhere in the suite — never derived
 * from `serializeSignatureParams` at bench time:
 * - empty: no covered components, created + keyid + nonce —
 *   exactly the RFC 9421 §B.2.1 `@signature-params` value pinned
 *   in test/rfc9421AppendixB.test.ts.
 * - golden: the shared four components with created + keyid +
 *   alg — the `@signature-params` line pinned in
 *   test/golden.test.ts.
 * - full: the same four components with all six parameters set
 *   (expires sits between created and keyid, tag last).
 * - parameterized: four component ids carrying `;req`, `;tr`,
 *   `;name="amount"` and `;key="b"` — each member's canonical
 *   form matches the pins in the `;req` / `;tr` /
 *   `@query-param` / `;key` component tests.
 * - escaped: a nonce carrying a quote and a backslash
 *   (`a"b\c d`) serializes with both escaped, matching the
 *   wire form pinned in test/nonce.test.ts.
 */
const SIG_PARAMS_FIXTURE: ReadonlyArray<{
  name: string;
  componentIds: string[];
  params: SignatureParams;
  expected: string;
}> = [
  {
    name: "empty",
    componentIds: [],
    params: {
      created: 1618884473,
      keyid: "test-key-rsa-pss",
      nonce: "b3k2pp5k7z-50gnwp.yemd",
    },
    expected:
      '();created=1618884473;keyid="test-key-rsa-pss";nonce="b3k2pp5k7z-50gnwp.yemd"',
  },
  {
    name: "golden",
    componentIds: ["@method", "@authority", "@path", "content-digest"],
    params: { created: 1700000000, keyid: "k1", alg: "hmac-sha256" },
    expected:
      '("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="k1";alg="hmac-sha256"',
  },
  {
    name: "full",
    componentIds: ["@method", "@authority", "@path", "content-digest"],
    params: {
      created: 1700000000,
      expires: 1700000300,
      keyid: "demo-key-1",
      alg: "ed25519",
      nonce: "demo-nonce-001",
      tag: "payment-webhook-v1",
    },
    expected:
      '("@method" "@authority" "@path" "content-digest");created=1700000000;expires=1700000300;keyid="demo-key-1";alg="ed25519";nonce="demo-nonce-001";tag="payment-webhook-v1"',
  },
  {
    name: "parameterized",
    componentIds: [
      "@method;req",
      "x-checksum;tr",
      '@query-param;name="amount"',
      'x-dict;key="b"',
    ],
    params: { created: 1700000000, keyid: "k1", alg: "ed25519" },
    expected:
      '("@method";req "x-checksum";tr "@query-param";name="amount" "x-dict";key="b");created=1700000000;keyid="k1";alg="ed25519"',
  },
  {
    name: "escaped",
    componentIds: ["@method"],
    params: {
      created: 1700000000,
      keyid: "k",
      alg: "ed25519",
      nonce: 'a"b\\c d',
    },
    expected:
      '("@method");created=1700000000;keyid="k";alg="ed25519";nonce="a\\"b\\\\c d"',
  },
];

/**
 * `serializeSignatureParams` steady state: one measured call is
 * one pass over the whole fixed corpus (5 serializations per
 * op) — the inner-list-plus-parameters string building every
 * sign/verify pays before any cryptography runs, isolated from
 * the `buildSignatureBase` path above, whose cost additionally
 * covers resolving every covered component's value. Self-checks:
 * every fixture entry is verified against its hand-pinned
 * expectation outside timing first, and the measured loop
 * re-pins every entry's result on every pass. Zero network,
 * zero randomness, no wall-clock assertions.
 */
function benchmarkSerializeSignatureParams(): number {
  for (const entry of SIG_PARAMS_FIXTURE) {
    const actual = serializeSignatureParams(
      entry.componentIds,
      entry.params,
    );
    if (actual !== entry.expected)
      throw new Error(
        `benchmark self-check failed: case ${entry.name} serialized to ${JSON.stringify(actual)} ` +
          `(expected ${JSON.stringify(entry.expected)})`,
      );
  }
  return measure(() => {
    for (const entry of SIG_PARAMS_FIXTURE) {
      const actual = serializeSignatureParams(
        entry.componentIds,
        entry.params,
      );
      if (actual !== entry.expected)
        throw new Error(
          `benchmark self-check failed: case ${entry.name} serialization diverged from the pinned string`,
        );
    }
  }, ITERATIONS);
}

/**
 * Fixed byte tiers for the `generateNonce` path — the two sizes
 * the backlog names: the default 16 bytes (128 bits, the standard
 * nonce strength) and 32 bytes (256 bits). The expected lengths
 * are hand-pinned from the shape test/generateNonce.test.ts pins —
 * 16 bytes -> ceil(128 / 6) = 22 base64url characters, 32 bytes ->
 * ceil(256 / 6) = 43, with no padding — never derived from
 * `generateNonce` at bench time.
 */
const NONCE_TIERS = [
  { bytes: 16, expectedLength: 22 },
  { bytes: 32, expectedLength: 43 },
] as const;
const NONCE_SHAPE = /^[A-Za-z0-9_-]+$/;

function assertNonceShape(
  nonce: string,
  bytes: number,
  expectedLength: number,
): void {
  if (
    nonce.length !== expectedLength ||
    !NONCE_SHAPE.test(nonce) ||
    /[+/=]/.test(nonce)
  )
    throw new Error(
      `benchmark self-check failed: generateNonce(${bytes}) gave ` +
        `${JSON.stringify(nonce)} (expected ${expectedLength} base64url chars)`,
    );
}

/**
 * `generateNonce` steady state: one measured call generates one
 * nonce per fixed tier (2 generations per op) — the default tier
 * is exercised through the no-argument default, the 32-byte tier
 * through the explicit argument. This is the fixed per-request
 * cost an anti-replay signer pays before signing: drawing bytes
 * from the system CSPRNG (`node:crypto` `randomBytes`, so the
 * numbers include entropy-source cost) plus base64url encoding.
 * Self-checks assert morphology only — exact length and the
 * base64url-only character set the generateNonce test pins — on
 * every measured call, and never a specific value: the output is
 * random by design, and that randomness comes only from the
 * function under test itself. Zero network, no wall-clock
 * assertions.
 */
function benchmarkGenerateNonce(): number {
  for (const tier of NONCE_TIERS) {
    const nonce =
      tier.bytes === 16 ? generateNonce() : generateNonce(tier.bytes);
    assertNonceShape(nonce, tier.bytes, tier.expectedLength);
  }
  return measure(() => {
    for (const tier of NONCE_TIERS) {
      const nonce =
        tier.bytes === 16 ? generateNonce() : generateNonce(tier.bytes);
      assertNonceShape(nonce, tier.bytes, tier.expectedLength);
    }
  }, ITERATIONS);
}

/**
 * Fixed algorithm tiers for the `generateHmacSecret` path — the two
 * defaults the backlog names: `hmac-sha256` at its 32-byte floor and
 * `hmac-sha512` at its 64-byte floor (RFC 2104 §3: the key SHOULD be
 * at least as long as the hash output). The expected lengths are
 * hand-pinned from the constants MIN_HMAC_SECRET_BYTES /
 * MIN_HMAC_SHA512_SECRET_BYTES and the shape
 * test/generateHmacSecret.test.ts pins — never derived from
 * `generateHmacSecret` at bench time.
 */
const HMAC_SECRET_TIERS = [
  { alg: "hmac-sha256", expectedLength: 32 },
  { alg: "hmac-sha512", expectedLength: 64 },
] as const;

function assertHmacSecretShape(
  secret: Buffer,
  alg: string,
  expectedLength: number,
): void {
  if (!Buffer.isBuffer(secret) || secret.length !== expectedLength)
    throw new Error(
      `benchmark self-check failed: generateHmacSecret(${JSON.stringify(alg)}) gave ` +
        `${Buffer.isBuffer(secret) ? `${secret.length} bytes` : typeof secret} ` +
        `(expected a Buffer of ${expectedLength} bytes)`,
    );
}

/** Pinned below-floor throw for the explicit-length probe — the exact
 * wording `assertHmacSecretLength` uses on the sign/verify side,
 * written here as a literal from src/keys.ts (same pin as
 * test/generateHmacSecret.test.ts). */
const HMAC_SECRET_BELOW_FLOOR_MESSAGE =
  "assertHmacSecretLength: hmac-sha256 secret must be at least 32 bytes " +
  "(RFC 2104: the key SHOULD be at least as long as the hash output; " +
  "sha-256 → 32 bytes), got 16 bytes";

/**
 * Out-of-timing probes for the `generateHmacSecret` path: an explicit
 * 64-byte hmac-sha256 secret keeps exactly that length, two consecutive
 * draws differ in bytes for each algorithm (fresh randomness, never a
 * cached value), and an explicit length below the floor throws with the
 * same wording the sign/verify side uses for a weak key. These run once
 * before timing, so a broken generator fails the bench fast instead of
 * producing a row of meaningless numbers.
 */
function probeGenerateHmacSecret(): void {
  assertHmacSecretShape(
    generateHmacSecret("hmac-sha256", 64),
    "hmac-sha256",
    64,
  );
  for (const tier of HMAC_SECRET_TIERS) {
    const first = generateHmacSecret(tier.alg);
    const second = generateHmacSecret(tier.alg);
    assertHmacSecretShape(first, tier.alg, tier.expectedLength);
    assertHmacSecretShape(second, tier.alg, tier.expectedLength);
    if (first.equals(second))
      throw new Error(
        `benchmark self-check failed: generateHmacSecret(${JSON.stringify(tier.alg)}) ` +
          `drew identical bytes twice`,
      );
  }
  try {
    generateHmacSecret("hmac-sha256", 16);
  } catch (err) {
    if (
      !(err instanceof Error) ||
      err.message !== HMAC_SECRET_BELOW_FLOOR_MESSAGE
    )
      throw new Error(
        `benchmark self-check failed: generateHmacSecret("hmac-sha256", 16) threw ` +
          `${err instanceof Error ? JSON.stringify(err.message) : String(err)} ` +
          `(expected ${JSON.stringify(HMAC_SECRET_BELOW_FLOOR_MESSAGE)})`,
      );
    return;
  }
  throw new Error(
    'benchmark self-check failed: generateHmacSecret("hmac-sha256", 16) did not throw',
  );
}

/**
 * `generateHmacSecret` steady state: one measured call generates one
 * secret per default tier (2 generations per op) — the default
 * `hmac-sha256` 32-byte secret through the no-argument default and the
 * `hmac-sha512` 64-byte secret through the explicit algorithm. This is
 * the fixed per-provisioning cost a webhook issuer or gateway pays when
 * it mints a fresh HMAC secret for signing or rotation: drawing bytes
 * from the system CSPRNG (`node:crypto` `randomBytes`, so the numbers
 * include entropy-source cost) plus the per-algorithm floor check the
 * generator reuses from the sign/verify side. Self-checks assert shape
 * only — a Buffer of exactly the pinned length — on every measured
 * call, and never a specific value: the output is random by design,
 * and that randomness comes only from the function under test itself.
 * Zero network, no wall-clock assertions.
 */
function benchmarkGenerateHmacSecret(): number {
  probeGenerateHmacSecret();
  return measure(() => {
    for (const tier of HMAC_SECRET_TIERS) {
      const secret =
        tier.alg === "hmac-sha256"
          ? generateHmacSecret()
          : generateHmacSecret(tier.alg);
      assertHmacSecretShape(secret, tier.alg, tier.expectedLength);
    }
  }, ITERATIONS);
}

/**
 * Fixed key-pair tiers for the `generate*KeyPair` path — the two
 * generators the backlog names: ed25519 (the default signing key
 * for new deployments) and NIST P-256 (the `ecdsa-p256-sha256`
 * curve). The expected public-key JWK `kty` / `crv` are hand-pinned
 * from the shapes `node:crypto` exports for these curves and the
 * shape test/jwk.test.ts pins — never derived from the generators
 * at bench time.
 */
const KEY_PAIR_TIERS = [
  {
    name: "ed25519",
    generate: generateEd25519KeyPair,
    kty: "OKP",
    crv: "Ed25519",
  },
  {
    name: "ecdsa-p256-sha256",
    generate: generateP256KeyPair,
    kty: "EC",
    crv: "P-256",
  },
] as const;

/** Public-key JWK coordinates a freshness check compares. */
interface KeyPairCoordinates {
  x: string;
  y: string | undefined;
}

function assertKeyPairShape(
  pair: ReturnType<typeof generateEd25519KeyPair>,
  expectedKty: string,
  expectedCrv: string,
): KeyPairCoordinates {
  if (pair.publicKey.type !== "public" || pair.privateKey.type !== "private")
    throw new Error(
      `benchmark self-check failed: key pair has public type ${JSON.stringify(pair.publicKey.type)} ` +
        `and private type ${JSON.stringify(pair.privateKey.type)} (expected "public" / "private")`,
    );
  const jwk = pair.publicKey.export({ format: "jwk" });
  if (jwk.kty !== expectedKty || jwk.crv !== expectedCrv)
    throw new Error(
      `benchmark self-check failed: public-key JWK gave kty ${JSON.stringify(jwk.kty)} / ` +
        `crv ${JSON.stringify(jwk.crv)} (expected ${expectedKty} / ${expectedCrv})`,
    );
  if (
    typeof jwk.x !== "string" ||
    jwk.x.length === 0 ||
    (expectedKty === "EC" &&
      (typeof jwk.y !== "string" || jwk.y.length === 0))
  )
    throw new Error(
      `benchmark self-check failed: public-key JWK for ${expectedKty} / ${expectedCrv} is missing coordinates`,
    );
  return { x: jwk.x, y: jwk.y };
}

function assertKeyPairCoordinatesDiffer(
  name: string,
  first: KeyPairCoordinates,
  second: KeyPairCoordinates,
): void {
  if (first.x === second.x && first.y === second.y)
    throw new Error(
      `benchmark self-check failed: ${name} key generation drew identical public coordinates twice`,
    );
}

/**
 * Out-of-timing probes for the `generate*KeyPair` path: the shape
 * half for the two timed tiers (fails fast before timing), the
 * freshness half for all four generators (two consecutive
 * generations differ in public coordinates), and the P-384 / P-521
 * shape half the timed row does not cover (same `kty` / `crv`
 * verbatim pin as the timed tiers). These run once before timing,
 * so a broken generator fails the bench fast instead of producing
 * a row of meaningless numbers.
 */
function probeGenerateKeyPairs(): void {
  for (const tier of KEY_PAIR_TIERS) {
    const first = assertKeyPairShape(tier.generate(), tier.kty, tier.crv);
    const second = assertKeyPairShape(tier.generate(), tier.kty, tier.crv);
    assertKeyPairCoordinatesDiffer(tier.name, first, second);
  }
  for (const [name, generate, crv] of [
    ["ecdsa-p384-sha384", generateP384KeyPair, "P-384"],
    ["ecdsa-p521-sha512", generateP521KeyPair, "P-521"],
  ] as const) {
    const first = assertKeyPairShape(generate(), "EC", crv);
    const second = assertKeyPairShape(generate(), "EC", crv);
    assertKeyPairCoordinatesDiffer(name, first, second);
  }
}

/**
 * `generateEd25519KeyPair` / `generateP256KeyPair` steady state: one
 * measured call generates one key pair per tier (2 generations per
 * op) — the fixed per-provisioning cost a signer pays when it mints
 * a fresh signing key for issuance or rotation. Self-checks assert
 * shape only on every measured call — the public-key JWK `kty` /
 * `crv` verbatim — and freshness against the previous generation
 * of the same tier (public coordinates differ), never a specific
 * value: the output is random by design, and that randomness comes
 * only from the function under test itself. The random source is
 * the system CSPRNG (`node:crypto` `generateKeyPairSync`), so the
 * numbers include entropy-source cost.
 *
 * The two RSA generators (`generateRsaPssKeyPair` /
 * `generateRsaV15KeyPair`) are deliberately NOT timed: a single
 * RSA-2048 generation costs on the order of a few hundred
 * milliseconds (a three-sample probe on this host averaged ~260 ms
 * per key), so 3000 timed iterations would take on the order of
 * ten minutes per generator. The RSA key-generation cost is
 * documented here instead of measured; the RSA sign/verify rows
 * above already price the per-request cost of using those keys.
 * Zero network, no wall-clock assertions.
 */
function benchmarkGenerateKeyPairs(): number {
  probeGenerateKeyPairs();
  const previous = new Map<string, KeyPairCoordinates>();
  return measure(() => {
    for (const tier of KEY_PAIR_TIERS) {
      const coords = assertKeyPairShape(tier.generate(), tier.kty, tier.crv);
      const prev = previous.get(tier.name);
      if (prev !== undefined)
        assertKeyPairCoordinatesDiffer(tier.name, prev, coords);
      previous.set(tier.name, coords);
    }
  }, ITERATIONS);
}

/** Fixed `created` for the OrThrow fixture (no wall clock). */
const ORTHROW_CREATED = 1_700_000_000;
/** Pinned failure code for the tampered OrThrow fixture — written
 * here as a literal, from the verify contract: flipping a signature
 * byte leaves the base rebuildable but fails the cryptography, so
 * the code is SIGNATURE_MISMATCH (same pin as test/verifyErrors). */
const ORTHROW_TAMPERED_CODE = "SIGNATURE_MISMATCH";

/**
 * Fixed corpus for the `verifyRequestOrThrow` paths: one valid
 * ed25519-signed request over the shared fixture (created pinned at
 * ORTHROW_CREATED, verified at created+60 — no wall clock) and the
 * same request with the first signature byte flipped (`buf[0] ^= 0xff`,
 * the tamper construction from test/verifyErrors.test.ts).
 * Reported as TWO separate rows (success / tampered), not merged:
 * the success row is the unwrapping cost over `verifyRequest`, the
 * tampered row additionally pays for VerifyError construction.
 */
function buildOrThrowFixture(): {
  valid: SignedHttpRequest;
  tampered: SignedHttpRequest;
  verifyOpts: { key: ReturnType<typeof generateEd25519KeyPair>["publicKey"]; now: number };
} {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const valid: SignedHttpRequest = signRequest(fixture, {
    keyId: "bench-key",
    alg: "ed25519",
    key: privateKey,
    created: ORTHROW_CREATED,
  });
  const sigHeader = valid.headers["signature"]!;
  const tamperedSig = sigHeader.replace(
    /:([A-Za-z0-9+/=]+):/,
    (_m, b64: string) => {
      const buf = Buffer.from(b64, "base64");
      buf[0]! ^= 0xff;
      return `:${buf.toString("base64")}:`;
    },
  );
  if (tamperedSig === sigHeader)
    throw new Error("benchmark self-check failed: tamper did not change the signature");
  const tampered: SignedHttpRequest = {
    ...valid,
    headers: { ...valid.headers, signature: tamperedSig },
  };
  return { valid, tampered, verifyOpts: { key: publicKey, now: ORTHROW_CREATED + 60 } };
}

function assertOrThrowFixture(
  fx: ReturnType<typeof buildOrThrowFixture>,
): void {
  const ok = verifyRequestOrThrow(fx.valid, fx.verifyOpts);
  if (ok.label !== "sig1" || ok.keyId !== "bench-key" || ok.alg !== "ed25519")
    throw new Error(
      `benchmark self-check failed: verifyRequestOrThrow(valid) gave ${JSON.stringify(ok)}`,
    );
  let thrown: unknown;
  try {
    verifyRequestOrThrow(fx.tampered, fx.verifyOpts);
  } catch (e) {
    thrown = e;
  }
  if (!isVerifyError(thrown) || thrown.code !== ORTHROW_TAMPERED_CODE)
    throw new Error(
      `benchmark self-check failed: verifyRequestOrThrow(tampered) gave ` +
        `${thrown instanceof Error ? `${thrown.name}: ${thrown.message}` : "no throw"} ` +
        `(expected VerifyError ${ORTHROW_TAMPERED_CODE})`,
    );
}

/** `verifyRequestOrThrow` success path: result unwrapping, no throw. */
function benchmarkVerifyRequestOrThrowOk(): number {
  const fx = buildOrThrowFixture();
  assertOrThrowFixture(fx);
  return measure(() => {
    const r = verifyRequestOrThrow(fx.valid, fx.verifyOpts);
    if (r.label !== "sig1" || r.keyId !== "bench-key" || r.alg !== "ed25519")
      throw new Error(
        "benchmark self-check failed: verifyRequestOrThrow(valid) diverged in the measured loop",
      );
  }, ITERATIONS);
}

/**
 * `verifyRequestOrThrow` failure path: every call must throw a
 * VerifyError carrying the pinned code; the throw count afterwards
 * must equal warmup + timed iterations exactly.
 */
function benchmarkVerifyRequestOrThrowTampered(): number {
  const fx = buildOrThrowFixture();
  assertOrThrowFixture(fx);
  let thrownCount = 0;
  const ops = measure(() => {
    let thrown: unknown;
    try {
      verifyRequestOrThrow(fx.tampered, fx.verifyOpts);
    } catch (e) {
      thrown = e;
    }
    if (!isVerifyError(thrown) || thrown.code !== ORTHROW_TAMPERED_CODE)
      throw new Error(
        "benchmark self-check failed: verifyRequestOrThrow(tampered) did not throw the pinned VerifyError in the measured loop",
      );
    thrownCount++;
  }, ITERATIONS);
  if (thrownCount !== WARMUP + ITERATIONS)
    throw new Error(
      `benchmark self-check failed: ${thrownCount} tampered throws (expected ${WARMUP + ITERATIONS})`,
    );
  return ops;
}

/**
 * Async twin of the `verifyRequest` ed25519 row: `verifyRequestAsync`
 * over the same fixed ed25519 request as the `verifyRequestOrThrow`
 * fixture (created pinned, verified at created+60 — no wall clock),
 * resolving the pinned keyid through an async resolver that yields
 * one `setImmediate` tick before returning the key. The measured
 * cost is therefore the sync verify cost plus one await and one
 * resolver tick — the overhead a gateway pays when its keys live
 * behind an async store. Self-checked on every measured pass (ok
 * with pinned label / keyid / alg); the one-byte-flipped tamper is
 * rejected with SIGNATURE_MISMATCH outside timing.
 */
async function benchmarkVerifyRequestAsync(): Promise<number> {
  const fx = buildOrThrowFixture();
  const keyResolver: AsyncKeyResolver = async (keyId) => {
    await new Promise<void>((resolve) => setImmediate(resolve));
    return keyId === "bench-key" ? fx.verifyOpts.key : undefined;
  };
  const verifyOpts = { keyResolver, now: fx.verifyOpts.now };
  // Outside timing: the fixture verifies, and the one-byte-flipped
  // signature is rejected with SIGNATURE_MISMATCH — the measured
  // row is not accepting an empty path.
  const okResult = await verifyRequestAsync(fx.valid, verifyOpts);
  if (
    !okResult.ok ||
    okResult.label !== "sig1" ||
    okResult.keyId !== "bench-key" ||
    okResult.alg !== "ed25519"
  )
    throw new Error(
      `benchmark self-check failed: verifyRequestAsync(valid) gave ${JSON.stringify(okResult)}`,
    );
  const tamperedResult = await verifyRequestAsync(fx.tampered, verifyOpts);
  if (tamperedResult.ok || tamperedResult.code !== "SIGNATURE_MISMATCH")
    throw new Error(
      `benchmark self-check failed: verifyRequestAsync(tampered) gave ${JSON.stringify(tamperedResult)} (expected SIGNATURE_MISMATCH)`,
    );
  return measureAsync(async () => {
    const r = await verifyRequestAsync(fx.valid, verifyOpts);
    if (
      !r.ok ||
      r.label !== "sig1" ||
      r.keyId !== "bench-key" ||
      r.alg !== "ed25519"
    )
      throw new Error(
        `benchmark self-check failed: verifyRequestAsync(valid) gave ${JSON.stringify(r)} in the measured loop`,
      );
  }, ITERATIONS);
}

/**
 * Async twin of `benchmarkVerifyRequestOrThrowOk`:
 * `verifyRequestOrThrowAsync` over the same fixed ed25519 request as
 * the `verifyRequestOrThrow` fixture (created pinned, verified at
 * created+60 — no wall clock), resolving the pinned keyid through an
 * async resolver that yields one `setImmediate` tick before returning
 * the key. The measured cost is therefore the sync throwing-unwrap
 * cost plus one await and one resolver tick — the overhead a gateway
 * pays when its keys live behind an async store and its handler wants
 * a throw instead of a result union. Self-checked on every measured
 * pass (returned label / keyid / alg pinned); the one-byte-flipped
 * tamper throws a VerifyError carrying SIGNATURE_MISMATCH outside
 * timing.
 */
async function benchmarkVerifyRequestOrThrowAsync(): Promise<number> {
  const fx = buildOrThrowFixture();
  const keyResolver: AsyncKeyResolver = async (keyId) => {
    await new Promise<void>((resolve) => setImmediate(resolve));
    return keyId === "bench-key" ? fx.verifyOpts.key : undefined;
  };
  const verifyOpts = { keyResolver, now: fx.verifyOpts.now };
  // Outside timing: the fixture verifies through the throwing async
  // entry point, and the one-byte-flipped signature throws a
  // VerifyError carrying the pinned code — the measured row is not
  // accepting an empty path.
  const ok = await verifyRequestOrThrowAsync(fx.valid, verifyOpts);
  if (ok.label !== "sig1" || ok.keyId !== "bench-key" || ok.alg !== "ed25519")
    throw new Error(
      `benchmark self-check failed: verifyRequestOrThrowAsync(valid) gave ${JSON.stringify(ok)}`,
    );
  let thrown: unknown;
  try {
    await verifyRequestOrThrowAsync(fx.tampered, verifyOpts);
  } catch (e) {
    thrown = e;
  }
  if (!isVerifyError(thrown) || thrown.code !== ORTHROW_TAMPERED_CODE)
    throw new Error(
      `benchmark self-check failed: verifyRequestOrThrowAsync(tampered) gave ` +
        `${thrown instanceof Error ? `${thrown.name}: ${thrown.message}` : "no throw"} ` +
        `(expected VerifyError ${ORTHROW_TAMPERED_CODE})`,
    );
  return measureAsync(async () => {
    const r = await verifyRequestOrThrowAsync(fx.valid, verifyOpts);
    if (r.label !== "sig1" || r.keyId !== "bench-key" || r.alg !== "ed25519")
      throw new Error(
        `benchmark self-check failed: verifyRequestOrThrowAsync(valid) gave ${JSON.stringify(r)} in the measured loop`,
      );
  }, ITERATIONS);
}

/**
 * Async twin of the `verifyResponse` ed25519 row: `verifyResponseAsync`
 * over the same ed25519 @status response fixture, resolving the pinned
 * keyid through an async resolver that yields one `setImmediate` tick.
 * Same cost shape as the request twin: sync verify plus one await and
 * one resolver tick. Self-checked on every measured pass with
 * `assertVerifiedResponse`; the 200 -> 500 status tamper is rejected
 * with SIGNATURE_MISMATCH outside timing.
 */
async function benchmarkVerifyResponseAsync(): Promise<number> {
  const { signed, publicKey } = responseSigningFixture();
  const keyResolver: AsyncKeyResolver = async (keyId) => {
    await new Promise<void>((resolve) => setImmediate(resolve));
    return keyId === RESPONSE_BENCH_KID ? publicKey : undefined;
  };
  const verifyOpts = { keyResolver, now: RESPONSE_BENCH_NOW };
  assertVerifiedResponse(
    "outside timing",
    await verifyResponseAsync(signed, verifyOpts),
  );
  await assertResponseTamperRejectedAsync(signed, publicKey, keyResolver);
  return measureAsync(async () => {
    assertVerifiedResponse(
      "measured pass",
      await verifyResponseAsync(signed, verifyOpts),
    );
  }, ITERATIONS);
}

/**
 * Async throwing twin of `benchmarkVerifyResponseAsync`: the same
 * ed25519-signed settlement response (same keys, same pinned
 * `created`, same `@status` + content-digest coverage) verified in
 * one `verifyResponseOrThrowAsync` call, the key resolved through an
 * async resolver that yields one `setImmediate` tick. The measured
 * cost is the sync throwing single-label response verify cost plus
 * one await and one resolver tick. Self-checked on every measured
 * pass with `assertVerifiedResponseIdentity` (label, keyid, alg,
 * `created`, covered components re-pinned); outside timing the
 * 200 -> 500 status tamper is pinned to throw the
 * `SIGNATURE_MISMATCH` VerifyError for the `sig1` label, so the row
 * cannot be measuring an unsigned path.
 */
async function benchmarkVerifyResponseOrThrowAsync(): Promise<number> {
  const { signed, publicKey } = responseSigningFixture();
  const keyResolver: AsyncKeyResolver = async (keyId) => {
    await new Promise<void>((resolve) => setImmediate(resolve));
    return keyId === RESPONSE_BENCH_KID ? publicKey : undefined;
  };
  const verifyOpts = { keyResolver, now: RESPONSE_BENCH_NOW };
  // Outside timing: the fixture verifies through the throwing async
  // entry point, and the status flip (200 -> 500) throws a
  // VerifyError carrying the pinned code — the measured row is not
  // accepting an unsigned path.
  assertVerifiedResponseIdentity(
    "outside timing",
    await verifyResponseOrThrowAsync(signed, verifyOpts),
  );
  let thrown: unknown;
  try {
    await verifyResponseOrThrowAsync(
      { ...signed, status: 500 },
      verifyOpts,
    );
  } catch (e) {
    thrown = e;
  }
  if (
    !isVerifyError(thrown) ||
    thrown.code !== "SIGNATURE_MISMATCH" ||
    thrown.label !== "sig1"
  )
    throw new Error(
      `benchmark self-check failed: verifyResponseOrThrowAsync(tampered) gave ` +
        `${thrown instanceof Error ? `${thrown.name}: ${thrown.message}` : "no throw"} ` +
        "(expected VerifyError SIGNATURE_MISMATCH for label \"sig1\")",
    );
  return measureAsync(async () => {
    assertVerifiedResponseIdentity(
      "measured pass",
      await verifyResponseOrThrowAsync(signed, verifyOpts),
    );
  }, ITERATIONS);
}

/**
 * Fixed multi-header fixture for the `getHeader` / `getHeaderRaw`
 * paths — one headers object written out literally here, holding
 * eight entries in insertion order:
 * - `Host` (mixed case, with a port) AND a later lowercase `host`
 *   entry holding a different value: the two keys coexist in one
 *   object, and a case-insensitive lookup must return the FIRST
 *   matching key in insertion order, never the shadowed second
 *   one — the duplicate-casing case a gateway hits when a proxy
 *   re-adds a header under a different casing;
 * - `Content-Type` and `Content-Digest` single strings (the
 *   digest value is the pinned sha-512 wire value of the shared
 *   fixture body, carried here as an opaque header value — the
 *   lookup helpers never recompute digests);
 * - two multi-value fields whose elements carry padding
 *   whitespace (`X-Forwarded-For`, `X-Trace`): the canonical
 *   `getHeader` form trims each element and joins with ", ",
 *   while `getHeaderRaw` joins the raw elements with ", " and
 *   keeps every space — the two forms MUST differ on these
 *   entries, which is exactly what the pins below assert;
 * - `x-custom`, a single string with padding: a single (non-array)
 *   value is returned verbatim by BOTH helpers (neither trims a
 *   lone string), so its two pins coincide;
 * - `Authorization`, a plain single string;
 * - `X-Debug-Skip`, present with an `undefined` value: both
 *   helpers return `undefined` for it, asserted outside timing
 *   together with the genuinely missing names below.
 */
const HEADER_FIXTURE: Record<string, string | string[] | undefined> = {
  Host: "gateway.example.com:8443",
  host: "shadowed.example.com",
  "Content-Type": "application/json",
  "Content-Digest":
    "sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
  "X-Forwarded-For": [" 203.0.113.10 ", "10.0.0.8"],
  "X-Trace": ["  alpha  ", " beta "],
  "x-custom": "  padded value  ",
  Authorization: "Bearer bench-token",
  "X-Debug-Skip": undefined,
};

/**
 * Hand-pinned expected lookups over HEADER_FIXTURE — every
 * expected value is written out literally from the two helpers'
 * documented contracts (case-insensitive first-match scan;
 * canonical form trims and joins multi-value elements with
 * ", "; raw form joins them untrimmed; a single string passes
 * through verbatim in both forms) — never derived from
 * `getHeader` / `getHeaderRaw` at bench time:
 * - host / HOST: both casings resolve to the FIRST `Host` entry
 *   (`gateway.example.com:8443`), not the shadowed lowercase one;
 * - content-type / content-digest: the single strings verbatim;
 * - x-forwarded-for: canonical `203.0.113.10, 10.0.0.8`, raw
 *   ` 203.0.113.10 , 10.0.0.8` (the first element's trailing
 *   space survives, then the ", " separator);
 * - X-TRACE: canonical `alpha, beta`, raw `  alpha  ,  beta `;
 * - x-custom / X-Custom: `  padded value  ` in both forms;
 * - authorization: `Bearer bench-token` in both forms.
 */
const HEADER_LOOKUPS: ReadonlyArray<{
  name: string;
  canonical: string;
  raw: string;
}> = [
  {
    name: "host",
    canonical: "gateway.example.com:8443",
    raw: "gateway.example.com:8443",
  },
  {
    name: "HOST",
    canonical: "gateway.example.com:8443",
    raw: "gateway.example.com:8443",
  },
  {
    name: "content-type",
    canonical: "application/json",
    raw: "application/json",
  },
  {
    name: "content-digest",
    canonical:
      "sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
    raw: "sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
  },
  {
    name: "x-forwarded-for",
    canonical: "203.0.113.10, 10.0.0.8",
    raw: " 203.0.113.10 , 10.0.0.8",
  },
  {
    name: "X-TRACE",
    canonical: "alpha, beta",
    raw: "  alpha  ,  beta ",
  },
  {
    name: "x-custom",
    canonical: "  padded value  ",
    raw: "  padded value  ",
  },
  {
    name: "authorization",
    canonical: "Bearer bench-token",
    raw: "Bearer bench-token",
  },
  {
    name: "X-Custom",
    canonical: "  padded value  ",
    raw: "  padded value  ",
  },
];

/**
 * Names whose lookup result must be `undefined` from BOTH
 * helpers, asserted outside timing only (the missing-header
 * return form is a contract check, not part of the measured
 * pass): three names absent from the fixture entirely, plus
 * `x-debug-skip`, which is present but carries an `undefined`
 * value.
 */
const HEADER_MISSING = ["x-missing", "signature", "cookie", "x-debug-skip"] as const;

function assertHeaderFixture(): void {
  for (const entry of HEADER_LOOKUPS) {
    const canonical = getHeader(HEADER_FIXTURE, entry.name);
    if (canonical !== entry.canonical)
      throw new Error(
        `benchmark self-check failed: getHeader(${entry.name}) gave ${JSON.stringify(canonical)} ` +
          `(expected ${JSON.stringify(entry.canonical)})`,
      );
    const raw = getHeaderRaw(HEADER_FIXTURE, entry.name);
    if (raw !== entry.raw)
      throw new Error(
        `benchmark self-check failed: getHeaderRaw(${entry.name}) gave ${JSON.stringify(raw)} ` +
          `(expected ${JSON.stringify(entry.raw)})`,
      );
  }
  for (const name of HEADER_MISSING) {
    if (getHeader(HEADER_FIXTURE, name) !== undefined)
      throw new Error(
        `benchmark self-check failed: getHeader(${name}) did not return undefined`,
      );
    if (getHeaderRaw(HEADER_FIXTURE, name) !== undefined)
      throw new Error(
        `benchmark self-check failed: getHeaderRaw(${name}) did not return undefined`,
      );
  }
}

/**
 * `getHeader` / `getHeaderRaw` steady state: one measured call
 * is one pass over the whole fixed lookup set (9 names × both
 * helpers = 18 lookups per op) — the case-insensitive scan and
 * multi-value fold every covered component pays when
 * `resolveComponent` reads a field from the request, on the
 * signer and the verifier alike. Self-checks: every fixture
 * entry is verified against its hand-pinned expectation for
 * both helpers outside timing first (with the missing /
 * undefined-valued names asserted there too), and the measured
 * loop re-pins every lookup's result for both helpers on every
 * pass. Zero network, zero randomness, no wall-clock
 * assertions.
 */
function benchmarkGetHeader(): number {
  assertHeaderFixture();
  return measure(() => {
    for (const entry of HEADER_LOOKUPS) {
      if (getHeader(HEADER_FIXTURE, entry.name) !== entry.canonical)
        throw new Error(
          `benchmark self-check failed: getHeader(${entry.name}) diverged from the pinned value`,
        );
      if (getHeaderRaw(HEADER_FIXTURE, entry.name) !== entry.raw)
        throw new Error(
          `benchmark self-check failed: getHeaderRaw(${entry.name}) diverged from the pinned value`,
        );
    }
  }, ITERATIONS);
}

/**
 * Fixed multi-value corpus for the `joinHeaderValues` path —
 * nine value arrays written out literally here, spanning the
 * shapes a repeated header takes on a proxy chain:
 * - the empty array (no values at all);
 * - a single padded value and a plain two-value array;
 * - padded multi-value arrays (spaces and tabs around elements);
 * - empty-string elements: one lone empty string, two
 *   whitespace-only elements, an empty element in the middle of
 *   real values, and an empty first element before real values.
 * Empty elements are NOT dropped: each element is trimmed and
 * the results are joined with ", ", so an empty element still
 * contributes its separator — the pins below state that
 * explicitly, because dropping empties would canonicalize two
 * different wire shapes onto one signature base.
 */
const JOIN_CORPUS: ReadonlyArray<{
  values: string[];
  expected: string;
}> = [
  // [] — no elements, nothing to join: "".
  { values: [], expected: "" },
  // ["  solo  "] — one element, trimmed: "solo".
  { values: ["  solo  "], expected: "solo" },
  // ["a", "b"] — plain pair: "a, b".
  { values: ["a", "b"], expected: "a, b" },
  // ["  a  ", "b "] — padded pair (pin from the component tests): "a, b".
  { values: ["  a  ", "b "], expected: "a, b" },
  // ["\ta\t", "  b", "c  "] — tab/space padding, three values: "a, b, c".
  { values: ["\ta\t", "  b", "c  "], expected: "a, b, c" },
  // [""] — one empty element, trimmed to "": "".
  { values: [""], expected: "" },
  // ["   ", "\t"] — two whitespace-only elements trim to "" and "":
  // joined with the separator they still produce ", ".
  { values: ["   ", "\t"], expected: ", " },
  // ["a", "", "b"] — empty middle element keeps its separators: "a, , b".
  { values: ["a", "", "b"], expected: "a, , b" },
  // ["", " 203.0.113.10 ", "10.0.0.8"] — empty first element, then
  // a padded address and a plain one: ", 203.0.113.10, 10.0.0.8".
  {
    values: ["", " 203.0.113.10 ", "10.0.0.8"],
    expected: ", 203.0.113.10, 10.0.0.8",
  },
];

/**
 * `joinHeaderValues` steady state: one measured call is one pass
 * over the whole fixed corpus (9 combinations per op) — the
 * trim-and-join step every canonical header lookup, signer-side
 * fold and Node-adapter fold pays for a multi-value field, on the
 * signer and the verifier alike. Self-checks: every corpus entry
 * is verified against its hand-pinned expectation outside timing
 * first — the non-empty pins match the values pinned
 * independently in test/multiValueHeaderWhitespace.test.ts, and
 * no expected value is derived from `joinHeaderValues` at bench
 * time — and the measured loop re-pins every entry's result on
 * every pass. Zero network, zero randomness, no wall-clock
 * assertions.
 */
function benchmarkJoinHeaderValues(): number {
  for (const entry of JOIN_CORPUS) {
    const actual = joinHeaderValues(entry.values);
    if (actual !== entry.expected)
      throw new Error(
        `benchmark self-check failed: joinHeaderValues(${JSON.stringify(entry.values)}) gave ${JSON.stringify(actual)} ` +
          `(expected ${JSON.stringify(entry.expected)})`,
      );
  }
  return measure(() => {
    for (const entry of JOIN_CORPUS) {
      if (joinHeaderValues(entry.values) !== entry.expected)
        throw new Error(
          `benchmark self-check failed: joinHeaderValues(${JSON.stringify(entry.values)}) diverged from the pinned value`,
        );
    }
  }, ITERATIONS);
}

/**
 * Fixed Content-Digest header-value corpus for the
 * `contentDigestAlgOf` path — ten values written out literally
 * here. The two single-algorithm values are the pinned
 * DIGEST_EXPECTED wire values of the shared fixture body above.
 * Composition, with the hand-pinned expectation for each:
 * - sha-512 alone -> "sha-512"; sha-256 alone -> "sha-256"
 *   (the only two algorithms this library can emit);
 * - mixed values in both orders: the helper reads only the
 *   prefix before the FIRST "=", so sha-512-first ->
 *   "sha-512" and sha-256-first -> "sha-256". This is the
 *   signer-side pinning contract `addSignature` relies on (the
 *   wire header written by the first signer carries a single
 *   algorithm); it is NOT the verifier's body check, which
 *   scans the whole value and prefers sha-512 when both are
 *   present (see src/verify.ts);
 * - unknown algorithms sha-1 and sha-384 -> undefined
 *   (fail-closed: a caller such as `addSignature` must reject
 *   a header it cannot emit, and the sha-1 shape is the one the
 *   contentDigestAlg tests pin for that rejection);
 * - malformed shapes -> undefined: an uppercase "SHA-512"
 *   prefix (the comparison is case-sensitive), a leading
 *   space before the algorithm, a bare "sha-512" with no "="
 *   at all, and the empty string.
 * No expected value is derived from `contentDigestAlgOf` at
 * bench time.
 */
const DIGEST_ALG_CORPUS: ReadonlyArray<{
  value: string;
  expected: ContentDigestAlg | undefined;
}> = [
  // sha-512 alone — the DIGEST_EXPECTED sha-512 wire value: "sha-512".
  {
    value:
      "sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
    expected: "sha-512",
  },
  // sha-256 alone — the DIGEST_EXPECTED sha-256 wire value: "sha-256".
  {
    value: "sha-256=:nRIVtM4I5bjHe8zXwvZzr4LRU7HqvqIqHjxSQnK3jbE=:",
    expected: "sha-256",
  },
  // Mixed, sha-512 first: the first "=" prefix wins: "sha-512".
  {
    value:
      "sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:, sha-256=:nRIVtM4I5bjHe8zXwvZzr4LRU7HqvqIqHjxSQnK3jbE=:",
    expected: "sha-512",
  },
  // Mixed, sha-256 first: the first "=" prefix wins: "sha-256".
  {
    value:
      "sha-256=:nRIVtM4I5bjHe8zXwvZzr4LRU7HqvqIqHjxSQnK3jbE=:, sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
    expected: "sha-256",
  },
  // sha-1 — an algorithm this library cannot emit: undefined.
  { value: "sha-1=:abc=:", expected: undefined },
  // sha-384 — likewise unemittable here: undefined.
  { value: "sha-384=:abc=:", expected: undefined },
  // Uppercase "SHA-512" — the comparison is case-sensitive: undefined.
  {
    value:
      "SHA-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
    expected: undefined,
  },
  // Leading space — the prefix is " sha-512", not "sha-512": undefined.
  {
    value:
      " sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
    expected: undefined,
  },
  // Bare "sha-512" with no "=" — no prefix to read: undefined.
  { value: "sha-512", expected: undefined },
  // Empty string: undefined.
  { value: "", expected: undefined },
];

/**
 * `contentDigestAlgOf` steady state: one measured call is one
 * pass over the whole fixed corpus (10 identifications per
 * op) — the prefix scan a signer appending a second signature
 * pays to pin itself to the existing wire digest algorithm,
 * before any hashing runs. Self-checks: every corpus entry is
 * verified against its hand-pinned expectation outside timing
 * first — in particular the unknown and malformed entries must
 * all come back `undefined` (the fail-closed shape a caller
 * turns into an explicit rejection) — and the measured loop
 * re-pins every entry's result on every pass. Zero network,
 * zero randomness, no wall-clock assertions.
 */
function benchmarkContentDigestAlgOf(): number {
  for (const entry of DIGEST_ALG_CORPUS) {
    const actual = contentDigestAlgOf(entry.value);
    if (actual !== entry.expected)
      throw new Error(
        `benchmark self-check failed: contentDigestAlgOf(${JSON.stringify(entry.value)}) gave ${JSON.stringify(actual)} ` +
          `(expected ${JSON.stringify(entry.expected)})`,
      );
  }
  return measure(() => {
    for (const entry of DIGEST_ALG_CORPUS) {
      if (contentDigestAlgOf(entry.value) !== entry.expected)
        throw new Error(
          `benchmark self-check failed: contentDigestAlgOf(${JSON.stringify(entry.value)}) diverged from the pinned value`,
        );
    }
  }, ITERATIONS);
}

/**
 * Fixed secret-length corpus for the `assertHmacSecretLength`
 * path — ten cases written out here, with every secret a
 * `createSecretKey` KeyObject built ONCE at bench start from a
 * fixed 0xab fill (deterministic, zero randomness; only the byte
 * length matters to the guard, never the content). Composition,
 * with the hand-pinned outcome for each:
 * - hmac-sha256 via the DEFAULT (one-argument) call — the
 *   backwards-compatible form the keyLength suite pins:
 *   0 bytes -> throws "at least 32 bytes … got 0 bytes";
 *   31 bytes (one below the floor) -> throws "… got 31 bytes";
 *   32 bytes (exactly the RFC 2104 floor) -> passes;
 *   128 bytes (far above) -> passes.
 * - hmac-sha256 explicit: 63 bytes -> passes (the same secret
 *   fails for hmac-sha512 below — the floor is paired with the
 *   algorithm, never shared).
 * - hmac-sha512: 0 bytes -> throws "at least 64 bytes … got 0
 *   bytes"; 32 bytes (adequate for sha256, half the sha512
 *   floor) -> throws "… got 32 bytes"; 63 bytes (one below) ->
 *   throws "… got 63 bytes"; 64 bytes (exactly the floor) ->
 *   passes; 128 bytes (far above) -> passes.
 * Every pinned floor and byte count matches the messages the
 * keyLength and hmacSha512 suites pin independently. No
 * expected outcome is derived from `assertHmacSecretLength`
 * at bench time.
 */
const HMAC_GUARD_CORPUS: ReadonlyArray<{
  bytes: number;
  alg: "hmac-sha256" | "hmac-sha512" | undefined;
  key: KeyObject;
  /** Pinned throw-message fragment, or null when the call passes. */
  expectedError: string | null;
}> = [
  {
    bytes: 0,
    alg: undefined,
    key: createSecretKey(Buffer.alloc(0, 0xab)),
    expectedError:
      "assertHmacSecretLength: hmac-sha256 secret must be at least 32 bytes",
  },
  {
    bytes: 31,
    alg: undefined,
    key: createSecretKey(Buffer.alloc(31, 0xab)),
    expectedError:
      "assertHmacSecretLength: hmac-sha256 secret must be at least 32 bytes",
  },
  {
    bytes: 32,
    alg: undefined,
    key: createSecretKey(Buffer.alloc(32, 0xab)),
    expectedError: null,
  },
  {
    bytes: 128,
    alg: undefined,
    key: createSecretKey(Buffer.alloc(128, 0xab)),
    expectedError: null,
  },
  {
    bytes: 63,
    alg: "hmac-sha256",
    key: createSecretKey(Buffer.alloc(63, 0xab)),
    expectedError: null,
  },
  {
    bytes: 0,
    alg: "hmac-sha512",
    key: createSecretKey(Buffer.alloc(0, 0xab)),
    expectedError:
      "assertHmacSecretLength: hmac-sha512 secret must be at least 64 bytes",
  },
  {
    bytes: 32,
    alg: "hmac-sha512",
    key: createSecretKey(Buffer.alloc(32, 0xab)),
    expectedError:
      "assertHmacSecretLength: hmac-sha512 secret must be at least 64 bytes",
  },
  {
    bytes: 63,
    alg: "hmac-sha512",
    key: createSecretKey(Buffer.alloc(63, 0xab)),
    expectedError:
      "assertHmacSecretLength: hmac-sha512 secret must be at least 64 bytes",
  },
  {
    bytes: 64,
    alg: "hmac-sha512",
    key: createSecretKey(Buffer.alloc(64, 0xab)),
    expectedError: null,
  },
  {
    bytes: 128,
    alg: "hmac-sha512",
    key: createSecretKey(Buffer.alloc(128, 0xab)),
    expectedError: null,
  },
];

/** Run one corpus case and return its outcome: null on pass, the thrown message otherwise. */
function hmacGuardOutcome(
  entry: (typeof HMAC_GUARD_CORPUS)[number],
): string | null {
  try {
    if (entry.alg === undefined) assertHmacSecretLength(entry.key);
    else assertHmacSecretLength(entry.key, entry.alg);
    return null;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}

function assertHmacGuardCorpus(label: string): void {
  for (const entry of HMAC_GUARD_CORPUS) {
    const outcome = hmacGuardOutcome(entry);
    if (entry.expectedError === null) {
      if (outcome !== null)
        throw new Error(
          `benchmark self-check failed (${label}): assertHmacSecretLength(${entry.bytes} bytes, ${entry.alg ?? "default"}) threw ${JSON.stringify(outcome)} (expected pass)`,
        );
    } else if (
      outcome === null ||
      !outcome.includes(entry.expectedError) ||
      !outcome.includes(`got ${entry.bytes} bytes`)
    )
      throw new Error(
        `benchmark self-check failed (${label}): assertHmacSecretLength(${entry.bytes} bytes, ${entry.alg ?? "default"}) gave ${JSON.stringify(outcome)} ` +
          `(expected a throw containing ${JSON.stringify(entry.expectedError)} and "got ${entry.bytes} bytes")`,
      );
  }
}

/**
 * `assertHmacSecretLength` steady state: one measured call is
 * one pass over the whole fixed corpus (10 guard checks per
 * op, six of which throw and are caught inside the outcome
 * helper — the fail-closed rejection is part of the steady
 * state, exactly as a caller constructing a secretKey-guarded
 * sign/verify pays it) — the per-algorithm HMAC key-length
 * floor (RFC 2104: sha256 >= 32 bytes, sha512 >= 64 bytes)
 * the sign and verify paths enforce before any MAC runs.
 * Self-checks: the whole corpus is asserted exhaustively
 * outside timing first, and the measured loop re-pins every
 * case's pass/throw outcome on every pass. Zero network, zero
 * randomness, no wall-clock assertions.
 */
function benchmarkAssertHmacSecretLength(): number {
  assertHmacGuardCorpus("outside timing");
  return measure(() => {
    assertHmacGuardCorpus("measured pass");
  }, ITERATIONS);
}

/** Fixed caller context the bench passes to the RSA guard — the
 *  guard prefixes every throw with the caller-supplied context,
 *  exactly as the sign/verify paths pass theirs (see src/keys.ts). */
const RSA_GUARD_CONTEXT = "assertRsaModulusLength bench";

/**
 * Fixed key corpus for the `assertRsaModulusLength` path —
 * seven cases, with every key generated ONCE here at bench
 * start (the 2048-bit pair via the library generator, the
 * 1024-bit pair and the wrong-shape keys via node:crypto
 * directly); the timed region generates no keys at all.
 * Composition, with the hand-pinned outcome for each:
 * - RSA 2048 public and private — exactly at the
 *   MIN_RSA_MODULUS_BITS floor (2048) -> both pass;
 * - RSA 1024 public and private — below the floor -> both
 *   throw "RSA modulus must be at least 2048 bits, got 1024
 *   bits" (the message the rsaV15 suite pins for the same
 *   weak pair on both the sign and verify sides);
 * - ed25519 public -> throws "expected an RSA key, got an
 *   asymmetric ed25519 key"; P-256 public -> throws
 *   "expected an RSA key, got an asymmetric ec key" (the
 *   shape the rsaV15 suite pins for a P-256 key on the
 *   verify side); a symmetric secret KeyObject -> throws
 *   "expected an RSA key, got a secret (symmetric) key".
 * Every pinned message is the guard's documented contract
 * with RSA_GUARD_CONTEXT as the prefix. No expected outcome
 * is derived from `assertRsaModulusLength` at bench time.
 */
const RSA_GUARD_STRONG = generateRsaPssKeyPair();
const RSA_GUARD_WEAK = generateKeyPairSync("rsa", {
  modulusLength: 1024,
});
const RSA_GUARD_CORPUS: ReadonlyArray<{
  label: string;
  key: KeyObject;
  /** Pinned full throw message, or null when the call passes. */
  expectedError: string | null;
}> = [
  { label: "rsa-2048 public", key: RSA_GUARD_STRONG.publicKey, expectedError: null },
  { label: "rsa-2048 private", key: RSA_GUARD_STRONG.privateKey, expectedError: null },
  {
    label: "rsa-1024 public",
    key: RSA_GUARD_WEAK.publicKey,
    expectedError:
      `${RSA_GUARD_CONTEXT}: RSA modulus must be at least 2048 bits, got 1024 bits`,
  },
  {
    label: "rsa-1024 private",
    key: RSA_GUARD_WEAK.privateKey,
    expectedError:
      `${RSA_GUARD_CONTEXT}: RSA modulus must be at least 2048 bits, got 1024 bits`,
  },
  {
    label: "ed25519 public",
    key: generateEd25519KeyPair().publicKey,
    expectedError:
      `${RSA_GUARD_CONTEXT}: expected an RSA key, got an asymmetric ed25519 key`,
  },
  {
    label: "p-256 public",
    key: generateP256KeyPair().publicKey,
    expectedError:
      `${RSA_GUARD_CONTEXT}: expected an RSA key, got an asymmetric ec key`,
  },
  {
    label: "secret key",
    key: createSecretKey(Buffer.alloc(32, 0xab)),
    expectedError:
      `${RSA_GUARD_CONTEXT}: expected an RSA key, got a secret (symmetric) key`,
  },
];

/** Run one corpus case and return its outcome: null on pass, the thrown message otherwise. */
function rsaGuardOutcome(
  entry: (typeof RSA_GUARD_CORPUS)[number],
): string | null {
  try {
    assertRsaModulusLength(entry.key, RSA_GUARD_CONTEXT);
    return null;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}

function assertRsaGuardCorpus(label: string): void {
  for (const entry of RSA_GUARD_CORPUS) {
    const outcome = rsaGuardOutcome(entry);
    if (outcome !== entry.expectedError)
      throw new Error(
        `benchmark self-check failed (${label}): assertRsaModulusLength(${entry.label}) gave ${JSON.stringify(outcome)} ` +
          `(expected ${JSON.stringify(entry.expectedError)})`,
      );
  }
}

/**
 * `assertRsaModulusLength` steady state: one measured call is
 * one pass over the whole fixed corpus (7 guard checks per
 * op, five of which throw and are caught inside the outcome
 * helper — the fail-closed rejection is part of the steady
 * state, exactly as a caller importing an RSA key pays it) —
 * the RSA modulus floor (at least MIN_RSA_MODULUS_BITS =
 * 2048 bits, plus the RSA key-shape check) the rsa-v1_5-sha256
 * sign and verify paths enforce before any RSA operation
 * runs. Self-checks: the whole corpus is asserted
 * exhaustively outside timing first, and the measured loop
 * re-pins every case's pass/throw outcome on every pass.
 * Zero network, zero key generation inside timing, no
 * wall-clock assertions.
 */
function benchmarkAssertRsaModulusLength(): number {
  assertRsaGuardCorpus("outside timing");
  return measure(() => {
    assertRsaGuardCorpus("measured pass");
  }, ITERATIONS);
}

/**
 * Fixed corpus for the `signatureInputValue` path — four
 * (label, componentIds, params) cases. Every expected value
 * is hand-pinned below from the function's contract — the
 * result is exactly `label + "=" + serializeSignatureParams(
 * componentIds, params)` rendered as one string, with the
 * inner list and parameter order the SIG_PARAMS_* fixture
 * above pins — and matches values pinned independently
 * elsewhere in the suite — never derived from
 * `signatureInputValue` at bench time:
 * - minimal: one covered component and an empty parameter
 *   set — the value renders as the bare inner list with no
 *   `;param` suffix at all (there is no undefined outcome:
 *   this function builds a value, it does not look one up).
 * - golden: the shared four components with created + keyid
 *   + alg under the label `sig1` — the `@signature-params`
 *   line pinned in test/golden.test.ts, with its `sig1=`
 *   prefix.
 * - merchant-full: a second label, `merchant`, over the
 *   same four components with all six parameters set — the
 *   second member a multi-label header is built from.
 * - gateway-parameterized: the label `gateway`, two
 *   parameterized component ids (`;req`, `;key="b"`) and a
 *   nonce carrying a quote and a backslash, serialized
 *   escaped exactly as the SIG_PARAMS_* escaped case pins.
 * Outside timing, the golden and merchant-full values are
 * also joined with ", " and pinned against the full
 * dual-label header literal below — the merge shape
 * test/multiLabel.test.ts and the multi-label cases in
 * test/invalidTimeWindow.test.ts build from two
 * `signatureInputValue` outputs.
 */
const SIG_INPUT_FIXTURE: ReadonlyArray<{
  name: string;
  label: string;
  componentIds: string[];
  params: SignatureParams;
  expected: string;
}> = [
  {
    name: "minimal",
    label: "sig1",
    componentIds: ["@method"],
    params: {},
    expected: 'sig1=("@method")',
  },
  {
    name: "golden",
    label: "sig1",
    componentIds: ["@method", "@authority", "@path", "content-digest"],
    params: { created: 1700000000, keyid: "k1", alg: "hmac-sha256" },
    expected:
      'sig1=("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="k1";alg="hmac-sha256"',
  },
  {
    name: "merchant-full",
    label: "merchant",
    componentIds: ["@method", "@authority", "@path", "content-digest"],
    params: {
      created: 1700000000,
      expires: 1700000300,
      keyid: "demo-key-1",
      alg: "ed25519",
      nonce: "demo-nonce-001",
      tag: "payment-webhook-v1",
    },
    expected:
      'merchant=("@method" "@authority" "@path" "content-digest");created=1700000000;expires=1700000300;keyid="demo-key-1";alg="ed25519";nonce="demo-nonce-001";tag="payment-webhook-v1"',
  },
  {
    name: "gateway-parameterized",
    label: "gateway",
    componentIds: ["@method;req", 'x-dict;key="b"'],
    params: {
      created: 1700000000,
      keyid: "k",
      alg: "ed25519",
      nonce: 'a"b\\c d',
    },
    expected:
      'gateway=("@method";req "x-dict";key="b");created=1700000000;keyid="k";alg="ed25519";nonce="a\\"b\\\\c d"',
  },
];

/** Full dual-label `Signature-Input` header built by joining the
 *  golden and merchant-full corpus values with ", " — hand-pinned
 *  as one literal, asserted outside timing only. */
const SIG_INPUT_JOINED_EXPECTED =
  'sig1=("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="k1";alg="hmac-sha256", ' +
  'merchant=("@method" "@authority" "@path" "content-digest");created=1700000000;expires=1700000300;keyid="demo-key-1";alg="ed25519";nonce="demo-nonce-001";tag="payment-webhook-v1"';

function assertSigInputCorpus(label: string): void {
  for (const entry of SIG_INPUT_FIXTURE) {
    const actual = signatureInputValue(
      entry.label,
      entry.componentIds,
      entry.params,
    );
    if (actual !== entry.expected)
      throw new Error(
        `benchmark self-check failed (${label}): signatureInputValue(${entry.name}) gave ${JSON.stringify(actual)} ` +
          `(expected ${JSON.stringify(entry.expected)})`,
      );
  }
}

/**
 * `signatureInputValue` steady state: one measured call is
 * one pass over the whole fixed corpus (4 value builds per
 * op) — the `label=` prefix plus inner-list-and-parameters
 * serialization a signer pays once per label before the
 * signature base is built, isolated from the
 * `serializeSignatureParams` row above (which measures the
 * same serialization without the label prefix) and from
 * the sign rows that bundle it with base building and
 * cryptography. Self-checks: the whole corpus is asserted
 * exhaustively outside timing first — including the
 * dual-label ", " join pinned against
 * SIG_INPUT_JOINED_EXPECTED — and the measured loop
 * re-pins every case's built value on every pass. Zero
 * network, zero randomness, no wall-clock assertions.
 */
function benchmarkSignatureInputValue(): number {
  assertSigInputCorpus("outside timing");
  const golden = SIG_INPUT_FIXTURE[1]!;
  const merchant = SIG_INPUT_FIXTURE[2]!;
  const joined =
    signatureInputValue(golden.label, golden.componentIds, golden.params) +
    ", " +
    signatureInputValue(
      merchant.label,
      merchant.componentIds,
      merchant.params,
    );
  if (joined !== SIG_INPUT_JOINED_EXPECTED)
    throw new Error(
      `benchmark self-check failed (outside timing): dual-label join gave ${JSON.stringify(joined)} ` +
        `(expected ${JSON.stringify(SIG_INPUT_JOINED_EXPECTED)})`,
    );
  return measure(() => {
    assertSigInputCorpus("measured pass");
  }, ITERATIONS);
}

/**
 * Fixed corpus for the `assertContentDigestAlg` path — ten
 * cases written out here, with the hand-pinned outcome for
 * each. Composition:
 * - the two emittable algorithms: "sha-512" (the default)
 *   and "sha-256" -> both pass;
 * - unknown algorithms: "sha-1" (the shape the
 *   contentDigestAlg suite pins as a configuration error on
 *   the sign side and as an unemittable header algorithm)
 *   and "md5" (the shape that same suite pins through
 *   `contentDigest` directly) -> both throw;
 * - the empty string "" (pinned as a configuration error
 *   by the contentDigestAlg suite) -> throws;
 * - wrong-case spellings: "SHA-512" and "Sha-256" -> both
 *   throw (the comparison is exact and case-sensitive);
 * - a trailing-space spelling "sha-512 " -> throws (no
 *   trimming is performed);
 * - non-string values: undefined and null -> both throw.
 * Every pinned throw is the guard's full message
 * `contentDigest: "alg" must be "sha-512" or "sha-256", got
 * <JSON.stringify(value)>` — for undefined the JSON form
 * renders as the bare word `undefined`, for null as
 * `null`. No expected outcome is derived from
 * `assertContentDigestAlg` at bench time.
 */
const DIGEST_GUARD_CORPUS: ReadonlyArray<{
  label: string;
  alg: unknown;
  /** Pinned full throw message, or null when the call passes. */
  expectedError: string | null;
}> = [
  { label: "sha-512", alg: "sha-512", expectedError: null },
  { label: "sha-256", alg: "sha-256", expectedError: null },
  {
    label: "sha-1",
    alg: "sha-1",
    expectedError:
      'contentDigest: "alg" must be "sha-512" or "sha-256", got "sha-1"',
  },
  {
    label: "md5",
    alg: "md5",
    expectedError:
      'contentDigest: "alg" must be "sha-512" or "sha-256", got "md5"',
  },
  {
    label: "empty string",
    alg: "",
    expectedError:
      'contentDigest: "alg" must be "sha-512" or "sha-256", got ""',
  },
  {
    label: "SHA-512 (uppercase)",
    alg: "SHA-512",
    expectedError:
      'contentDigest: "alg" must be "sha-512" or "sha-256", got "SHA-512"',
  },
  {
    label: "Sha-256 (mixed case)",
    alg: "Sha-256",
    expectedError:
      'contentDigest: "alg" must be "sha-512" or "sha-256", got "Sha-256"',
  },
  {
    label: "sha-512 with trailing space",
    alg: "sha-512 ",
    expectedError:
      'contentDigest: "alg" must be "sha-512" or "sha-256", got "sha-512 "',
  },
  {
    label: "undefined",
    alg: undefined,
    expectedError:
      'contentDigest: "alg" must be "sha-512" or "sha-256", got undefined',
  },
  {
    label: "null",
    alg: null,
    expectedError:
      'contentDigest: "alg" must be "sha-512" or "sha-256", got null',
  },
];

/** Run one corpus case and return its outcome: null on pass, the thrown message otherwise. */
function digestGuardOutcome(
  entry: (typeof DIGEST_GUARD_CORPUS)[number],
): string | null {
  try {
    assertContentDigestAlg(entry.alg);
    return null;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}

function assertDigestGuardCorpus(label: string): void {
  for (const entry of DIGEST_GUARD_CORPUS) {
    const outcome = digestGuardOutcome(entry);
    if (outcome !== entry.expectedError)
      throw new Error(
        `benchmark self-check failed (${label}): assertContentDigestAlg(${entry.label}) gave ${JSON.stringify(outcome)} ` +
          `(expected ${JSON.stringify(entry.expectedError)})`,
      );
  }
}

/**
 * `assertContentDigestAlg` steady state: one measured call
 * is one pass over the whole fixed corpus (10 guard checks
 * per op, eight of which throw and are caught inside the
 * outcome helper — the fail-closed rejection is part of
 * the steady state, exactly as a caller selecting a digest
 * algorithm pays it) — the configuration guard the signer
 * and `contentDigest` enforce before any hashing runs, so
 * an unsupported algorithm can never be emitted on the
 * wire. Self-checks: the whole corpus is asserted
 * exhaustively outside timing first, and the measured loop
 * re-pins every case's pass/throw outcome on every pass.
 * Zero network, zero randomness, no wall-clock assertions.
 */
function benchmarkAssertContentDigestAlg(): number {
  assertDigestGuardCorpus("outside timing");
  return measure(() => {
    assertDigestGuardCorpus("measured pass");
  }, ITERATIONS);
}

/**
 * Fixed request for the `resolveComponent` path: the shared
 * bench fixture's method / URL shape extended with a query
 * string, a status, trailers and an associated request, so
 * every component form has a value to resolve against. The
 * `content-digest` header carries the pinned sha-512 wire
 * value of the fixture body (the same literal BASE_REQUEST
 * carries); the `x-charge-ref` value keeps the trailing
 * space the `;bs` test suite pins (plain normalization
 * would erase it, the raw-bytes form must not); the
 * `example-dict` value carries the sloppy spacing the `;sf`
 * test suite pins; the `x-dict` value is the dictionary the
 * `;key` test suite pins; the `x-checksum` trailer differs
 * from the same-named header on purpose (the `;tr` test
 * suite's shape), so a resolver reading the wrong source
 * fails the self-check.
 */
const RESOLVE_REQUEST: RequestLike = {
  method: fixture.method,
  url: "https://api.example.com/v1/payments?amount=100&currency=USD",
  headers: {
    "content-type": "application/json",
    "content-digest":
      "sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
    "x-charge-ref": "ch_42, settled ",
    "example-dict": "a=1,  b=2;x=1;  y=2, c=(a   b  c)",
    "x-dict": "a=1, b=2;x=1;y=2, c=(a b c), d",
    "x-checksum": "header-value",
  },
  trailers: { "x-checksum": "trailer-value" },
  status: 200,
  body: fixture.body,
  request: {
    method: "GET",
    url: "https://api.example.com/v1/charge?order=42",
    headers: { "x-charge-id": "ch_42" },
  },
};

/**
 * Fixed corpus for the `resolveComponent` path — eighteen
 * cases written out here, each paired with the exact value
 * the resolver must return for RESOLVE_REQUEST under
 * BASE_PARAMS (created pinned at 1700000000). Composition:
 * - ten derived components: `@method` (uppercased),
 *   `@scheme`, `@authority` (lowercased host), `@path`,
 *   `@query` (leading "?" included), `@request-target`
 *   (path + query, origin form), `@target-uri` (the full
 *   URL), `@query-param;name="amount"` (the one named
 *   parameter's re-encoded value), `@created` (from the
 *   signature parameters) and `@status` (from the fixture's
 *   status);
 * - two plain header fields: `content-type` and
 *   `content-digest` (the demo segment's pinned digest —
 *   the same four-component shape the CLI demo resolves,
 *   widened here with the forms the demo does not cover);
 * - six parameterized forms: `x-charge-ref;bs` (the raw
 *   value, trailing space included, as a `:base64:` byte
 *   sequence — the base64 is written out literally here),
 *   `example-dict;sf` (the strict re-serialization of the
 *   sloppy dictionary), `x-dict;key="b"` (only the selected
 *   member's serialization, key not included),
 *   `x-checksum;tr` (resolved from the trailers, not the
 *   same-named header), `@method;req` and `x-charge-id;req`
 *   (both resolved against the associated request).
 * Every expectation is hand-pinned here from the resolver's
 * contract, cross-checked against the values the demo
 * segment and the bs / sf / key / tr / req / query-param
 * test suites pin independently — never derived from
 * `resolveComponent` at bench time.
 */
const RESOLVE_CORPUS: ReadonlyArray<{
  component: string;
  expected: string;
}> = [
  { component: "@method", expected: "POST" },
  { component: "@scheme", expected: "https" },
  { component: "@authority", expected: "api.example.com" },
  { component: "@path", expected: "/v1/payments" },
  { component: "@query", expected: "?amount=100&currency=USD" },
  {
    component: "@request-target",
    expected: "/v1/payments?amount=100&currency=USD",
  },
  {
    component: "@target-uri",
    expected: "https://api.example.com/v1/payments?amount=100&currency=USD",
  },
  { component: '@query-param;name="amount"', expected: "100" },
  { component: "@created", expected: "1700000000" },
  { component: "@status", expected: "200" },
  { component: "content-type", expected: "application/json" },
  {
    component: "content-digest",
    expected:
      "sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
  },
  { component: "x-charge-ref;bs", expected: ":Y2hfNDIsIHNldHRsZWQg:" },
  { component: "example-dict;sf", expected: "a=1, b=2;x=1;y=2, c=(a b c)" },
  { component: 'x-dict;key="b"', expected: "2;x=1;y=2" },
  { component: "x-checksum;tr", expected: "trailer-value" },
  { component: "@method;req", expected: "GET" },
  { component: "x-charge-id;req", expected: "ch_42" },
];

/**
 * Illegal component id for the `resolveComponent` path: a
 * real field component carrying the unsupported `;zz`
 * parameter — the same shape the CLI demo's resolution
 * segment pins. The resolver must reject it before any
 * value is produced; an unsupported parameter is never
 * silently ignored.
 */
const RESOLVE_ILLEGAL_COMPONENT = "content-digest;zz";
/**
 * Hand-pinned rejection message for RESOLVE_ILLEGAL_COMPONENT
 * — the exact string `resolveComponent` throws for an
 * unsupported component parameter (the same literal the
 * demo pins as DEMO_RESOLVE_ILLEGAL_ERROR). Written out
 * here, never derived from the resolver under test.
 */
const RESOLVE_ILLEGAL_ERROR =
  'unsupported component parameter ";zz" on component "content-digest": only ";req", ";bs", ";sf", ";key", ";tr" and ";name" are supported';

function assertResolveCorpus(label: string): void {
  for (const entry of RESOLVE_CORPUS) {
    const actual = resolveComponent(entry.component, RESOLVE_REQUEST, BASE_PARAMS);
    if (actual !== entry.expected)
      throw new Error(
        `benchmark self-check failed (${label}): resolveComponent(${JSON.stringify(entry.component)}) gave ${JSON.stringify(actual)} ` +
          `(expected ${JSON.stringify(entry.expected)})`,
      );
  }
}

/**
 * Exhaustive outside-timing assertion for the
 * `resolveComponent` fixture: the illegal component id is
 * rejected with exactly the hand-pinned
 * RESOLVE_ILLEGAL_ERROR. Kept outside timing — the measured
 * steady state is successful resolutions only, so no
 * exception construction is folded into the number.
 */
function assertResolveIllegal(): void {
  let message: string | null = null;
  try {
    resolveComponent(RESOLVE_ILLEGAL_COMPONENT, RESOLVE_REQUEST, BASE_PARAMS);
  } catch (e) {
    message = e instanceof Error ? e.message : String(e);
  }
  if (message !== RESOLVE_ILLEGAL_ERROR)
    throw new Error(
      `benchmark self-check failed (outside timing): resolveComponent(${JSON.stringify(RESOLVE_ILLEGAL_COMPONENT)}) gave ${JSON.stringify(message)} ` +
        `(expected throw ${JSON.stringify(RESOLVE_ILLEGAL_ERROR)})`,
    );
}

/**
 * `resolveComponent` steady state: one measured call is one
 * pass over the whole fixed corpus (18 resolutions per op)
 * — the per-component step every sign and verify pays once
 * per covered component, isolated here so its cost is
 * visible apart from the `buildSignatureBase` row that
 * bundles it with the `@signature-params` serialization
 * and apart from the end-to-end rows that bundle it with
 * cryptography. Self-checks: the whole corpus plus the
 * illegal-component rejection are asserted exhaustively
 * outside timing first, and the measured loop re-pins every
 * case's value on every pass. Zero network, zero
 * randomness, no wall-clock assertions.
 */
function benchmarkResolveComponent(): number {
  assertResolveCorpus("outside timing");
  assertResolveIllegal();
  return measure(() => {
    assertResolveCorpus("measured pass");
  }, ITERATIONS);
}

function fmt(ops: number): string {
  const s = ops >= 1000 ? ops.toLocaleString("en-US", { maximumFractionDigits: 0 }) : ops.toFixed(1);
  const perOpUs = (1e6 / ops).toFixed(2);
  return `${s} ops/sec (${perOpUs} µs/op)`;
}

console.log("rfc9421-signing-demo benchmark");
console.log(`Node: ${process.version} on ${process.platform}/${process.arch}`);
console.log(`CPU: ${cpus()[0]?.model ?? "unknown"}`);
console.log(`Request: POST with JSON body (${Buffer.byteLength(fixture.body)} bytes), covered: @method @authority @path content-digest`);
console.log(`Iterations per op: ${ITERATIONS} (after ${WARMUP} warmup)`);
console.log("");

const results: Array<{ alg: string; op: string; ops: number }> = [];
for (const alg of [
  "ed25519",
  "hmac-sha256",
  "hmac-sha512",
  "ecdsa-p256-sha256",
  "ecdsa-p384-sha384",
  "ecdsa-p521-sha512",
  "rsa-pss-sha512",
  "rsa-v1_5-sha256",
] as const) {
  const { signOps, verifyOps } = benchmarkScenario(alg);
  results.push({ alg, op: "sign", ops: signOps });
  results.push({ alg, op: "verify", ops: verifyOps });
}
results.push({
  alg: "verifyAllLabels (2 labels)",
  op: "verify",
  ops: benchmarkMultiLabel(),
});
results.push({
  alg: "verifyAllLabelsOrThrow (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllLabelsOrThrow(),
});
results.push({
  alg: "verifyAllLabelsAsync (2 labels)",
  op: "verify",
  ops: await benchmarkVerifyAllLabelsAsync(),
});
results.push({
  alg: "verifyAllLabelsOrThrowAsync (2 labels)",
  op: "verify",
  ops: await benchmarkVerifyAllLabelsOrThrowAsync(),
});
const benchStore = offlineJwksStore();
results.push({
  alg: "JwksKeyStore.resolve (hit)",
  op: "resolve",
  ops: benchmarkJwksResolve(benchStore),
});
results.push({
  alg: "JwksKeyStore.resolve (maxStaleSec cutoff)",
  op: "resolve",
  ops: await benchmarkJwksResolveMaxStaleSec(),
});
results.push({
  alg: "JwksKeyStore.requireHttps (resolve)",
  op: "resolve",
  ops: benchmarkJwksRequireHttps(),
});
results.push({
  alg: "memoizeKeyResolver (hit)",
  op: "resolve",
  ops: benchmarkMemoizeHit(benchStore),
});
results.push({
  alg: "memoizeKeyResolver (miss)",
  op: "resolve",
  ops: benchmarkMemoizeMiss(benchStore),
});
results.push({
  alg: "memoizeAsyncKeyResolver (hit)",
  op: "resolve",
  ops: await benchmarkMemoizeAsyncHit(benchStore),
});
results.push({
  alg: "memoizeAsyncKeyResolver (miss)",
  op: "resolve",
  ops: await benchmarkMemoizeAsyncMiss(benchStore),
});
results.push({
  alg: "JwksKeyStore.exportSnapshot (3 keys)",
  op: "export",
  ops: benchmarkJwksExportSnapshot(offlineJwksExportStore()),
});
results.push({
  alg: "buildJwksDocument (3 keys)",
  op: "build",
  ops: benchmarkBuildJwksDocument(jwksDocumentEntries()),
});
results.push({
  alg: "JwksKeyStore.restoreSnapshot (3 keys)",
  op: "restore",
  ops: await benchmarkJwksRestoreSnapshot(),
});
results.push({
  alg: "JwksKeyStore.exportSignedSnapshot (3 keys)",
  op: "export",
  ops: benchmarkJwksExportSignedSnapshot(),
});
results.push({
  alg: "JwksKeyStore.restoreSignedSnapshot (3 keys)",
  op: "restore",
  ops: await benchmarkJwksRestoreSignedSnapshot(),
});
results.push({
  alg: "JwksKeyStore.clear + keyIds (3 keys)",
  op: "clear",
  ops: await benchmarkJwksClearKeyIds(),
});
results.push({
  alg: "verifyRequest keyResolver (2 keyids)",
  op: "verify",
  ops: benchmarkVerifyKeyResolver(),
});
results.push({
  alg: "verifyRequest JwksKeyStore (1 label)",
  op: "verify",
  ops: benchmarkVerifyJwksKeyStore(),
});
results.push({
  alg: "verifyRequest maxSignatureAgeSec (300s cap)",
  op: "verify",
  ops: benchmarkVerifyMaxSignatureAge(),
});
results.push({
  alg: "verifyRequest requireExpires",
  op: "verify",
  ops: benchmarkVerifyRequireExpires(),
});
results.push({
  alg: "verifyRequest requireCreated",
  op: "verify",
  ops: benchmarkVerifyRequireCreated(),
});
results.push({
  alg: "verifyRequest expectedTag",
  op: "verify",
  ops: benchmarkVerifyExpectedTag(),
});
results.push({
  alg: "verifyRequest replayCache",
  op: "verify",
  ops: benchmarkVerifyReplayCache(),
});
results.push({
  alg: "verifyRequest custom NonceStore (2 keyids)",
  op: "verify",
  ops: benchmarkVerifyCustomNonceStore(),
});
results.push({
  alg: "verifyRequest requireNonce",
  op: "verify",
  ops: benchmarkVerifyRequireNonce(),
});
results.push({
  alg: "verifyRequest candidateKeys (2 keys)",
  op: "verify",
  ops: benchmarkVerifyRequestCandidateKeys(),
});
results.push({
  alg: "verifyRequest requireContentDigest",
  op: "verify",
  ops: benchmarkVerifyRequireContentDigest(),
});
results.push({
  alg: "verifyRequest oversized signature-input (rejected)",
  op: "reject",
  ops: benchmarkVerifyOversizedSignatureInput(),
});
results.push({
  alg: "verifyRequest signature-input within limit",
  op: "verify",
  ops: benchmarkVerifySignatureInputWithinLimit(),
});
results.push({
  alg: "verifyRequest requireTag",
  op: "verify",
  ops: benchmarkVerifyRequireTag(),
});
results.push({
  alg: "verifyRequest clockSkewToleranceSec (120s)",
  op: "verify",
  ops: benchmarkVerifyClockSkewTolerance(),
});
results.push({
  alg: "verifyRequest expiredToleranceSec (120s grace)",
  op: "verify",
  ops: benchmarkVerifyExpiredTolerance(),
});
results.push({
  alg: "verifyRequest expectedKeyId",
  op: "verify",
  ops: benchmarkVerifyExpectedKeyId(),
});
results.push({
  alg: "verifyAllLabels expectedKeyIds (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllExpectedKeyIds(),
});
results.push({
  alg: "verifyAllLabels keyResolvers (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllKeyResolvers(),
});
results.push({
  alg: "verifyAllLabels JwksKeyStore (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllJwksKeyStores(),
});
results.push({
  alg: "verifyAllLabels JwksKeyStore ;key (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllJwksKeyComponents(),
});
results.push({
  alg: "verifyAllLabels content-digest (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllContentDigest(),
});
results.push({
  alg: "verifyAllLabels structuredFieldTypesByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllStructuredFieldTypesByLabel(),
});
results.push({
  alg: "verifyAllLabels requireNonceByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllRequireNonceByLabel(),
});
results.push({
  alg: "verifyAllLabels candidateKeysByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllCandidateKeysByLabel(),
});
results.push({
  alg: "verifyAllLabels candidateKeysByLabel expectedKeyIds (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllCandidateKeysExpectedKeyIds(),
});
results.push({
  alg: "verifyAllLabels requireTagByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllRequireTagByLabel(),
});
results.push({
  alg: "verifyAllLabels expectedKeyIds requireTag (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllExpectedKeyIdsRequireTag(),
});
results.push({
  alg: "verifyAllLabels requireFreshnessByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllRequireFreshnessByLabel(),
});
results.push({
  alg: "verifyAllLabels requireCreatedExpiresByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllRequireCreatedExpiresByLabel(),
});
results.push({
  alg: "verifyAllLabels expectedTags (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllExpectedTags(),
});
results.push({
  alg: "verifyAllLabels maxSignatureAgeSecByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllMaxSignatureAgeSecByLabel(),
});
results.push({
  alg: "verifyAllLabels maxSignatureLengthByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllLabelsMaxSignatureLengthByLabel(),
});
results.push({
  alg: "verifyAllLabels requireNonceByLabel maxSignatureAgeSecByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllRequireNonceMaxAgeByLabel(),
});
results.push({
  alg: "verifyAllLabels candidateKeysByLabel requireTagByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllCandidateKeysRequireTagByLabel(),
});
results.push({
  alg: "verifyAllLabels clockSkewToleranceSecByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllClockSkewToleranceSecByLabel(),
});
results.push({
  alg: "verifyAllLabels expiredToleranceSecByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllExpiredToleranceSecByLabel(),
});
results.push({
  alg: "verifyAllLabels requiredComponentsByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllRequiredComponentsByLabel(),
});
results.push({
  alg: "verifyAllLabels algFallbackByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllAlgFallbackByLabel(),
});
results.push({
  alg: "verifyAllLabels replayCacheByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllReplayCacheByLabel(),
});
results.push({
  alg: "verifyAllLabels JwksKeyStore replayCacheByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllJwksReplayCacheByLabel(),
});
results.push({
  alg: "verifyAllLabels expectedKeyIds requireNonceByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllExpectedKeyIdsRequireNonceByLabel(),
});
results.push({
  alg: "verifyAllLabels candidateKeysByLabel maxSignatureAgeSecByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllCandidateKeysMaxAgeByLabel(),
});
results.push({
  alg: "verifyRequest algFallback (infer)",
  op: "verify",
  ops: benchmarkVerifyAlgFallback(),
});
results.push({
  alg: "verifyRequest requiredComponents",
  op: "verify",
  ops: benchmarkVerifyRequiredComponents(),
});
results.push({
  alg: "verifyRequest allowedAlgs (hit, rsa-pss-sha512)",
  op: "verify",
  ops: benchmarkVerifyAllowedAlgsHit(),
});
results.push({
  alg: "verifyRequest allowedAlgs (miss, rsa-pss-sha512)",
  op: "reject",
  ops: benchmarkVerifyAllowedAlgsMiss(),
});
results.push({
  alg: "signResponse (ed25519, @status)",
  op: "sign",
  ops: benchmarkSignResponse(),
});
results.push({
  alg: "verifyResponse (ed25519, @status)",
  op: "verify",
  ops: benchmarkVerifyResponse(),
});
results.push({
  alg: "verifyResponse keyResolver (2 keyids)",
  op: "verify",
  ops: benchmarkVerifyResponseKeyResolver(),
});
results.push({
  alg: "verifyResponse requireContentDigest",
  op: "verify",
  ops: benchmarkVerifyResponseRequireContentDigest(),
});
results.push({
  alg: "addResponseSignature + verifyResponse (2 labels)",
  op: "verify",
  ops: benchmarkAddResponseSignature(),
});
results.push({
  alg: "verifyAllResponseLabels (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllResponseLabels(),
});
results.push({
  alg: "verifyAllResponseLabelsAsync (2 labels)",
  op: "verify",
  ops: await benchmarkVerifyAllResponseLabelsAsync(),
});
results.push({
  alg: "verifyAllResponseLabelsOrThrowAsync (2 labels)",
  op: "verify",
  ops: await benchmarkVerifyAllResponseLabelsOrThrowAsync(),
});
results.push({
  alg: "verifyResponseOrThrow (signed response, @status)",
  op: "verify",
  ops: benchmarkVerifyResponseOrThrow(),
});
results.push({
  alg: "verifyAllResponseLabelsOrThrow (tampered response, @status)",
  op: "throw",
  ops: benchmarkVerifyAllResponseLabelsOrThrowTampered(),
});
results.push({
  alg: "verifyResponse allowedAlgs (hit, ed25519)",
  op: "verify",
  ops: benchmarkVerifyResponseAllowedAlgsHit(),
});
results.push({
  alg: "verifyResponse allowedAlgs (miss, ed25519)",
  op: "reject",
  ops: benchmarkVerifyResponseAllowedAlgsMiss(),
});
results.push({
  alg: "verifyResponse replayCache",
  op: "verify",
  ops: benchmarkVerifyResponseReplayCache(),
});
results.push({
  alg: "verifyAllResponseLabels replayCacheByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllResponseLabelsReplayCacheByLabel(),
});
results.push({
  alg: "verifyAllResponseLabels candidateKeysByLabel (2 labels)",
  op: "verify",
  ops: benchmarkVerifyAllResponseLabelsCandidateKeysByLabel(),
});
results.push({
  alg: "JwksKeyStore.refreshIfStale (stale)",
  op: "refresh",
  ops: await benchmarkJwksRefreshIfStale(),
});
results.push({
  alg: "JwksKeyStore.refresh (8-way single-flight)",
  op: "refresh",
  ops: await benchmarkJwksConcurrentRefresh(),
});
results.push({
  alg: "JwksKeyStore.refresh (fetchRetries 2, 500/500/200)",
  op: "refresh",
  ops: await benchmarkJwksFetchRetries(),
});
results.push({
  alg: "JwksKeyStore.refresh (Retry-After 2s, 429/200)",
  op: "refresh",
  ops: await benchmarkJwksRefreshRetryAfter(),
});
results.push({
  alg: "JwksKeyStore.refresh (loopback, 3 keys)",
  op: "refresh",
  ops: await benchmarkJwksRefreshLoopback(),
});
results.push({
  alg: "JwksKeyStore.refresh (Cache-Control max-age=60)",
  op: "refresh",
  ops: await benchmarkJwksRefreshCacheControlMaxAge(),
});
results.push({
  alg: "JwksKeyStore.refresh (maxBodyBytes 128, loopback reject)",
  op: "refresh",
  ops: await benchmarkJwksRefreshMaxBodyBytes(),
});
results.push({
  alg: "JwksKeyStore.refresh (signal, pre-aborted)",
  op: "refresh",
  ops: await benchmarkJwksRefreshSignal(),
});
results.push({
  alg: "JwksKeyStore.refreshIfStale (fresh)",
  op: "refresh",
  ops: await benchmarkJwksRefreshIfStaleFresh(),
});
results.push({
  alg: "jwkThumbprint (3 JWK shapes)",
  op: "derive",
  ops: benchmarkJwkThumbprint(),
});
results.push({
  alg: "ReplayCache.check (hit, 1k)",
  op: "check",
  ops: benchmarkReplayCacheHit(),
});
results.push({
  alg: "ReplayCache.exportSnapshot (3 live)",
  op: "export",
  ops: benchmarkReplayCacheExportSnapshot(),
});
results.push({
  alg: "ReplayCache.stats (5 live)",
  op: "stats",
  ops: benchmarkReplayCacheStats(),
});
results.push({
  alg: "JwksKeyStore.stats (3 keys)",
  op: "stats",
  ops: await benchmarkJwksKeyStoreStats(),
});
results.push({
  alg: "memoizeKeyResolver stats (3 keys)",
  op: "stats",
  ops: benchmarkMemoizeKeyResolverStats(),
});
results.push({
  alg: "memoizeAsyncKeyResolver stats (3 keys)",
  op: "stats",
  ops: await benchmarkMemoizeAsyncKeyResolverStats(),
});
results.push({
  alg: "ReplayCache.fromSnapshot (4 live)",
  op: "restore",
  ops: benchmarkReplayCacheFromSnapshot(),
});
results.push({
  alg: "ReplayCache.exportSignedSnapshotsByLabel (2 labels, 8 nonces each)",
  op: "export+restore",
  ops: benchmarkReplayCacheExportSignedSnapshotsByLabel(),
});
results.push({
  alg: "ReplayCache.release (check+release+has, 8 nonces)",
  op: "release",
  ops: benchmarkReplayCacheRelease(),
});
const malformed = benchmarkMalformedReject();
results.push({
  alg: `verifyRequest (malformed, ${malformed.corpusSize} cases)`,
  op: "reject",
  ops: malformed.ops,
});
results.push({
  alg: "contentDigest sha-512 (31-byte body)",
  op: "digest",
  ops: benchmarkContentDigest("sha-512"),
});
results.push({
  alg: "contentDigest sha-256 (31-byte body)",
  op: "digest",
  ops: benchmarkContentDigest("sha-256"),
});
results.push({
  alg: "fromNodeRequest (inbound, trailers)",
  op: "normalize",
  ops: benchmarkFromNodeRequest(),
});
results.push({
  alg: "fromNodeRequest + verifyRequest (;tr trailer)",
  op: "adapt+verify",
  ops: benchmarkVerifyNodeRequestTrailer(),
});
results.push({
  alg: "fromNodeResponse (@status, loopback)",
  op: "adapt+verify",
  ops: await benchmarkFromNodeResponse(),
});
results.push({
  alg: "fromFetchResponse (@status, loopback)",
  op: "adapt+verify",
  ops: await benchmarkFromFetchResponse(),
});
results.push({
  alg: "fromFetchRequest + verifyRequest (inbound, gateway)",
  op: "adapt+verify",
  ops: benchmarkFromFetchRequest(),
});
results.push({
  alg: "fromNodeResponse + verifyAllLabels (@status, loopback, 2 labels)",
  op: "adapt+verify",
  ops: await benchmarkFromNodeResponseVerifyAllLabels(),
});
results.push({
  alg: "fromNodeRequest + verifyAllLabels (loopback, 2 labels)",
  op: "adapt+verify",
  ops: await benchmarkFromNodeRequestVerifyAllLabels(),
});
results.push({
  alg: "fromNodeRequest + verifyAllLabels (;tr trailer, loopback, 2 labels)",
  op: "adapt+verify",
  ops: await benchmarkFromNodeRequestVerifyAllLabelsTrailers(),
});
results.push({
  alg: "fromNodeResponse + verifyAllLabels (;tr trailer, loopback, 2 labels)",
  op: "adapt+verify",
  ops: await benchmarkFromNodeResponseVerifyAllLabelsTrailers(),
});
results.push({
  alg: "createVerifiedHandler (signed POST, loopback)",
  op: "verify",
  ops: await benchmarkCreateVerifiedHandler(),
});
results.push({
  alg: "createVerifiedHandler (unsigned POST, loopback)",
  op: "verify",
  ops: await benchmarkCreateVerifiedHandlerUnsigned(),
});
results.push({
  alg: "verifiedFetch (signed POST, loopback)",
  op: "sign+fetch+verify",
  ops: await benchmarkVerifiedFetch(),
});
results.push({
  alg: "verifiedFetch multi-label (signed POST, loopback, 2 labels)",
  op: "sign+fetch+verify",
  ops: await benchmarkVerifiedFetchMultiLabel(),
});
results.push({
  alg: "verifiedFetch redirect (default error, loopback 302)",
  op: "reject",
  ops: await benchmarkVerifiedFetchRedirect(),
});
results.push({
  alg: "verifiedFetch timeout (hang, loopback, 10ms)",
  op: "reject",
  ops: await benchmarkVerifiedFetchTimeout(),
});
results.push({
  alg: "verifiedFetch maxBodyBytes (reject oversized, loopback, 64B cap)",
  op: "reject+verify",
  ops: await benchmarkVerifiedFetchMaxBodyBytes(),
});
results.push({
  alg: "verifiedFetch async keyResolver (signed POST, loopback)",
  op: "sign+fetch+verify",
  ops: await benchmarkVerifiedFetchAsync(),
});
results.push({
  alg: "createVerifiedFetchHandler (signed POST, in-process)",
  op: "verify+sign",
  ops: await benchmarkCreateVerifiedFetchHandler(),
});
results.push({
  alg: "createVerifiedHandlerAsync (signed POST, loopback)",
  op: "verify",
  ops: await benchmarkCreateVerifiedHandlerAsync(),
});
results.push({
  alg: "createVerifiedFetchHandlerAsync (signed POST, in-process)",
  op: "verify+sign",
  ops: await benchmarkCreateVerifiedFetchHandlerAsync(),
});
results.push({
  alg: "JWK round-trip P-256",
  op: "roundtrip",
  ops: benchmarkJwkRoundTrip(
    "P-256",
    generateP256KeyPair().publicKey,
    exportPublicKeyJwkP256,
    importPublicKeyJwkP256,
  ),
});
results.push({
  alg: "JWK round-trip P-384",
  op: "roundtrip",
  ops: benchmarkJwkRoundTrip(
    "P-384",
    generateP384KeyPair().publicKey,
    exportPublicKeyJwkP384,
    importPublicKeyJwkP384,
  ),
});
results.push({
  alg: "JWK round-trip P-521",
  op: "roundtrip",
  ops: benchmarkJwkRoundTrip(
    "P-521",
    generateP521KeyPair().publicKey,
    exportPublicKeyJwkP521,
    importPublicKeyJwkP521,
  ),
});
results.push({
  alg: "JWK round-trip RSA-2048",
  op: "roundtrip",
  ops: benchmarkJwkRoundTrip(
    "RSA",
    generateRsaPssKeyPair().publicKey,
    exportPublicKeyJwkRsa,
    importPublicKeyJwkRsa,
  ),
});
results.push({
  alg: "JWK round-trip ed25519",
  op: "roundtrip",
  ops: benchmarkJwkRoundTripEd25519(),
});
results.push({
  alg: "JWK round-trip HMAC oct (HS256 + HS512)",
  op: "roundtrip",
  ops: benchmarkSymmetricJwkRoundTrip(),
});
results.push({
  alg: "PEM round-trip ed25519",
  op: "roundtrip",
  ops: benchmarkPemRoundTrip(),
});
results.push({
  alg: "importPrivateKeyJwk (ed25519 + P-256)",
  op: "import",
  ops: benchmarkImportPrivateKeyJwk(),
});
results.push({
  alg: "exportPrivateKeyJwkP256 (P-256)",
  op: "export",
  ops: benchmarkExportPrivateKeyJwkP256(),
});
results.push({
  alg: "describeKey (6 key shapes)",
  op: "describe",
  ops: benchmarkDescribeKey(),
});
results.push({
  alg: "inferAlgFromKeyShape (6 key shapes)",
  op: "infer",
  ops: benchmarkInferAlgFromKeyShape(),
});
results.push({
  alg: "algMatchesKeyShape (6 shapes ×2)",
  op: "match",
  ops: benchmarkAlgMatchesKeyShape(),
});
results.push({
  alg: "buildSignatureBase (4 components)",
  op: "build",
  ops: benchmarkBuildSignatureBase(),
});
results.push({
  alg: "signRequest (ed25519, end-to-end)",
  op: "sign",
  ops: benchmarkSignRequest(),
});
results.push({
  alg: "listSignatureLabels (2 labels)",
  op: "parse",
  ops: benchmarkListSignatureLabels(),
});
results.push({
  alg: "parseSignatureInput (merchant)",
  op: "parse",
  ops: benchmarkParseSignatureInput(),
});
results.push({
  alg: "parseSignatureField (merchant)",
  op: "parse",
  ops: benchmarkParseSignatureField(),
});
results.push({
  alg: "canonicalizeStructuredFieldValue (6 values)",
  op: "canon",
  ops: benchmarkCanonicalizeStructuredFieldValue(),
});
results.push({
  alg: "canonicalizeStructuredFieldValue (8 values, registry corpus)",
  op: "canon",
  ops: benchmarkCanonicalizeStructuredFieldValueRegistryCorpus(),
});
results.push({
  alg: "canonicalizeStructuredFieldValueAs (8 values, registry)",
  op: "canon",
  ops: benchmarkCanonicalizeStructuredFieldValueAsRegistry(),
});
results.push({
  alg: "serializeDictionaryMemberValue (6 keys)",
  op: "extract",
  ops: benchmarkSerializeDictionaryMemberValue(),
});
results.push({
  alg: "serializeSignatureParams (5 cases)",
  op: "serialize",
  ops: benchmarkSerializeSignatureParams(),
});
results.push({
  alg: "generateNonce (16 + 32 bytes)",
  op: "generate",
  ops: benchmarkGenerateNonce(),
});
results.push({
  alg: "generateHmacSecret (32 + 64 bytes)",
  op: "generate",
  ops: benchmarkGenerateHmacSecret(),
});
results.push({
  alg: "generateKeyPairs (ed25519 + P-256)",
  op: "generate",
  ops: benchmarkGenerateKeyPairs(),
});
results.push({
  alg: "verifyRequestOrThrow (valid)",
  op: "verify",
  ops: benchmarkVerifyRequestOrThrowOk(),
});
results.push({
  alg: "verifyRequestOrThrow (tampered)",
  op: "throw",
  ops: benchmarkVerifyRequestOrThrowTampered(),
});
results.push({
  alg: "verifyRequestAsync (ed25519)",
  op: "verify",
  ops: await benchmarkVerifyRequestAsync(),
});
results.push({
  alg: "verifyRequestOrThrowAsync (ed25519)",
  op: "verify",
  ops: await benchmarkVerifyRequestOrThrowAsync(),
});
results.push({
  alg: "verifyResponseAsync (ed25519, @status)",
  op: "verify",
  ops: await benchmarkVerifyResponseAsync(),
});
results.push({
  alg: "verifyResponseOrThrowAsync (ed25519, @status)",
  op: "verify",
  ops: await benchmarkVerifyResponseOrThrowAsync(),
});
results.push({
  alg: "getHeader/getHeaderRaw (9 names ×2)",
  op: "lookup",
  ops: benchmarkGetHeader(),
});
results.push({
  alg: "joinHeaderValues (9 cases)",
  op: "join",
  ops: benchmarkJoinHeaderValues(),
});
results.push({
  alg: "contentDigestAlgOf (10 cases)",
  op: "identify",
  ops: benchmarkContentDigestAlgOf(),
});
results.push({
  alg: "assertHmacSecretLength (10 cases)",
  op: "guard",
  ops: benchmarkAssertHmacSecretLength(),
});
results.push({
  alg: "assertRsaModulusLength (7 cases)",
  op: "guard",
  ops: benchmarkAssertRsaModulusLength(),
});
results.push({
  alg: "signatureInputValue (4 cases)",
  op: "serialize",
  ops: benchmarkSignatureInputValue(),
});
results.push({
  alg: "assertContentDigestAlg (10 cases)",
  op: "guard",
  ops: benchmarkAssertContentDigestAlg(),
});
results.push({
  alg: "resolveComponent (18 cases)",
  op: "resolve",
  ops: benchmarkResolveComponent(),
});

console.log("alg                                    op      throughput");
console.log("--------------------------------------------------------------------");
for (const r of results) {
  console.log(`${r.alg.padEnd(38)} ${r.op.padEnd(7)} ${fmt(r.ops)}`);
}
console.log("");
console.log("Numbers are machine-local measurements, not guarantees.");
