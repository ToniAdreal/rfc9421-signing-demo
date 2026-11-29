import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createServer, request } from "node:http";
import type { AddressInfo, Socket } from "node:net";
import {
  createHmac,
  createPublicKey,
  createSecretKey,
  createSign,
  generateKeyPairSync,
  sign as edSign,
  type KeyObject,
} from "node:crypto";
import { fileURLToPath } from "node:url";
import path from "node:path";
import {
  addSignature,
  algMatchesKeyShape,
  assertContentDigestAlg,
  assertHmacSecretLength,
  assertRsaModulusLength,
  exportPrivateKeyJwk,
  exportPrivateKeyJwkP256,
  exportPrivateKeyJwkP384,
  exportPrivateKeyJwkP521,
  exportPrivateKeyJwkRsa,
  exportPublicKeyJwk,
  exportPublicKeyJwkP256,
  exportPublicKeyJwkP384,
  exportPublicKeyJwkP521,
  exportPublicKeyJwkRsa,
  exportSignedSnapshotsByLabel,
  exportSymmetricKeyJwk,
  fromFetchRequest,
  fromNodeRequest,
  generateEd25519KeyPair,
  generateHmacSecret,
  generateP256KeyPair,
  generateP384KeyPair,
  generateP521KeyPair,
  generateRsaPssKeyPair,
  generateRsaV15KeyPair,
  getHeader,
  getHeaderRaw,
  importPrivateKeyJwk,
  importPublicKeyJwkP256,
  importPublicKeyJwkP384,
  importPublicKeyJwkP521,
  importPublicKeyJwkRsa,
  importSymmetricKeyJwk,
  inferAlgFromKeyShape,
  joinHeaderValues,
  JwksKeyStore,
  MAX_COVERED_COMPONENTS,
  MAX_TAG_LENGTH,
  parseSignatureField,
  parseSignatureInput,
  ReplayCache,
  buildSignatureBase,
  canonicalizeStructuredFieldValue,
  canonicalizeStructuredFieldValueAs,
  contentDigest,
  createVerifiedFetchHandler,
  createVerifiedHandler,
  describeKey,
  resolveComponent,
  secretKey,
  signRequest,
  signResponse,
  signatureInputValue,
  verifyRequest,
  verifyRequestAsync,
  verifyAllLabels,
  verifyResponse,
  verifyResponseAsync,
  type NonceStore,
  type VerifyResult,
} from "../src/index.js";
import {
  DEMO_ALG_FALLBACK_BY_LABEL_COVERED,
  DEMO_ALG_FALLBACK_BY_LABEL_CREATED,
  DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_ALG,
  DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_KEY_ID,
  DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_LABEL,
  DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_REJECT_CODE,
  DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_REJECT_REASON,
  DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_ALG,
  DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_KEY_ID,
  DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_LABEL,
  DEMO_ALG_FALLBACK_BY_LABEL_NOW,
  DEMO_ALG_FALLBACK_BY_LABEL_URL,
  DEMO_ALG_FALLBACK_DATE,
  DEMO_ALG_FALLBACK_DEFAULT_CODE,
  DEMO_ALG_FALLBACK_INCOMPATIBLE_ERROR,
  DEMO_ALG_FALLBACK_INFERRED_ALG,
  DEMO_ALG_FALLBACK_KEY_ID,
  DEMO_ALG_FALLBACK_LABEL,
  DEMO_ALG_FALLBACK_SECRET_B64,
  DEMO_ALG_FALLBACK_SIGNATURE,
  DEMO_ALG_FALLBACK_SIGNATURE_INPUT,
  DEMO_ALG_FALLBACK_UNINFERRABLE_ERROR,
  DEMO_ALG_FALLBACK_URL,
  DEMO_ALLOWED_ALGS_ED_KEY_ID,
  DEMO_ALLOWED_ALGS_ED_NONCE,
  DEMO_ALLOWED_ALGS_LABEL,
  DEMO_ALLOWED_ALGS_NOW,
  DEMO_ALLOWED_ALGS_REJECT_CODE,
  DEMO_ALLOWED_ALGS_RSA_KEY_ID,
  DEMO_ALLOWED_ALGS_RSA_NONCE,
  DEMO_BODY,
  DEMO_RESPONSE_SIGNING_BODY,
  DEMO_RESPONSE_SIGNING_KEY_ID,
  DEMO_RESPONSE_SIGNING_LABEL,
  DEMO_RESPONSE_SIGNING_NONCE,
  DEMO_RESPONSE_SIGNING_STATUS,
  DEMO_RESPONSE_SIGNING_TAMPERED_STATUS,
  DEMO_RESPONSE_SIGNING_TAMPER_CODE,
  DEMO_COVERED_COMPONENTS,
  DEMO_CREATED,
  DEMO_DIGEST_GUARD_ACCEPTED,
  DEMO_DIGEST_GUARD_ERRORS,
  DEMO_DIGEST_GUARD_REJECTED,
  DEMO_GATEWAY_KEY_ID,
  DEMO_GATEWAY_RESPONSE_BODY,
  DEMO_GATEWAY_RESPONSE_KEY_ID,
  DEMO_GATEWAY_RESPONSE_NONCE,
  DEMO_GATEWAY_RESPONSE_PATH,
  DEMO_GATEWAY_RESPONSE_STATUS,
  DEMO_GATEWAY_RESPONSE_TAMPER_CODE,
  DEMO_GATEWAY_RESPONSE_TAMPERED_STATUS,
  DEMO_FETCH_RESPONSE_KEY_ID,
  DEMO_FETCH_RESPONSE_NONCE,
  DEMO_FETCH_RESPONSE_TAMPER_CODE,
  DEMO_FETCH_RESPONSE_TAMPERED_BODY,
  DEMO_FETCH_REQUEST_COVERED_COMPONENTS,
  DEMO_FETCH_REQUEST_KEY_ID,
  DEMO_FETCH_REQUEST_NONCE,
  DEMO_FETCH_REQUEST_PATH,
  DEMO_FETCH_REQUEST_SCHEME_GUARD_ERROR,
  DEMO_FETCH_REQUEST_SCHEME_GUARD_FTP_URL,
  DEMO_FETCH_REQUEST_SCHEME_GUARD_HTTPS_URL,
  DEMO_FETCH_REQUEST_SCHEME_GUARD_KEY_ID,
  DEMO_FETCH_REQUEST_SCHEME_GUARD_NONCE,
  DEMO_FETCH_REQUEST_TAMPER_CODE,
  DEMO_VERIFIED_FETCH_GET_NONCE,
  DEMO_VERIFIED_FETCH_KEY_ID,
  DEMO_VERIFIED_FETCH_MULTI_GATEWAY_KEY_ID,
  DEMO_VERIFIED_FETCH_MULTI_GATEWAY_LABEL,
  DEMO_VERIFIED_FETCH_MULTI_GATEWAY_NONCE,
  DEMO_VERIFIED_FETCH_MULTI_MERCHANT_KEY_ID,
  DEMO_VERIFIED_FETCH_MULTI_MERCHANT_LABEL,
  DEMO_VERIFIED_FETCH_MULTI_MERCHANT_NONCE,
  DEMO_VERIFIED_FETCH_POST_BODY,
  DEMO_VERIFIED_FETCH_POST_NONCE,
  DEMO_VERIFIED_FETCH_REDIRECT_DEFAULT_ERROR,
  DEMO_VERIFIED_FETCH_REDIRECT_NONCE,
  DEMO_DUAL_RESPONSE_GATEWAY_KEY_ID,
  DEMO_DUAL_RESPONSE_GATEWAY_LABEL,
  DEMO_DUAL_RESPONSE_GATEWAY_NONCE,
  DEMO_DUAL_RESPONSE_MERCHANT_KEY_ID,
  DEMO_DUAL_RESPONSE_MERCHANT_LABEL,
  DEMO_DUAL_RESPONSE_MERCHANT_NONCE,
  DEMO_DUAL_RESPONSE_TAMPER_CODE,
  DEMO_ADD_RESPONSE_SIG_GATEWAY_KEY_ID,
  DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL,
  DEMO_ADD_RESPONSE_SIG_GATEWAY_NONCE,
  DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID,
  DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL,
  DEMO_ADD_RESPONSE_SIG_MERCHANT_NONCE,
  DEMO_ADD_RESPONSE_SIG_TAMPER_CODE,
  DEMO_INBOUND_COVERED_COMPONENTS,
  DEMO_INBOUND_HOST,
  DEMO_INBOUND_NONCE,
  DEMO_INBOUND_TRACE_HOPS,
  DEMO_INBOUND_URL,
  DEMO_INBOUND_WRONG_SCHEME,
  DEMO_GATEWAY_LABEL,
  DEMO_GATEWAY_SECRET,
  DEMO_GATEWAY_COVERED_COMPONENTS,
  DEMO_PER_LABEL_SIGNATURE_INPUT_LIMIT_SIG1,
  DEMO_PER_LABEL_SIGNATURE_LIMIT_GATEWAY,
  DEMO_DUAL_SIGNATURE_INPUT_LENGTH,
  DEMO_DUAL_SIGNATURE_LENGTH,
  DEMO_GENERATED_LONG_NONCE_BYTES,
  DEMO_GENERATED_LONG_NONCE_LENGTH,
  DEMO_GENERATED_NONCE_BYTES,
  DEMO_GENERATED_NONCE_LENGTH,
  DEMO_GET_HEADER_EXPECTED,
  DEMO_GET_HEADER_LOOKUP_NAME,
  DEMO_GET_HEADER_MISSING_NAME,
  DEMO_GET_HEADER_RAW_EXPECTED,
  DEMO_GET_HEADER_SINGLE_LOOKUP_NAME,
  DEMO_GET_HEADER_SINGLE_STORED_NAME,
  DEMO_GET_HEADER_SINGLE_VALUE,
  DEMO_GET_HEADER_STORED_NAME,
  DEMO_GET_HEADER_VALUES,
  DEMO_DICT_MEMBER_EXTRACTION,
  DEMO_DICT_MEMBER_MISSING_KEY,
  DEMO_DICT_MEMBER_VALUE,
  DEMO_KEY_REGISTRY_COMPONENT,
  DEMO_KEY_REGISTRY_LIST_SIGN_ERROR,
  DEMO_SF_CANONICALIZATION,
  DEMO_SF_EXPLICIT_TYPE,
  DEMO_SF_EXPLICIT_TYPE_EMPTY_ERROR,
  DEMO_SF_TYPES_BY_LABEL_COVERED,
  DEMO_SF_TYPES_BY_LABEL_CREATED,
  DEMO_SF_TYPES_BY_LABEL_DICT_VALUE,
  DEMO_SF_TYPES_BY_LABEL_GATEWAY_KEY_ID,
  DEMO_SF_TYPES_BY_LABEL_GATEWAY_LABEL,
  DEMO_SF_TYPES_BY_LABEL_MERCHANT_KEY_ID,
  DEMO_SF_TYPES_BY_LABEL_MERCHANT_LABEL,
  DEMO_SF_TYPES_BY_LABEL_NOW,
  DEMO_SF_TYPES_BY_LABEL_REJECT_CODE,
  DEMO_SF_TYPES_BY_LABEL_REJECT_REASON,
  DEMO_SF_TYPES_BY_LABEL_TOKEN_VALUE,
  DEMO_SF_TYPES_BY_LABEL_URL,
  DEMO_SIG_PARAMS_SERIALIZATION,
  DEMO_SIGN_GUARD_ERRORS,
  DEMO_SIGN_GUARD_LONG_TAG,
  DEMO_SIGN_GUARD_LONG_TAG_LENGTH,
  DEMO_SIGN_GUARD_MANY_COMPONENTS_COUNT,
  DEMO_SIGN_GUARD_UNKNOWN_ALG,
  DEMO_SIG_INPUT_ALT_COMPONENTS,
  DEMO_SIG_INPUT_ALT_EXPECTED,
  DEMO_SIG_INPUT_ALT_LABEL,
  DEMO_SIG_INPUT_ALT_PARAMS,
  DEMO_SIG_INPUT_EXPECTED,
  DEMO_SIG_INPUT_LABEL,
  DEMO_SIG_INPUT_PARAMS,
  DEMO_JWKS_AUTO_REFRESH_CLEAR_CALLS,
  DEMO_JWKS_AUTO_REFRESH_CLEARED_REFRESHES,
  DEMO_JWKS_AUTO_REFRESH_CLEARED_SIZE,
  DEMO_JWKS_AUTO_REFRESH_FETCH_CALLS,
  DEMO_JWKS_AUTO_REFRESH_INTERVAL_MS,
  DEMO_JWKS_AUTO_REFRESH_KEY_ID,
  DEMO_JWKS_AUTO_REFRESH_LAST_REFRESHED_AT,
  DEMO_JWKS_AUTO_REFRESH_REFRESHES,
  DEMO_JWKS_AUTO_REFRESH_SECOND_START_ERROR,
  DEMO_JWKS_AUTO_REFRESH_SIZE,
  DEMO_JWKS_AUTO_REFRESH_STALE_ADVANCE_SEC,
  DEMO_JWKS_AUTO_REFRESH_STOP_CLEAR_CALLS,
  DEMO_JWKS_AUTO_REFRESH_STOPPED_FETCH_CALLS,
  DEMO_JWKS_AUTO_REFRESH_TTL_SEC,
  DEMO_JWKS_SINGLE_FLIGHT_CONCURRENCY,
  DEMO_JWKS_SINGLE_FLIGHT_FETCH_CALLS,
  DEMO_JWKS_SINGLE_FLIGHT_FETCH_CALLS_AFTER_SERIAL,
  DEMO_JWKS_SINGLE_FLIGHT_KEY_ID,
  DEMO_JWKS_SINGLE_FLIGHT_LAST_REFRESHED_AT,
  DEMO_JWKS_SINGLE_FLIGHT_REFRESHES,
  DEMO_JWKS_SINGLE_FLIGHT_REFRESHES_AFTER_SERIAL,
  DEMO_JWKS_SINGLE_FLIGHT_STATS,
  DEMO_JWKS_SINGLE_FLIGHT_STATS_AFTER_SERIAL,
  DEMO_JWKS_SINGLE_FLIGHT_TTL_SEC,
  DEMO_ASYNC_KEY_RESOLVER_CALLS_AFTER_NEW,
  DEMO_ASYNC_KEY_RESOLVER_CALLS_AFTER_OLD,
  DEMO_ASYNC_KEY_RESOLVER_CALLS_AFTER_RETIRED,
  DEMO_ASYNC_KEY_RESOLVER_CALLS_AFTER_UNKNOWN,
  DEMO_ASYNC_KEY_RESOLVER_NEW_KEY_ID,
  DEMO_ASYNC_KEY_RESOLVER_NEW_NONCE,
  DEMO_ASYNC_KEY_RESOLVER_OLD_KEY_ID,
  DEMO_ASYNC_KEY_RESOLVER_OLD_NONCE,
  DEMO_ASYNC_KEY_RESOLVER_THROWING_CALLS,
  DEMO_ASYNC_KEY_RESOLVER_THROWING_CODE,
  DEMO_ASYNC_KEY_RESOLVER_THROWING_REASON,
  DEMO_ASYNC_KEY_RESOLVER_UNKNOWN_KEY_ID,
  DEMO_ASYNC_KEY_RESOLVER_UNKNOWN_NONCE,
  DEMO_ASYNC_KEY_RESOLVER_UNRESOLVED_CODE,
  DEMO_ASYNC_RESPONSE_KEY_RESOLVER_CALLS_AFTER_NEW,
  DEMO_ASYNC_RESPONSE_KEY_RESOLVER_CALLS_AFTER_OLD,
  DEMO_ASYNC_RESPONSE_KEY_RESOLVER_CALLS_AFTER_RETIRED,
  DEMO_ASYNC_RESPONSE_KEY_RESOLVER_NEW_KEY_ID,
  DEMO_ASYNC_RESPONSE_KEY_RESOLVER_NEW_NONCE,
  DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_KEY_ID,
  DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_NONCE,
  DEMO_ASYNC_RESPONSE_KEY_RESOLVER_UNRESOLVED_CODE,
  DEMO_JWKS_FETCHED_AT_SEC,
  DEMO_JWKS_URL,
  DEMO_HMAC_GUARD_ACCEPTED,
  DEMO_HMAC_GUARD_ERRORS,
  DEMO_HMAC_GUARD_REJECTED,
  DEMO_HMAC_SECRET_GEN_512_KEY_ID,
  DEMO_HMAC_SECRET_GEN_512_NONCE,
  DEMO_HMAC_SECRET_GEN_FLOOR_ERROR,
  DEMO_HMAC_SECRET_GEN_KEY_ID,
  DEMO_HMAC_SECRET_GEN_NONCE,
  DEMO_HMAC_SECRET_GEN_ROTATED_KEY_ID,
  DEMO_HMAC_SECRET_GEN_ROTATED_NONCE,
  DEMO_HMAC_SECRET_GEN_ROTATION_MISMATCH_CODE,
  DEMO_OCT_JWK_IMPORT_ERROR,
  DEMO_OCT_JWK_KEY_ID,
  DEMO_OCT_JWK_NONCE,
  DEMO_OCT_JWK_SECRET,
  DEMO_RSA_GUARD_ACCEPTED,
  DEMO_RSA_GUARD_CONTEXT,
  DEMO_RSA_GUARD_ERRORS,
  DEMO_RSA_GUARD_REJECTED,
  DEMO_RSA_JWK_ALG,
  DEMO_RSA_JWK_E,
  DEMO_RSA_JWK_E_LENGTH,
  DEMO_RSA_JWK_KEY_ID,
  DEMO_RSA_JWK_LABEL,
  DEMO_RSA_JWK_MISMATCH_ERROR,
  DEMO_RSA_JWK_N_LENGTH,
  DEMO_RSA_JWK_NONCE,
  DEMO_RSA_V15_ALG,
  DEMO_RSA_V15_KEY_ID,
  DEMO_RSA_V15_LABEL,
  DEMO_RSA_V15_NONCE,
  DEMO_RSA_V15_TAMPERED_CODE,
  DEMO_JWKS_REFRESH_CALLS_AFTER_LOAD,
  DEMO_JWKS_REFRESH_CALLS_AFTER_ROTATION,
  DEMO_JWKS_REFRESH_FRESH_AT_SEC,
  DEMO_JWKS_REFRESH_LABEL,
  DEMO_JWKS_REFRESH_NEW_KEY_ID,
  DEMO_JWKS_REFRESH_NEW_NONCE,
  DEMO_JWKS_REFRESH_OLD_KEY_ID,
  DEMO_JWKS_REFRESH_OLD_NONCE,
  DEMO_JWKS_REFRESH_RETIRED_CODE,
  DEMO_JWKS_REFRESH_STALE_AT_SEC,
  DEMO_JWKS_REFRESH_TTL_SEC,
  DEMO_JWKS_MAX_STALE_BOUNDARY_AT_SEC,
  DEMO_JWKS_MAX_STALE_CALLS_AFTER_REFRESH,
  DEMO_JWKS_MAX_STALE_CODE,
  DEMO_JWKS_MAX_STALE_FRESH_AT_SEC,
  DEMO_JWKS_MAX_STALE_KEY_ID,
  DEMO_JWKS_MAX_STALE_LABEL,
  DEMO_JWKS_MAX_STALE_NONCE,
  DEMO_JWKS_MAX_STALE_PAST_AT_SEC,
  DEMO_JWKS_MAX_STALE_RESOLUTIONS,
  DEMO_JWKS_MAX_STALE_SEC,
  DEMO_JWKS_SNAPSHOT_ALG,
  DEMO_JWKS_SNAPSHOT_EXPORT_ERROR,
  DEMO_JWKS_SNAPSHOT_FETCH_CALLS,
  DEMO_JWKS_SNAPSHOT_KEY_COUNT,
  DEMO_JWKS_SNAPSHOT_KEY_ID,
  DEMO_JWKS_SNAPSHOT_LABEL,
  DEMO_JWKS_SNAPSHOT_NONCE,
  DEMO_JWKS_SNAPSHOT_POISON_D,
  DEMO_JWKS_SNAPSHOT_POISON_ERROR,
  DEMO_JWKS_SIGNED_SNAPSHOT_ALG,
  DEMO_JWKS_SIGNED_SNAPSHOT_FETCH_CALLS,
  DEMO_JWKS_SIGNED_SNAPSHOT_KEY_COUNT,
  DEMO_JWKS_SIGNED_SNAPSHOT_KEY_ID,
  DEMO_JWKS_SIGNED_SNAPSHOT_LABEL,
  DEMO_JWKS_SIGNED_SNAPSHOT_NONCE,
  DEMO_JWKS_SIGNED_SNAPSHOT_SECRET,
  DEMO_JWKS_SIGNED_SNAPSHOT_TAMPER_ERROR,
  DEMO_JWKS_OBSERVABILITY_ALG,
  DEMO_JWKS_OBSERVABILITY_BOUNDARY_AT_SEC,
  DEMO_JWKS_OBSERVABILITY_FETCH_CALLS,
  DEMO_JWKS_OBSERVABILITY_KEY_ID,
  DEMO_JWKS_OBSERVABILITY_LABEL,
  DEMO_JWKS_OBSERVABILITY_NONCE,
  DEMO_JWKS_OBSERVABILITY_STATS,
  DEMO_JWKS_OBSERVABILITY_TTL_SEC,
  DEMO_JWKS_OBSERVABILITY_UNKNOWN_KEY_ID,
  DEMO_JWKS_CONDITIONAL_REFRESH_ETAG,
  DEMO_JWKS_CONDITIONAL_REFRESH_FETCH_CALLS,
  DEMO_JWKS_CONDITIONAL_REFRESH_KEY_ID,
  DEMO_JWKS_CONDITIONAL_REFRESH_NONCE,
  DEMO_JWKS_CONDITIONAL_REFRESH_STATS,
  DEMO_JWKS_CONDITIONAL_REFRESH_TTL_SEC,
  DEMO_JWKS_CLEAR_CODE_AFTER_CLEAR,
  DEMO_JWKS_CLEAR_FETCH_CALLS,
  DEMO_JWKS_CLEAR_KEY_ID,
  DEMO_JWKS_CLEAR_NONCE,
  DEMO_JWKS_CLEAR_SIZE_AFTER_CLEAR,
  DEMO_JWKS_CLEAR_STATS_AFTER_CLEAR,
  DEMO_JWKS_CLEAR_STATS_AFTER_REFETCH,
  DEMO_JWKS_CLEAR_STATS_BEFORE,
  DEMO_JWKS_CLEAR_TTL_SEC,
  DEMO_JWKS_FETCH_RETRY_BACKOFF_MS,
  DEMO_JWKS_FETCH_RETRY_FETCH_CALLS,
  DEMO_JWKS_FETCH_RETRY_KEY_ID,
  DEMO_JWKS_FETCH_RETRY_NOT_FOUND_ERROR,
  DEMO_JWKS_FETCH_RETRY_NOT_FOUND_FETCH_CALLS,
  DEMO_JWKS_FETCH_RETRY_NOT_FOUND_SLEEP_CALLS,
  DEMO_JWKS_FETCH_RETRY_RETRIES,
  DEMO_JWKS_FETCH_RETRY_SIZE,
  DEMO_JWKS_FETCH_RETRY_SLEEP_CALLS,
  DEMO_JWKS_FETCH_TIMEOUT_CONTROL_FETCH_CALLS,
  DEMO_JWKS_FETCH_TIMEOUT_CONTROL_KEY_ID,
  DEMO_JWKS_FETCH_TIMEOUT_CONTROL_MS,
  DEMO_JWKS_FETCH_TIMEOUT_CONTROL_SIZE,
  DEMO_JWKS_FETCH_TIMEOUT_ERROR,
  DEMO_JWKS_FETCH_TIMEOUT_FETCH_CALLS,
  DEMO_JWKS_FETCH_TIMEOUT_KEY_ID,
  DEMO_JWKS_FETCH_TIMEOUT_MS,
  DEMO_JWKS_FETCH_TIMEOUT_NONCE,
  DEMO_JWKS_FETCH_TIMEOUT_SIZE,
  DEMO_JWKS_FETCH_TIMEOUT_STATS,
  DEMO_JWKS_MAX_BODY_BYTES,
  DEMO_JWKS_MAX_BODY_CONTENT_LENGTH,
  DEMO_JWKS_MAX_BODY_CONTENT_LENGTH_ERROR,
  DEMO_JWKS_MAX_BODY_ERROR,
  DEMO_JWKS_MAX_BODY_FETCH_CALLS,
  DEMO_JWKS_MAX_BODY_HEALTHY_BYTES,
  DEMO_JWKS_MAX_BODY_KEY_ID,
  DEMO_JWKS_MAX_BODY_LAST_REFRESHED_AT,
  DEMO_JWKS_MAX_BODY_RECEIVED_BYTES,
  DEMO_JWKS_MAX_BODY_SECOND_KEY_ID,
  DEMO_JWKS_MAX_BODY_SIZE,
  DEMO_JWKS_MAX_BODY_TEXT_CALLS,
  DEMO_JWKS_PUBLISH_ED_ALG,
  DEMO_JWKS_PUBLISH_ED_KEY_ID,
  DEMO_JWKS_PUBLISH_ED_NONCE,
  DEMO_JWKS_PUBLISH_FETCH_CALLS,
  DEMO_JWKS_PUBLISH_KEY_COUNT,
  DEMO_JWKS_PUBLISH_P256_ALG,
  DEMO_JWKS_PUBLISH_P256_KEY_ID,
  DEMO_JWKS_PUBLISH_P256_NONCE,
  DEMO_JWKS_REQUIRE_HTTPS_DEFAULT_FETCH_CALLS,
  DEMO_JWKS_REQUIRE_HTTPS_ERROR,
  DEMO_JWKS_REQUIRE_HTTPS_KEY_ID,
  DEMO_JWKS_REQUIRE_HTTPS_REJECTED_FETCH_CALLS,
  DEMO_JWKS_REQUIRE_HTTPS_SIZE,
  DEMO_JWK_TAMPERED_CODE,
  DEMO_JOIN_COVERED_COMPONENTS,
  DEMO_JOIN_EXPECTED,
  DEMO_JOIN_HEADER,
  DEMO_JOIN_LABEL,
  DEMO_JOIN_NONCE,
  DEMO_JOIN_VALUES,
  DEMO_JOIN_WRONG_CODE,
  DEMO_JOIN_WRONG_VALUE,
  DEMO_KEY_ID,
  DEMO_KEY_INTROSPECTION_ED25519_ALG,
  DEMO_KEY_INTROSPECTION_ED25519_DESCRIPTION,
  DEMO_KEY_INTROSPECTION_HMAC_ALG,
  DEMO_KEY_INTROSPECTION_HMAC_DESCRIPTION,
  DEMO_KEY_INTROSPECTION_P256_ALG,
  DEMO_KEY_INTROSPECTION_P256_DESCRIPTION,
  DEMO_MAIN_DIGEST_ALG,
  DEMO_MEMOIZED_CALLS_AFTER_REPEAT,
  DEMO_MEMOIZED_CALLS_AFTER_SECOND_KEY,
  DEMO_MEMOIZED_NONCE,
  DEMO_MEMOIZED_SECOND_KEY_ID,
  DEMO_MEMOIZED_TTL_SEC,
  DEMO_NONCE,
  DEMO_P256_ALG,
  DEMO_P256_KEY_ID,
  DEMO_P256_LABEL,
  DEMO_P256_NONCE,
  DEMO_P256_TAMPERED_CODE,
  DEMO_P384_ALG,
  DEMO_P384_KEY_ID,
  DEMO_P384_LABEL,
  DEMO_P384_NONCE,
  DEMO_P384_TAMPERED_CODE,
  DEMO_P521_ALG,
  DEMO_P521_KEY_ID,
  DEMO_P521_LABEL,
  DEMO_P521_NONCE,
  DEMO_P521_TAMPERED_CODE,
  DEMO_PARSE_ALG,
  DEMO_PARSE_CREATED,
  DEMO_PARSE_KEY_ID,
  DEMO_PARSE_LABEL,
  DEMO_PARSE_NONCE,
  DEMO_PARSE_PREVIEW_CHARS,
  DEMO_PARSE_RAW_INPUT,
  DEMO_PARSE_RAW_PREVIEW,
  DEMO_PARSE_TAMPERED_ERROR,
  DEMO_PEM_NONCE,
  DEMO_PRIVATE_JWK,
  DEMO_PRIVATE_JWK_EXPORT_KEY_ID,
  DEMO_PRIVATE_JWK_EXPORT_NONCE,
  DEMO_PRIVATE_JWK_EXPORT_PUBLIC_KEY_ERROR,
  DEMO_PRIVATE_JWK_IMPORT_ERROR,
  DEMO_PRIVATE_JWK_KEY_ID,
  DEMO_PRIVATE_JWK_NONCE,
  DEMO_RESOLVE_COMPONENTS,
  DEMO_RESOLVE_ILLEGAL_COMPONENT,
  DEMO_RESOLVE_ILLEGAL_ERROR,
  DEMO_PEM_PRIVATE_HEADER,
  DEMO_PEM_PUBLIC_HEADER,
  DEMO_OTHER_NONCE,
  DEMO_SIGNATURE_LABELS,
  DEMO_REPLAY_CACHE_MAX_ENTRIES,
  DEMO_REPLAY_CACHE_TTL_SEC,
  DEMO_MAX_AGE_BOUNDARY_AT_SEC,
  DEMO_MAX_AGE_COVERED_COMPONENTS,
  DEMO_MAX_AGE_KEY_ID,
  DEMO_MAX_AGE_NO_CREATED_EXPIRES,
  DEMO_MAX_AGE_SEC,
  DEMO_MAX_AGE_TOO_OLD_AT_SEC,
  DEMO_MAX_AGE_TOO_OLD_CODE,
  DEMO_MAX_AGE_WITHIN_AT_SEC,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_AGE_SEC,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_CREATED,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_KEY_ID,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_LABEL,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_WINDOW_SEC,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GLOBAL_WINDOW_SEC,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_KEY_ID,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_LABEL,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_WINDOW_SEC,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_NOW,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_CODE,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_REASON,
  DEMO_MAX_SIGNATURE_AGE_BY_LABEL_URL,
  DEMO_QUERY_PARAM_BOUND_TAMPERED_URL,
  DEMO_QUERY_PARAM_COVERED,
  DEMO_QUERY_PARAM_KEY_ID,
  DEMO_QUERY_PARAM_NOW,
  DEMO_QUERY_PARAM_REJECT_CODE,
  DEMO_QUERY_PARAM_UNBOUND_TAMPERED_URL,
  DEMO_QUERY_PARAM_URL,
  DEMO_BS_BASE_LINE,
  DEMO_BS_COVERED,
  DEMO_BS_HEADER_VALUE,
  DEMO_BS_KEY_ID,
  DEMO_BS_NOW,
  DEMO_BS_REJECT_CODE,
  DEMO_BS_STRIPPED_HEADER_VALUE,
  DEMO_BS_TAMPERED_HEADER_VALUE,
  DEMO_BS_URL,
  DEMO_RT_ABSOLUTE_FORM,
  DEMO_RT_ASTERISK_FORM,
  DEMO_RT_AUTHORITY_FORM,
  DEMO_RT_COVERED,
  DEMO_RT_KEY_ID,
  DEMO_RT_NOW,
  DEMO_RT_ORIGIN_FORM,
  DEMO_RT_REJECT_CODE,
  DEMO_RT_TAMPERED_FORM,
  DEMO_RT_URL,
  DEMO_CLOCK_DEFAULT_EXPIRED_AT_SEC,
  DEMO_CLOCK_DEFAULT_GRACE_SEC,
  DEMO_CLOCK_DEFAULT_SKEW_SEC,
  DEMO_CLOCK_EXPIRED_AT_SEC,
  DEMO_CLOCK_EXPIRED_CODE,
  DEMO_CLOCK_EXPIRED_GRACE_SEC,
  DEMO_CLOCK_EXPIRED_NARROW_GRACE_SEC,
  DEMO_CLOCK_EXPIRES,
  DEMO_CLOCK_FUTURE_CREATED,
  DEMO_CLOCK_NEAR_FUTURE_CREATED,
  DEMO_CLOCK_SKEW_CODE,
  DEMO_CLOCK_SKEW_NARROW_SEC,
  DEMO_CLOCK_SKEW_SEC,
  DEMO_CLOCK_TOLERANCE_COVERED_COMPONENTS,
  DEMO_CLOCK_TOLERANCE_KEY_ID,
  DEMO_EXPECTED_TAG,
  DEMO_EXPECTED_TAG_BODY,
  DEMO_EXPECTED_TAG_KEY_ID,
  DEMO_EXPECTED_TAG_MISMATCH_REASON,
  DEMO_EXPECTED_TAG_MISSING_REASON,
  DEMO_EXPECTED_TAG_NONCE,
  DEMO_EXPECTED_TAG_OTHER_TAG,
  DEMO_EXPECTED_TAG_URL,
  DEMO_EXPECTED_KEY_IDS_EMPTY_ERROR,
  DEMO_EXPECTED_KEY_IDS_FALLBACK_MISMATCH_REASON,
  DEMO_EXPECTED_KEY_IDS_GATEWAY_KEY_ID,
  DEMO_EXPECTED_KEY_IDS_GATEWAY_LABEL,
  DEMO_EXPECTED_KEY_IDS_GATEWAY_WRONG_KEY_ID,
  DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID,
  DEMO_EXPECTED_KEY_IDS_MERCHANT_LABEL,
  DEMO_EXPECTED_KEY_IDS_MISMATCH_CODE,
  DEMO_EXPECTED_KEY_IDS_MISMATCH_REASON,
  DEMO_EXPECTED_KEY_IDS_URL,
  DEMO_EXPECTED_TAGS_GATEWAY_KEY_ID,
  DEMO_EXPECTED_TAGS_GATEWAY_LABEL,
  DEMO_EXPECTED_TAGS_GATEWAY_TAG,
  DEMO_EXPECTED_TAGS_GATEWAY_WRONG_TAG,
  DEMO_EXPECTED_TAGS_MERCHANT_KEY_ID,
  DEMO_EXPECTED_TAGS_MERCHANT_LABEL,
  DEMO_EXPECTED_TAGS_MERCHANT_TAG,
  DEMO_EXPECTED_TAGS_MISMATCH_CODE,
  DEMO_EXPECTED_TAGS_MISMATCH_REASON,
  DEMO_EXPECTED_TAGS_URL,
  DEMO_KEY_RESOLVERS_GATEWAY_KEY_ID,
  DEMO_KEY_RESOLVERS_GATEWAY_LABEL,
  DEMO_KEY_RESOLVERS_MERCHANT_KEY_ID,
  DEMO_KEY_RESOLVERS_MERCHANT_LABEL,
  DEMO_KEY_RESOLVERS_NON_FUNCTION_ERROR,
  DEMO_KEY_RESOLVERS_UNRESOLVED_CODE,
  DEMO_KEY_RESOLVERS_UNRESOLVED_REASON,
  DEMO_KEY_RESOLVERS_URL,
  DEMO_REQUIRED_COMPONENTS_BODY,
  DEMO_REQUIRED_COMPONENTS_CASE_REQUIRED,
  DEMO_REQUIRED_COMPONENTS_COVERED_COMPONENTS,
  DEMO_REQUIRED_COMPONENTS_KEY_ID,
  DEMO_REQUIRED_COMPONENTS_MALFORMED,
  DEMO_REQUIRED_COMPONENTS_MALFORMED_ERROR,
  DEMO_REQUIRED_COMPONENTS_MISSING_CODE,
  DEMO_REQUIRED_COMPONENTS_MISSING_REASON,
  DEMO_REQUIRED_COMPONENTS_MISSING_REQUIRED,
  DEMO_REQUIRED_COMPONENTS_NARROW_COMPONENTS,
  DEMO_REQUIRED_COMPONENTS_NONCE,
  DEMO_REQUIRED_COMPONENTS_REQUIRED,
  DEMO_REQUIRED_COMPONENTS_URL,
  DEMO_REQUIRE_NONCE_COVERED_COMPONENTS,
  DEMO_REQUIRE_NONCE_KEY_ID,
  DEMO_REQUIRE_NONCE_MISSING_CODE,
  DEMO_REQUIRE_NONCE_MISSING_REASON,
  DEMO_REQUIRE_NONCE_NONCE,
  DEMO_REQUIRE_NONCE_BY_LABEL_GATEWAY_KEY_ID,
  DEMO_REQUIRE_NONCE_BY_LABEL_GATEWAY_LABEL,
  DEMO_REQUIRE_NONCE_BY_LABEL_MERCHANT_KEY_ID,
  DEMO_REQUIRE_NONCE_BY_LABEL_MERCHANT_LABEL,
  DEMO_REQUIRE_NONCE_BY_LABEL_MISSING_REASON,
  DEMO_REQUIRE_NONCE_BY_LABEL_NONCE,
  DEMO_REQUIRE_NONCE_BY_LABEL_URL,
  DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_KEY_ID,
  DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_LABEL,
  DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_NEW_SECRET,
  DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_OLD_SECRET,
  DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_KEY_ID,
  DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_LABEL,
  DEMO_CANDIDATE_KEYS_BY_LABEL_URL,
  DEMO_REQUIRE_NONCE_URL,
  DEMO_REQUIRE_TAG,
  DEMO_REQUIRE_TAG_BODY,
  DEMO_REQUIRE_TAG_KEY_ID,
  DEMO_REQUIRE_TAG_MISSING_REASON,
  DEMO_REQUIRE_TAG_NONCE,
  DEMO_REQUIRE_TAG_URL,
  DEMO_REQUIRE_FRESHNESS_COVERED_COMPONENTS,
  DEMO_REQUIRE_FRESHNESS_EXPIRES,
  DEMO_REQUIRE_FRESHNESS_KEY_ID,
  DEMO_REQUIRE_FRESHNESS_MISSING_CREATED_CODE,
  DEMO_REQUIRE_FRESHNESS_MISSING_CREATED_REASON,
  DEMO_REQUIRE_FRESHNESS_MISSING_EXPIRES_CODE,
  DEMO_REQUIRE_FRESHNESS_MISSING_EXPIRES_REASON,
  DEMO_REQUIRE_FRESHNESS_URL,
  DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_KEY_ID,
  DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL,
  DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_KEY_ID,
  DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL,
  DEMO_REQUIRE_FRESHNESS_BY_LABEL_URL,
  DEMO_CLOCK_SKEW_BY_LABEL_FUTURE_CREATED,
  DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_KEY_ID,
  DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_LABEL,
  DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_TOLERANCE_SEC,
  DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_KEY_ID,
  DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_LABEL,
  DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_TOLERANCE_SEC,
  DEMO_CLOCK_SKEW_BY_LABEL_NOW,
  DEMO_CLOCK_SKEW_BY_LABEL_REJECT_CODE,
  DEMO_CLOCK_SKEW_BY_LABEL_REJECT_REASON,
  DEMO_CLOCK_SKEW_BY_LABEL_SKEW_SEC,
  DEMO_CLOCK_SKEW_BY_LABEL_URL,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_CREATED,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_EXPIRED_AGO_SEC,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_EXPIRES,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_KEY_ID,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_LABEL,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_TOLERANCE_SEC,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_KEY_ID,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_LABEL,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_TOLERANCE_SEC,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_NOW,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_REJECT_CODE,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_REJECT_REASON,
  DEMO_EXPIRED_TOLERANCE_BY_LABEL_URL,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_COVERED,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_CREATED,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_KEY_ID,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_LABEL,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_REQUIRED,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_GLOBAL_REQUIRED,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_KEY_ID,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_LABEL,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_REQUIRED,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_NOW,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_REJECT_CODE,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_REJECT_REASON,
  DEMO_REQUIRED_COMPONENTS_BY_LABEL_URL,
  DEMO_NODE_TRAILERS_BODY,
  DEMO_NODE_TRAILERS_COVERED_COMPONENTS,
  DEMO_NODE_TRAILERS_HOST,
  DEMO_NODE_TRAILERS_KEY_ID,
  DEMO_NODE_TRAILERS_NONCE,
  DEMO_NODE_TRAILERS_PARSED,
  DEMO_NODE_TRAILERS_PARSED_INPUT,
  DEMO_NODE_TRAILERS_RAW,
  DEMO_NODE_TRAILERS_RAW_INPUT,
  DEMO_NODE_TRAILERS_ROUNDTRIP,
  DEMO_NODE_TRAILERS_ROUNDTRIP_INPUT,
  DEMO_NODE_TRAILERS_STALE_PARSED,
  DEMO_NODE_TRAILERS_URL,
  DEMO_REPLAY_CACHE_BY_LABEL_CREATED,
  DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_KEY_ID,
  DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL,
  DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_KEY_ID,
  DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL,
  DEMO_REPLAY_CACHE_BY_LABEL_NONCE,
  DEMO_REPLAY_CACHE_BY_LABEL_NOW,
  DEMO_REPLAY_CACHE_BY_LABEL_REJECT_CODE,
  DEMO_REPLAY_CACHE_BY_LABEL_REJECT_REASON,
  DEMO_REPLAY_CACHE_BY_LABEL_URL,
  DEMO_CUSTOM_NONCE_STORE_CREATED,
  DEMO_CUSTOM_NONCE_STORE_FORGED_CODE,
  DEMO_CUSTOM_NONCE_STORE_KEY_ID_A,
  DEMO_CUSTOM_NONCE_STORE_KEY_ID_B,
  DEMO_CUSTOM_NONCE_STORE_KEY_ID_C,
  DEMO_CUSTOM_NONCE_STORE_NONCE,
  DEMO_CUSTOM_NONCE_STORE_NOW,
  DEMO_CUSTOM_NONCE_STORE_REJECT_CODE,
  DEMO_CUSTOM_NONCE_STORE_REJECT_REASON,
  DEMO_CUSTOM_NONCE_STORE_URL,
  DEMO_REPLAY_CLEAR_CHECKS,
  DEMO_REPLAY_CLEAR_NONCE,
  DEMO_REPLAY_CLEAR_SIZE_AFTER_CLEAR,
  DEMO_REPLAY_CLEAR_STATS_AFTER_CLEAR,
  DEMO_REPLAY_CLEAR_STATS_AFTER_RECHECK,
  DEMO_REPLAY_CLEAR_STATS_BEFORE,
  DEMO_REPLAY_RELEASE_CHECKS,
  DEMO_REPLAY_RELEASE_HAS_AFTER,
  DEMO_REPLAY_RELEASE_HAS_BEFORE,
  DEMO_REPLAY_RELEASE_INVALID_NONCE_ERROR,
  DEMO_REPLAY_RELEASE_NONCE,
  DEMO_REPLAY_RELEASE_RELEASED,
  DEMO_REPLAY_RELEASE_STATS_AFTER_RECHECK,
  DEMO_REPLAY_RELEASE_STATS_AFTER_RELEASE,
  DEMO_REPLAY_RELEASE_STATS_AFTER_UNSEEN,
  DEMO_REPLAY_RELEASE_STATS_BEFORE,
  DEMO_REPLAY_RELEASE_UNSEEN_NONCE,
  DEMO_REPLAY_RELEASE_UNSEEN_RELEASED,
  DEMO_REPLAY_SNAPSHOT_CODE,
  DEMO_REPLAY_SNAPSHOT_ENTRIES,
  DEMO_REPLAY_SNAPSHOT_FRESH_NONCE,
  DEMO_REPLAY_SNAPSHOT_NONCE,
  DEMO_REPLAY_SNAPSHOT_ORIGINAL_SIZE,
  DEMO_REPLAY_SNAPSHOT_RESTORED_SIZE,
  DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_CODE,
  DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_FRESH_NONCE,
  DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_ENTRIES,
  DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_LABEL,
  DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_NONCE,
  DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_ENTRIES,
  DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_LABEL,
  DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_NONCE,
  DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_RESTORED_SIZE,
  DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_SECRET,
  DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_TAMPER_ERROR,
  DEMO_REPLAY_STATS_CHECKS,
  DEMO_REPLAY_STATS_EXPIRED_AT_SEC,
  DEMO_REPLAY_STATS_FINAL,
  DEMO_REPLAY_STATS_MAX_ENTRIES,
  DEMO_REPLAY_STATS_NONCES,
  DEMO_REPLAY_STATS_STEPS,
  DEMO_REPLAY_STATS_TTL_SEC,
  DEMO_SHA256_DIGEST_ALG,
  DEMO_SIGFIELD_BYTES,
  DEMO_SIGFIELD_LABEL,
  DEMO_SIGFIELD_PREFIX_BYTES,
  DEMO_SIGFIELD_UNKNOWN_ERROR,
  DEMO_SIGFIELD_UNKNOWN_LABEL,
  DEMO_EC_JWK_CURVES,
  DEMO_EC_JWK_LABEL,
  DEMO_EC_JWK_MISMATCH_ERROR,
  DEMO_TAMPERED_BODY,
  DEMO_TAMPERED_CONTENT_TYPE,
  DEMO_THUMBPRINT_NONCE,
  DEMO_THROW_ALL_TAMPERED_CODE,
  DEMO_THROW_TAMPERED_CODE,
  DEMO_UNKNOWN_KEY_ID,
  DEMO_UNRECOGNIZED_DIGEST_VALUE,
  DEMO_VERIFIED_HANDLER_BODY,
  DEMO_VERIFIED_HANDLER_KEY_ID,
  DEMO_VERIFIED_HANDLER_NONCE,
  DEMO_VERIFIED_HANDLER_PATH,
  DEMO_VERIFIED_HANDLER_TAMPER_CODE,
  DEMO_VERIFIED_HANDLER_UNSIGNED_CODE,
  DEMO_VERIFIED_FETCH_HANDLER_BODY,
  DEMO_VERIFIED_FETCH_HANDLER_KEY_ID,
  DEMO_VERIFIED_FETCH_HANDLER_MAX_BODY_BYTES,
  DEMO_VERIFIED_FETCH_HANDLER_NONCE,
  DEMO_VERIFIED_FETCH_HANDLER_OVERSIZED_BODY,
  DEMO_VERIFIED_FETCH_HANDLER_OVERSIZED_CODE,
  DEMO_VERIFIED_FETCH_HANDLER_TAMPER_CODE,
  DEMO_VERIFIED_FETCH_HANDLER_URL,
  DEMO_VERIFY_ALL_RESPONSE_LABELS_TAMPER_CODE,
  DEMO_VERIFY_ALL_RESPONSE_LABELS_REQUIRED_CODE,
  runDemo,
} from "../src/demo.js";

const repoRoot = path.dirname(
  path.dirname(path.dirname(fileURLToPath(import.meta.url))),
); // dist/test/*.test.js -> repo root

test("demo signs a fixed request with content-digest and nonce, and it verifies", async () => {
  const { signed, verification } = await runDemo();

  assert.ok(signed.headers["content-digest"].startsWith("sha-512=:"));
  assert.match(
    signed.headers["signature-input"],
    /\("@method" "@authority" "@path" "content-digest"\)/,
  );
  assert.ok(
    signed.headers["signature-input"].includes(`created=${DEMO_CREATED}`),
  );
  assert.ok(
    signed.headers["signature-input"].includes(`keyid="${DEMO_KEY_ID}"`),
  );
  assert.ok(
    signed.headers["signature-input"].includes(`nonce="${DEMO_NONCE}"`),
  );
  assert.match(signed.headers["signature"], /^sig1=:[A-Za-z0-9+/=]+:$/);

  assert.equal(verification.ok, true);
  assert.equal(verification.keyId, DEMO_KEY_ID);
  assert.equal(verification.alg, "ed25519");
  assert.equal(verification.nonce, DEMO_NONCE);
});

test("demo tamper changes exactly one body byte and verification rejects it", async () => {
  const { tamperedBody, tamperedVerification } = await runDemo();

  assert.equal(tamperedBody, DEMO_TAMPERED_BODY);
  assert.equal(tamperedBody.length, DEMO_BODY.length);
  let differingBytes = 0;
  for (let i = 0; i < DEMO_BODY.length; i++) {
    if (tamperedBody[i] !== DEMO_BODY[i]) differingBytes++;
  }
  assert.equal(differingBytes, 1);

  assert.equal(tamperedVerification.ok, false);
  assert.equal(tamperedVerification.code, "BODY_DIGEST_MISMATCH");
});

test("demo lines contain the headers, the success, and the tamper rejection", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Signature-Input: sig1=/);
  assert.match(out, /Signature: sig1=:/);
  assert.match(out, /Content-Digest: sha-512=:/);
  assert.match(out, /Verification: OK /);
  assert.match(
    out,
    /Verification after tampering: FAILED \(code BODY_DIGEST_MISMATCH:/,
  );
});

// Hand-written expectation for the main line's RFC 9421 §2.5
// signature base. Every line was derived by hand from the demo's
// fixed inputs, NOT from the implementation's output: the component
// values are the request's method / authority / path, the
// content-digest is the sha-512 of DEMO_BODY (cross-checked with
// `openssl dgst -sha512`), and the @signature-params line lists the
// covered set in order with the signer's parameters in wire order
// (created, keyid, alg, nonce).
const EXPECTED_SIGNATURE_BASE = [
  '"@method": POST',
  '"@authority": api.example.com',
  '"@path": /v1/payments',
  '"content-digest": sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:',
  '"@signature-params": ("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="demo-key-1";alg="ed25519";nonce="demo-nonce-001"',
].join("\n");

const EXPECTED_SIGNATURE_BASE_EXPLANATION =
  'Each base line above is one covered component in order ("@method", "@authority", "@path", "content-digest"); the final "@signature-params" line binds that covered set to the signature parameters (created, keyid, alg, nonce)';

test("demo signature base segment rebuilds the main line's base byte-for-byte", async () => {
  const { signed, signatureBase } = await runDemo();

  // The demo's stated covered set is the signer's default set for a
  // request with a body, in order.
  assert.deepEqual(DEMO_COVERED_COMPONENTS, [
    "@method",
    "@authority",
    "@path",
    "content-digest",
  ]);

  // The rebuilt base equals the hand-written expectation exactly.
  assert.equal(signatureBase, EXPECTED_SIGNATURE_BASE);

  // Cross-check (not the expectation source): the base's final line
  // is the wire Signature-Input value for sig1, prefixed as a base
  // line — the string that was signed binds the same wire params.
  const paramsLine = signatureBase.split("\n").at(-1);
  assert.equal(
    paramsLine,
    `"@signature-params": ${signed.headers["signature-input"].slice("sig1=".length)}`,
  );

  // The base carries no key or signature bytes and every input is a
  // fixed constant, so it is identical across runs even though each
  // run generates a fresh key pair.
  assert.equal((await runDemo()).signatureBase, signatureBase);
});

test("demo lines print the signature base block verbatim, followed by its explanation", async () => {
  const { lines } = await runDemo();

  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Signature base (RFC 9421 §2.5):"),
  );
  assert.notEqual(headerIdx, -1);
  // The segment sits after the main verification line and before
  // the tampered-body segment.
  const verificationIdx = lines.findIndex((l) =>
    l.startsWith("Verification: OK"),
  );
  const tamperedIdx = lines.findIndex((l) =>
    l.startsWith("Tampered body:"),
  );
  assert.ok(verificationIdx !== -1 && verificationIdx < headerIdx);
  assert.ok(tamperedIdx !== -1 && headerIdx < tamperedIdx);

  // The printed block is the hand-written base, verbatim and in
  // order, and the very next line is the explanation of how the
  // base lines map to the covered components.
  assert.deepEqual(
    lines.slice(headerIdx + 1, headerIdx + 6),
    EXPECTED_SIGNATURE_BASE.split("\n"),
  );
  assert.equal(lines[headerIdx + 6], EXPECTED_SIGNATURE_BASE_EXPLANATION);
});

test("demo gateway addSignature second label verifies alongside sig1", async () => {
  const { dualSigned, dualVerification } = await runDemo();

  // The gateway secret is a labelled demo value at or above the
  // hmac-sha256 32-byte floor.
  assert.ok(Buffer.byteLength(DEMO_GATEWAY_SECRET, "utf8") >= 32);

  // Merged wire headers carry both labels, in order, and the gateway
  // entry covers content-type with its own keyid/alg.
  assert.match(
    dualSigned.headers["signature-input"],
    /sig1=\("@method" "@authority" "@path" "content-digest"\)/,
  );
  assert.match(
    dualSigned.headers["signature-input"],
    new RegExp(
      `${DEMO_GATEWAY_LABEL}=\\("@method" "@authority" "@path" "content-type"\\);created=${DEMO_CREATED};keyid="${DEMO_GATEWAY_KEY_ID}";alg="hmac-sha256"`,
    ),
  );
  assert.match(dualSigned.headers["signature"], /^sig1=:[A-Za-z0-9+/=]+:, gateway=:[A-Za-z0-9+/=]+:$/);

  assert.deepEqual(
    dualVerification.map((r) => r.label),
    ["sig1", DEMO_GATEWAY_LABEL],
  );
  assert.equal(dualVerification[0].ok, true);
  assert.equal(dualVerification[0].alg, "ed25519");
  assert.equal(dualVerification[0].keyId, DEMO_KEY_ID);
  assert.equal(dualVerification[1].ok, true);
  assert.equal(dualVerification[1].alg, "hmac-sha256");
  assert.equal(dualVerification[1].keyId, DEMO_GATEWAY_KEY_ID);
});

test("demo content-type tamper fails only the gateway label", async () => {
  const { contentTypeTamperedVerification } = await runDemo();

  assert.equal(DEMO_TAMPERED_CONTENT_TYPE, "text/plain");
  assert.deepEqual(
    contentTypeTamperedVerification.map((r) => r.label),
    ["sig1", DEMO_GATEWAY_LABEL],
  );
  // sig1 does not cover content-type and its content-digest still
  // matches the untouched body, so it still verifies.
  assert.equal(contentTypeTamperedVerification[0].ok, true);
  // The gateway signature covers content-type, so it alone fails.
  assert.equal(contentTypeTamperedVerification[1].ok, false);
  assert.equal(contentTypeTamperedVerification[1].code, "SIGNATURE_MISMATCH");
});

test("demo lines contain the dual headers, dual verification, and tamper isolation", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /addSignature \(hmac-sha256\)/);
  assert.match(out, /Dual Signature-Input: sig1=.*gateway=/);
  assert.match(out, /Dual Signature: sig1=:.*gateway=:/);
  assert.match(out, /Dual verification sig1: OK /);
  assert.match(out, /Dual verification gateway: OK /);
  assert.match(out, /Signature labels: listSignatureLabels enumerates the labels in the dual-signed request's Signature-Input in wire order/);
  assert.match(out, /Signature labels in the dual-signed request: sig1, gateway \(2 labels\)/);
  assert.match(out, /Tampered content-type: text\/plain /);
  assert.match(out, /After content-type tampering sig1: OK /);
  assert.match(
    out,
    /After content-type tampering gateway: FAILED \(code SIGNATURE_MISMATCH:/,
  );
});

test("demo required-labels segment verifies both labels, then reports the stripped gateway as MISSING_REQUIRED_LABEL", async () => {
  const {
    lines,
    requiredLabelsVerification,
    requiredLabelsStrippedVerification,
  } = await runDemo();
  const out = lines.join("\n");

  // Both labels are on the wire, so the required-labels check
  // passes label by label in wire order.
  assert.equal(requiredLabelsVerification.length, 2);
  assert.equal(requiredLabelsVerification[0].label, "sig1");
  assert.equal(requiredLabelsVerification[0].ok, true);
  assert.equal(requiredLabelsVerification[1].label, DEMO_GATEWAY_LABEL);
  assert.equal(requiredLabelsVerification[1].ok, true);

  // Stripping the gateway label leaves the merchant label ok and
  // appends a synthetic failure for the missing required label —
  // the downgrade is fail-closed, not a silent absence.
  assert.equal(requiredLabelsStrippedVerification.length, 2);
  assert.equal(requiredLabelsStrippedVerification[0].label, "sig1");
  assert.equal(requiredLabelsStrippedVerification[0].ok, true);
  assert.equal(
    requiredLabelsStrippedVerification[1].label,
    DEMO_GATEWAY_LABEL,
  );
  assert.equal(requiredLabelsStrippedVerification[1].ok, false);
  assert.equal(
    requiredLabelsStrippedVerification[1].code,
    "MISSING_REQUIRED_LABEL",
  );
  assert.match(
    requiredLabelsStrippedVerification[1].reason ?? "",
    /gateway/,
  );

  // Printed lines: header naming both required labels, both
  // verifications, the strip line, and the synthetic failure.
  assert.match(
    out,
    /Required co-signatures: verifyAllLabels with requiredLabels \["sig1", "gateway"\]/,
  );
  assert.match(out, /Required-label verification sig1: OK /);
  assert.match(out, /Required-label verification gateway: OK /);
  assert.match(
    out,
    /Gateway label stripped from the dual-signed request \(a downgrade that drops a co-signature\)/,
  );
  assert.match(out, /After gateway label stripped sig1: OK /);
  assert.match(
    out,
    /After gateway label stripped gateway: FAILED \(code MISSING_REQUIRED_LABEL:/,
  );

  // Ordering: the segment sits between the content-type tampering
  // lines and the replay segment.
  const tamperIdx = lines.findIndex((l) =>
    l.startsWith("After content-type tampering gateway:"),
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Required co-signatures:"),
  );
  const replayIdx = lines.findIndex((l) =>
    l.startsWith("Replay protection:"),
  );
  assert.ok(tamperIdx !== -1 && headerIdx !== -1 && replayIdx !== -1);
  assert.ok(tamperIdx < headerIdx && headerIdx < replayIdx);
});

test("demo required-labels segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Required co-signatures:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Replay protection:"));
  const a = start(first.lines);
  const b = start(second.lines);
  const aEnd = end(first.lines);
  const bEnd = end(second.lines);
  assert.ok(a !== -1 && b !== -1 && aEnd !== -1 && bEnd !== -1);
  // No fresh key material is printed in this segment — the merchant
  // key pair is fresh per run but only label/keyid/alg/code/reason
  // appear — so the header, both verifications, the strip line and
  // the synthetic failure are byte-identical between runs.
  assert.deepEqual(
    first.lines.slice(a, aEnd),
    second.lines.slice(b, bEnd),
  );
});

test("demo throwing multi-label segment returns both results on success and throws the first label's VerifyError on body tamper", async () => {
  const {
    lines,
    throwAllVerification,
    throwAllTamperedError,
    throwAllTamperedIsVerifyError,
    throwAllTamperedVerification,
  } = await runDemo();
  const out = lines.join("\n");

  // The hand-pinned tamper code is the same BODY_DIGEST_MISMATCH the
  // single-label throwing segment pins — pinned again here so a
  // drift in either place fails.
  assert.equal(DEMO_THROW_ALL_TAMPERED_CODE, "BODY_DIGEST_MISMATCH");

  // Success returns the same per-label results the result-object
  // variant returns, in wire order, with the pinned identities.
  assert.deepEqual(
    throwAllVerification.map((r) => r.label),
    ["sig1", DEMO_GATEWAY_LABEL],
  );
  assert.equal(throwAllVerification[0].ok, true);
  assert.equal(throwAllVerification[0].keyId, DEMO_KEY_ID);
  assert.equal(throwAllVerification[0].alg, "ed25519");
  assert.equal(throwAllVerification[0].nonce, DEMO_NONCE);
  assert.equal(throwAllVerification[1].ok, true);
  assert.equal(throwAllVerification[1].keyId, DEMO_GATEWAY_KEY_ID);
  assert.equal(throwAllVerification[1].alg, "hmac-sha256");

  // The tampered-body call threw, the caught error passes the
  // isVerifyError guard, and it carries the pinned code plus the
  // first failing label's identity (sig1, in wire order — the
  // throwing variant surfaces only the first failure).
  assert.equal(throwAllTamperedIsVerifyError, true);
  assert.equal(throwAllTamperedError.name, "VerifyError");
  assert.equal(throwAllTamperedError.code, DEMO_THROW_ALL_TAMPERED_CODE);
  assert.equal(
    throwAllTamperedError.message,
    "body does not match content-digest",
  );
  assert.equal(throwAllTamperedError.label, "sig1");
  assert.equal(throwAllTamperedError.keyId, DEMO_KEY_ID);
  assert.equal(throwAllTamperedError.alg, "ed25519");
  assert.equal(throwAllTamperedError.nonce, DEMO_NONCE);
  assert.equal(throwAllTamperedError.created, DEMO_CREATED);
  assert.equal(throwAllTamperedError.expires, undefined);

  // The verifyAllLabels contrast on the same tampered request shows
  // BOTH labels failing with BODY_DIGEST_MISMATCH: the body-digest
  // check runs for every label whenever a content-digest header is
  // present, covered or not, so the gateway label fails here too
  // even though it does not cover content-digest.
  assert.deepEqual(
    throwAllTamperedVerification.map((r) => r.label),
    ["sig1", DEMO_GATEWAY_LABEL],
  );
  assert.equal(throwAllTamperedVerification[0].ok, false);
  assert.equal(
    throwAllTamperedVerification[0].code,
    DEMO_THROW_ALL_TAMPERED_CODE,
  );
  assert.equal(throwAllTamperedVerification[1].ok, false);
  assert.equal(
    throwAllTamperedVerification[1].code,
    DEMO_THROW_ALL_TAMPERED_CODE,
  );

  // Printed lines: header, both success results, the thrown error
  // naming label sig1, the contrast header, and both contrast
  // failures.
  assert.match(
    out,
    /Throwing multi-label verification: verifyAllLabelsOrThrow returns the per-label results on success and throws the first label's VerifyError on failure/,
  );
  assert.match(out, /verifyAllLabelsOrThrow sig1: OK /);
  assert.match(out, /verifyAllLabelsOrThrow gateway: OK /);
  assert.ok(
    out.includes(
      'verifyAllLabelsOrThrow on the tampered-body request: FAILED (threw VerifyError for label "sig1", code BODY_DIGEST_MISMATCH: body does not match content-digest)',
    ),
  );
  assert.match(
    out,
    /The same tampered-body request under verifyAllLabels \(contrast — the throwing call above surfaced only the first failure, both labels fail the body-digest check\)/,
  );
  assert.match(out, /After body tampering sig1: FAILED \(code BODY_DIGEST_MISMATCH:/);
  assert.match(
    out,
    /After body tampering gateway: FAILED \(code BODY_DIGEST_MISMATCH:/,
  );

  // Ordering: the segment sits between the required-labels lines
  // and the replay segment.
  const stripIdx = lines.findIndex((l) =>
    l.startsWith("After gateway label stripped gateway:"),
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Throwing multi-label verification:"),
  );
  const replayIdx = lines.findIndex((l) =>
    l.startsWith("Replay protection:"),
  );
  assert.ok(stripIdx !== -1 && headerIdx !== -1 && replayIdx !== -1);
  assert.ok(stripIdx < headerIdx && headerIdx < replayIdx);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 6), [
    `verifyAllLabelsOrThrow sig1: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519")`,
    `verifyAllLabelsOrThrow gateway: OK (label gateway, keyid="${DEMO_GATEWAY_KEY_ID}", alg="hmac-sha256")`,
    'verifyAllLabelsOrThrow on the tampered-body request: FAILED (threw VerifyError for label "sig1", code BODY_DIGEST_MISMATCH: body does not match content-digest)',
    "The same tampered-body request under verifyAllLabels (contrast — the throwing call above surfaced only the first failure, both labels fail the body-digest check)",
    `After body tampering sig1: FAILED (code BODY_DIGEST_MISMATCH: body does not match content-digest)`,
  ]);

  // The new lines are byte-identical between runs: only
  // label/keyid/alg/code/reason appear, never fresh key material.
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Throwing multi-label verification:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Replay protection:"));
  const a = start(lines);
  const b = start(second.lines);
  const aEnd = end(lines);
  const bEnd = end(second.lines);
  assert.ok(a !== -1 && b !== -1 && aEnd !== -1 && bEnd !== -1);
  assert.deepEqual(
    lines.slice(a, aEnd),
    second.lines.slice(b, bEnd),
  );
});

test("demo per-label header length limits segment rejects only the limited label and passes at the exact-length boundary", async () => {
  const {
    dualSigned,
    perLabelInputLimitVerification,
    perLabelSignatureLimitVerification,
    perLabelHeaderLimitBoundaryVerification,
  } = await runDemo();

  // The limits and the shared header lengths are the literals
  // pinned in src/demo.ts (probed live before the segment was
  // written) — pinned again here so a drift in either place fails.
  assert.equal(DEMO_PER_LABEL_SIGNATURE_INPUT_LIMIT_SIG1, 50);
  assert.equal(DEMO_PER_LABEL_SIGNATURE_LIMIT_GATEWAY, 100);
  assert.equal(DEMO_DUAL_SIGNATURE_INPUT_LENGTH, 245);
  assert.equal(DEMO_DUAL_SIGNATURE_LENGTH, 151);
  assert.equal(
    Buffer.byteLength(dualSigned.headers["signature-input"], "utf8"),
    DEMO_DUAL_SIGNATURE_INPUT_LENGTH,
  );
  assert.equal(
    Buffer.byteLength(dualSigned.headers["signature"], "utf8"),
    DEMO_DUAL_SIGNATURE_LENGTH,
  );

  // A 50-byte Signature-Input limit for sig1 rejects only sig1:
  // the shared 245-byte header is over it, while the gateway label
  // falls back to the 64 KiB default and still verifies.
  assert.deepEqual(
    perLabelInputLimitVerification.map((r) => r.label),
    ["sig1", DEMO_GATEWAY_LABEL],
  );
  assert.equal(perLabelInputLimitVerification[0].ok, false);
  assert.equal(
    perLabelInputLimitVerification[0].code,
    "SIGNATURE_INPUT_TOO_LARGE",
  );
  assert.equal(
    perLabelInputLimitVerification[0].reason,
    "signature-input header is 245 bytes, over the maxSignatureInputLength=50 byte limit",
  );
  assert.equal(perLabelInputLimitVerification[1].ok, true);

  // A 100-byte Signature limit for the gateway rejects only the
  // gateway label: the shared 151-byte header is over it, while
  // the merchant sig1 label falls back to the default and still
  // verifies.
  assert.deepEqual(
    perLabelSignatureLimitVerification.map((r) => r.label),
    ["sig1", DEMO_GATEWAY_LABEL],
  );
  assert.equal(perLabelSignatureLimitVerification[0].ok, true);
  assert.equal(perLabelSignatureLimitVerification[1].ok, false);
  assert.equal(
    perLabelSignatureLimitVerification[1].code,
    "SIGNATURE_TOO_LARGE",
  );
  assert.equal(
    perLabelSignatureLimitVerification[1].reason,
    "signature header is 151 bytes, over the maxSignatureLength=100 byte limit",
  );

  // Limits exactly equal to the shared header lengths let both
  // labels verify: a limit rejects only a strictly-over header.
  assert.deepEqual(
    perLabelHeaderLimitBoundaryVerification.map((r) => r.label),
    ["sig1", DEMO_GATEWAY_LABEL],
  );
  assert.equal(perLabelHeaderLimitBoundaryVerification[0].ok, true);
  assert.equal(perLabelHeaderLimitBoundaryVerification[1].ok, true);

  // Re-derive every outcome independently, outside the demo: a
  // fresh dual-signed fixture (fresh ed25519 key, same fixed
  // constants) under the same three limit maps must give the same
  // label/code pattern — the isolation is library behavior, not a
  // demo print artifact.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const freshSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_KEY_ID,
      alg: "ed25519",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_NONCE,
    },
  );
  const freshGatewaySecret = secretKey(DEMO_GATEWAY_SECRET);
  const freshDual = addSignature(freshSigned, {
    keyId: DEMO_GATEWAY_KEY_ID,
    alg: "hmac-sha256",
    key: freshGatewaySecret,
    created: DEMO_CREATED,
    label: DEMO_GATEWAY_LABEL,
    coveredComponents: [...DEMO_GATEWAY_COVERED_COMPONENTS],
  });
  const freshOpts = {
    key: publicKey,
    keys: { [DEMO_GATEWAY_LABEL]: freshGatewaySecret },
    now: DEMO_CREATED + 60,
  };
  const rederive = (
    results: ReadonlyArray<{ label: string; ok: boolean; code?: string }>,
    expected: ReadonlyArray<{
      label: string;
      ok: boolean;
      code: string | undefined;
    }>,
  ) => {
    assert.deepEqual(
      results.map((r) => ({
        label: r.label,
        ok: r.ok,
        code: r.code,
      })),
      expected.map((e) => ({
        label: e.label,
        ok: e.ok,
        code: e.code,
      })),
    );
  };
  rederive(
    verifyAllLabels(freshDual, {
      ...freshOpts,
      maxSignatureInputLengthByLabel: {
        sig1: DEMO_PER_LABEL_SIGNATURE_INPUT_LIMIT_SIG1,
      },
    }),
    [
      { label: "sig1", ok: false, code: "SIGNATURE_INPUT_TOO_LARGE" },
      { label: DEMO_GATEWAY_LABEL, ok: true, code: undefined },
    ],
  );
  rederive(
    verifyAllLabels(freshDual, {
      ...freshOpts,
      maxSignatureLengthByLabel: {
        gateway: DEMO_PER_LABEL_SIGNATURE_LIMIT_GATEWAY,
      },
    }),
    [
      { label: "sig1", ok: true, code: undefined },
      {
        label: DEMO_GATEWAY_LABEL,
        ok: false,
        code: "SIGNATURE_TOO_LARGE",
      },
    ],
  );
  rederive(
    verifyAllLabels(freshDual, {
      ...freshOpts,
      maxSignatureInputLengthByLabel: {
        sig1: DEMO_DUAL_SIGNATURE_INPUT_LENGTH,
      },
      maxSignatureLengthByLabel: {
        gateway: DEMO_DUAL_SIGNATURE_LENGTH,
      },
    }),
    [
      { label: "sig1", ok: true, code: undefined },
      { label: DEMO_GATEWAY_LABEL, ok: true, code: undefined },
    ],
  );
});

test("demo lines contain the per-label header length limits segment (isolation per label, boundary pass)", async () => {
  const first = await runDemo();
  const { lines } = first;
  const out = lines.join("\n");

  assert.match(
    out,
    /Per-label header length limits: maxSignatureInputLengthByLabel \/ maxSignatureLengthByLabel give each label its own limit/,
  );
  assert.ok(
    out.includes(
      "Per-label Signature-Input limit (sig1: 50 bytes — the 245-byte shared header is over it)",
    ),
  );
  assert.ok(
    out.includes(
      "Per-label input limit sig1: FAILED (code SIGNATURE_INPUT_TOO_LARGE: signature-input header is 245 bytes, over the maxSignatureInputLength=50 byte limit)",
    ),
  );
  assert.ok(
    out.includes(
      `Per-label input limit gateway: OK (label gateway, keyid="${DEMO_GATEWAY_KEY_ID}", alg="hmac-sha256")`,
    ),
  );
  assert.ok(
    out.includes(
      "Per-label Signature limit (gateway: 100 bytes — the 151-byte shared header is over it)",
    ),
  );
  assert.ok(
    out.includes(
      `Per-label signature limit sig1: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519")`,
    ),
  );
  assert.ok(
    out.includes(
      "Per-label signature limit gateway: FAILED (code SIGNATURE_TOO_LARGE: signature header is 151 bytes, over the maxSignatureLength=100 byte limit)",
    ),
  );
  assert.ok(
    out.includes(
      "Per-label limits at the boundary (sig1: 245 bytes, gateway: 151 bytes — exactly the shared header lengths, so both labels verify)",
    ),
  );
  assert.ok(
    out.includes(
      `Per-label limit boundary sig1: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519")`,
    ),
  );
  assert.ok(
    out.includes(
      `Per-label limit boundary gateway: OK (label gateway, keyid="${DEMO_GATEWAY_KEY_ID}", alg="hmac-sha256")`,
    ),
  );
  // The segment sits between the throwing multi-label segment and
  // the replay segment.
  const throwIdx = lines.findIndex((l) =>
    l.startsWith("Throwing multi-label verification:"),
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-label header length limits:"),
  );
  const replayIdx = lines.findIndex((l) =>
    l.startsWith("Replay protection:"),
  );
  assert.ok(throwIdx !== -1 && headerIdx !== -1 && replayIdx !== -1);
  assert.ok(throwIdx < headerIdx && headerIdx < replayIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 10), [
    "Per-label header length limits: maxSignatureInputLengthByLabel / maxSignatureLengthByLabel give each label its own limit — a tight limit rejects only its own label, the other falls back to the 64 KiB default and still verifies (the dual-signed request's shared Signature-Input header is 245 bytes, its shared Signature header 151 bytes)",
    "Per-label Signature-Input limit (sig1: 50 bytes — the 245-byte shared header is over it)",
    "Per-label input limit sig1: FAILED (code SIGNATURE_INPUT_TOO_LARGE: signature-input header is 245 bytes, over the maxSignatureInputLength=50 byte limit)",
    `Per-label input limit gateway: OK (label gateway, keyid="${DEMO_GATEWAY_KEY_ID}", alg="hmac-sha256")`,
    "Per-label Signature limit (gateway: 100 bytes — the 151-byte shared header is over it)",
    `Per-label signature limit sig1: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519")`,
    "Per-label signature limit gateway: FAILED (code SIGNATURE_TOO_LARGE: signature header is 151 bytes, over the maxSignatureLength=100 byte limit)",
    "Per-label limits at the boundary (sig1: 245 bytes, gateway: 151 bytes — exactly the shared header lengths, so both labels verify)",
    `Per-label limit boundary sig1: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519")`,
    `Per-label limit boundary gateway: OK (label gateway, keyid="${DEMO_GATEWAY_KEY_ID}", alg="hmac-sha256")`,
  ]);
  // The new lines are byte-identical between runs: only fixed
  // constants, labels, keyids, algs, codes and byte counts appear,
  // never fresh key material or a clock.
  const second = await runDemo();
  const start = (ls: ReadonlyArray<string>): number =>
    ls.findIndex((l) => l.startsWith("Per-label header length limits:"));
  const end = (ls: ReadonlyArray<string>): number =>
    ls.findIndex((l) => l.startsWith("Replay protection:"));
  assert.deepEqual(
    first.lines.slice(start(first.lines), end(first.lines)),
    second.lines.slice(start(second.lines), end(second.lines)),
  );
});

test("demo replay segment rejects the same request twice via ReplayCache", async () => {
  const {
    replayFirstVerification,
    replaySecondVerification,
    replayOtherNonceVerification,
  } = await runDemo();

  assert.ok(DEMO_REPLAY_CACHE_MAX_ENTRIES >= 1);
  assert.ok(DEMO_REPLAY_CACHE_TTL_SEC > 0);
  assert.notEqual(DEMO_OTHER_NONCE, DEMO_NONCE);

  // First presentation of the nonce spends it and verifies.
  assert.equal(replayFirstVerification.ok, true);
  assert.equal(replayFirstVerification.nonce, DEMO_NONCE);
  // The identical request presented again is a replay: the signature
  // is still valid, but the nonce has already been seen.
  assert.equal(replaySecondVerification.ok, false);
  assert.equal(replaySecondVerification.code, "NONCE_REPLAY");
  assert.equal(replaySecondVerification.nonce, DEMO_NONCE);
  // A fresh nonce against the same cache is not a replay.
  assert.equal(replayOtherNonceVerification.ok, true);
  assert.equal(replayOtherNonceVerification.nonce, DEMO_OTHER_NONCE);
});

test("demo lines contain the replay segment (first ok, replay rejected, fresh nonce ok)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Replay protection: same request verified twice against a ReplayCache/);
  assert.match(
    out,
    new RegExp(`Replay check, first presentation of nonce "${DEMO_NONCE}": OK`),
  );
  assert.match(
    out,
    /Replay check, second presentation of the same request: FAILED \(code NONCE_REPLAY:/,
  );
  assert.match(
    out,
    new RegExp(`Replay check, new request with nonce "${DEMO_OTHER_NONCE}": OK`),
  );
});

test("demo request data is deterministic across runs (fresh key aside)", async () => {
  const a = await runDemo();
  const b = await runDemo();

  // Everything except the Signature lines is byte-identical: the key pair
  // is generated fresh per run, so the signature bytes themselves differ.
  // The Dual Signature line embeds the same fresh sig1 signature, so it
  // is filtered too (the gateway HMAC signature in it is deterministic).
  const withoutSignature = (lines: string[]) =>
    lines.filter(
      (l) =>
        !l.startsWith("Signature: ") &&
        !l.startsWith("Dual Signature: ") &&
        // The thumbprint is derived from the fresh key, so it (and the
        // verification line quoting it as keyid) varies like a signature.
        !l.startsWith("JWK thumbprint: ") &&
        !l.startsWith("Thumbprint-as-keyid verification: ") &&
        // The nonce-generation segment's nonces are fresh CSPRNG draws
        // per run (that is the segment's point), so the lines quoting
        // them vary like a signature; only their shapes are pinned.
        !l.startsWith("generateNonce(): ") &&
        !l.startsWith("generateNonce(32): ") &&
        !l.startsWith("Verification with the generated nonce: ") &&
        // The Signature field parsing segment's hex prefix quotes
        // the fresh signature's bytes, so it varies like a
        // signature; only its shape is pinned.
        !l.startsWith("Parsed Signature for label "),
    );
  assert.deepEqual(withoutSignature(a.lines), withoutSignature(b.lines));
  assert.equal(a.signed.headers["signature-input"], b.signed.headers["signature-input"]);
  assert.equal(a.signed.headers["content-digest"], b.signed.headers["content-digest"]);
  assert.notEqual(a.signed.headers["signature"], b.signed.headers["signature"]);
  assert.equal(
    a.dualSigned.headers["signature-input"],
    b.dualSigned.headers["signature-input"],
  );
  assert.notEqual(
    a.dualSigned.headers["signature"],
    b.dualSigned.headers["signature"],
  );
});

test("demo sha-256 segment re-signs the same request for a sha-256-only peer", async () => {
  const { signed, sha256Signed, sha256Verification, sha256TamperedVerification } =
    await runDemo();

  // Same body, different digest algorithm: the sha-256 header has the
  // 44-char base64 wire shape and differs from the main line's sha-512.
  assert.match(
    sha256Signed.headers["content-digest"],
    /^sha-256=:[A-Za-z0-9+/]{43}=:$/,
  );
  assert.ok(signed.headers["content-digest"].startsWith("sha-512=:"));
  assert.notEqual(
    sha256Signed.headers["content-digest"],
    signed.headers["content-digest"],
  );
  assert.equal(sha256Signed.body, DEMO_BODY);
  // Everything else about the signing inputs matches the main line.
  assert.equal(
    sha256Signed.headers["signature-input"],
    signed.headers["signature-input"],
  );

  assert.equal(sha256Verification.ok, true);
  assert.equal(sha256Verification.keyId, DEMO_KEY_ID);
  assert.equal(sha256Verification.alg, "ed25519");
  // The same one-byte body tamper as the main line is a digest mismatch.
  assert.equal(sha256TamperedVerification.ok, false);
  assert.equal(sha256TamperedVerification.code, "BODY_DIGEST_MISMATCH");
});

test("demo lines contain the sha-256 segment (comparison, verification, tamper rejection)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    /Content-Digest algorithms on the same body: main line sha-512=:.* vs sha-256 peer line sha-256=:/,
  );
  assert.match(out, /sha-256 Content-Digest: sha-256=:/);
  assert.match(out, /sha-256 verification: OK /);
  assert.match(
    out,
    /sha-256 verification after tampering: FAILED \(code BODY_DIGEST_MISMATCH:/,
  );
});

test("demo digest-alg identification segment reads the algorithm off both emitted headers and fails closed on an unrecognized value", async () => {
  const {
    contentDigestAlg,
    sha256ContentDigestAlg,
    unrecognizedContentDigestAlg,
  } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_MAIN_DIGEST_ALG / DEMO_SHA256_DIGEST_ALG: the main line
  // emits the library default and the peer line emits sha-256 —
  // the same two values pinned in test/contentDigestAlg.test.ts
  // and the bench DIGEST_ALG_CORPUS.
  assert.equal(DEMO_MAIN_DIGEST_ALG, "sha-512");
  assert.equal(DEMO_SHA256_DIGEST_ALG, "sha-256");
  assert.equal(contentDigestAlg, DEMO_MAIN_DIGEST_ALG);
  assert.equal(sha256ContentDigestAlg, DEMO_SHA256_DIGEST_ALG);

  // The sha-1-shaped value is not an algorithm this library can
  // emit, so identification returns undefined (fail-closed) — the
  // same shape the contentDigestAlg tests pin for the
  // addSignature rejection and the bench corpus pins here.
  assert.equal(DEMO_UNRECOGNIZED_DIGEST_VALUE, "sha-1=:abc=:");
  assert.equal(unrecognizedContentDigestAlg, undefined);
});

test("demo lines contain the digest-alg identification segment (after the sha-256 segment, before inbound normalization)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    /Content-Digest algorithm identification: contentDigestAlgOf reads the algorithm off an existing Content-Digest header/,
  );
  assert.ok(
    out.includes("contentDigestAlgOf on the main line's Content-Digest: sha-512"),
  );
  assert.ok(
    out.includes(
      "contentDigestAlgOf on the sha-256 peer line's Content-Digest: sha-256",
    ),
  );
  assert.ok(
    out.includes(
      `contentDigestAlgOf on the unrecognized value "${DEMO_UNRECOGNIZED_DIGEST_VALUE}": undefined (an algorithm this library cannot emit — a caller must reject it)`,
    ),
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Content-Digest algorithm identification:"),
  );
  const sha256Idx = lines.findIndex((l) =>
    l.startsWith("sha-256 verification after tampering:"),
  );
  const inboundIdx = lines.findIndex((l) =>
    l.startsWith("Inbound normalization:"),
  );
  assert.ok(sha256Idx !== -1 && headerIdx !== -1 && inboundIdx !== -1);
  assert.ok(sha256Idx < headerIdx && headerIdx < inboundIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "Content-Digest algorithm identification: contentDigestAlgOf reads the algorithm off an existing Content-Digest header — the receiver's first step before deciding whether to verify",
    "contentDigestAlgOf on the main line's Content-Digest: sha-512",
    "contentDigestAlgOf on the sha-256 peer line's Content-Digest: sha-256",
    `contentDigestAlgOf on the unrecognized value "${DEMO_UNRECOGNIZED_DIGEST_VALUE}": undefined (an algorithm this library cannot emit — a caller must reject it)`,
  ]);
});

test("demo inbound segment normalizes a mock IncomingMessage and verifies it", async () => {
  const {
    inboundSigned,
    inboundNormalized,
    inboundVerification,
    inboundWrongSchemeVerification,
  } = await runDemo();

  // The signer-side request is the port-carrying https URL, with
  // @scheme and the multi-value trace header covered.
  assert.equal(DEMO_INBOUND_URL, `https://${DEMO_INBOUND_HOST}/v1/payments`);
  assert.ok(DEMO_INBOUND_COVERED_COMPONENTS.includes("@scheme"));
  assert.ok(DEMO_INBOUND_COVERED_COMPONENTS.includes("x-trace-hops"));
  assert.match(
    inboundSigned.headers["signature-input"],
    /\("@method" "@scheme" "@authority" "@path" "content-digest" "x-trace-hops"\)/,
  );
  assert.ok(
    inboundSigned.headers["signature-input"].includes(
      `nonce="${DEMO_INBOUND_NONCE}"`,
    ),
  );

  // Normalization: method/url rebuilt from origin form + host with
  // port, mixed-case names lowercased, multi-value header joined.
  assert.equal(inboundNormalized.method, "POST");
  assert.equal(inboundNormalized.url, DEMO_INBOUND_URL);
  assert.equal(inboundNormalized.headers["host"], DEMO_INBOUND_HOST);
  assert.equal(
    inboundNormalized.headers["x-trace-hops"],
    DEMO_INBOUND_TRACE_HOPS.join(", "),
  );
  assert.equal(inboundNormalized.headers["content-type"], "application/json");
  assert.ok(!("Host" in inboundNormalized.headers));
  assert.ok(!("X-Trace-Hops" in inboundNormalized.headers));
  assert.equal(inboundNormalized.body, DEMO_BODY);

  assert.equal(inboundVerification.ok, true);
  assert.equal(inboundVerification.keyId, DEMO_KEY_ID);
  assert.equal(inboundVerification.alg, "ed25519");
  // Rebuilding with the wrong scheme changes the covered @scheme
  // component, so the same wire request is rejected.
  assert.equal(DEMO_INBOUND_WRONG_SCHEME, "http");
  assert.equal(inboundWrongSchemeVerification.ok, false);
  assert.equal(inboundWrongSchemeVerification.code, "SIGNATURE_MISMATCH");
});

test("demo lines contain the inbound segment (normalized shape, verified, wrong scheme rejected)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    /Inbound normalization: mock Node IncomingMessage normalized with fromNodeRequest \(mixed-case headers, multi-value x-trace-hops, host with port\)/,
  );
  assert.match(
    out,
    new RegExp(
      `Inbound normalized: POST ${DEMO_INBOUND_URL.replace(/\./g, "\\.")} \\(host "${DEMO_INBOUND_HOST}", x-trace-hops "${DEMO_INBOUND_TRACE_HOPS.join(", ")}", content-type "application/json"\\)`,
    ),
  );
  assert.match(out, /Inbound verification: OK /);
  assert.match(
    out,
    new RegExp(
      `Inbound verification with wrong scheme "${DEMO_INBOUND_WRONG_SCHEME}": FAILED \\(code SIGNATURE_MISMATCH:`,
    ),
  );
});

test("demo JWKS publish segment publishes both keys and verifies each through a fetched store", async () => {
  const {
    jwksPublishDocument,
    jwksPublishFetchCalls,
    jwksPublishStoreSize,
    jwksPublishEdVerification,
    jwksPublishP256Verification,
  } = await runDemo();

  // The published document is the hand-pinned two-key shape: the
  // ed25519 key first, the P-256 key second, public halves only.
  assert.equal(jwksPublishDocument.keys.length, DEMO_JWKS_PUBLISH_KEY_COUNT);
  assert.equal(
    jwksPublishDocument.keys[0]!.kid,
    DEMO_JWKS_PUBLISH_ED_KEY_ID,
  );
  assert.equal(
    jwksPublishDocument.keys[1]!.kid,
    DEMO_JWKS_PUBLISH_P256_KEY_ID,
  );
  assert.equal(jwksPublishDocument.keys[0]!.kty, "OKP");
  assert.equal(jwksPublishDocument.keys[1]!.kty, "EC");
  assert.ok(!("d" in jwksPublishDocument.keys[0]!));
  assert.ok(!("d" in jwksPublishDocument.keys[1]!));
  // One fetch serves the whole document; the store holds both keys.
  assert.equal(jwksPublishFetchCalls, DEMO_JWKS_PUBLISH_FETCH_CALLS);
  assert.equal(jwksPublishStoreSize, DEMO_JWKS_PUBLISH_KEY_COUNT);

  // Each private key's request verifies through the fetched store.
  assert.equal(jwksPublishEdVerification.ok, true);
  assert.equal(jwksPublishEdVerification.keyId, DEMO_JWKS_PUBLISH_ED_KEY_ID);
  assert.equal(jwksPublishEdVerification.alg, DEMO_JWKS_PUBLISH_ED_ALG);
  assert.equal(
    jwksPublishEdVerification.nonce,
    DEMO_JWKS_PUBLISH_ED_NONCE,
  );
  assert.equal(jwksPublishP256Verification.ok, true);
  assert.equal(
    jwksPublishP256Verification.keyId,
    DEMO_JWKS_PUBLISH_P256_KEY_ID,
  );
  assert.equal(jwksPublishP256Verification.alg, DEMO_JWKS_PUBLISH_P256_ALG);
  assert.equal(
    jwksPublishP256Verification.nonce,
    DEMO_JWKS_PUBLISH_P256_NONCE,
  );
});

test("demo lines contain the JWKS publish segment (both keys verify, printed before the JWKS resolution segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    /JWKS publishing: signer generated an ed25519 key \(kid "demo-jwks-publish-ed-1"\) and a P-256 key \(kid "demo-jwks-publish-p256-1"\), published both public keys with buildJwksDocument at \/.well-known\/jwks\.json \(2 keys\), and a JwksKeyStore fetched the document 1 time and resolved both kids/,
  );
  assert.match(
    out,
    /JWKS publish verification for keyid "demo-jwks-publish-ed-1": OK \(label sig1, keyid="demo-jwks-publish-ed-1", alg="ed25519"\)/,
  );
  assert.match(
    out,
    /JWKS publish verification for keyid "demo-jwks-publish-p256-1": OK \(label sig1, keyid="demo-jwks-publish-p256-1", alg="ecdsa-p256-sha256"\)/,
  );
  // The publish segment runs before the consumption segment it feeds.
  const publishIdx = lines.findIndex((l) =>
    l.startsWith("JWKS publishing:"),
  );
  const resolutionIdx = lines.findIndex((l) =>
    l.startsWith("JWKS key resolution:"),
  );
  assert.ok(publishIdx !== -1);
  assert.ok(resolutionIdx !== -1);
  assert.ok(publishIdx < resolutionIdx);
  // The segment's printed lines are identical between runs: the
  // loopback port and the fresh key pairs are never printed.
  const { lines: lines2 } = await runDemo();
  const publishIdx2 = lines2.findIndex((l) =>
    l.startsWith("JWKS publishing:"),
  );
  const resolutionIdx2 = lines2.findIndex((l) =>
    l.startsWith("JWKS key resolution:"),
  );
  assert.deepEqual(
    lines.slice(publishIdx, resolutionIdx),
    lines2.slice(publishIdx2, resolutionIdx2),
  );
});

test("demo JWKS segment verifies via a restored store and rejects an unknown keyid", async () => {
  const {
    jwksSnapshot,
    jwksStoreSize,
    jwksVerification,
    jwksUnknownKeyVerification,
  } = await runDemo();

  // The snapshot is the hand-pinned v1 shape: the demo key's public
  // JWK under DEMO_KEY_ID, fetched at the pinned instant, and it
  // carries no private material.
  assert.equal(DEMO_JWKS_FETCHED_AT_SEC, DEMO_CREATED);
  assert.equal(jwksSnapshot.v, 1);
  assert.equal(jwksSnapshot.fetchedAtSec, DEMO_JWKS_FETCHED_AT_SEC);
  assert.equal(jwksSnapshot.keys.length, 1);
  assert.equal(jwksSnapshot.keys[0].kid, DEMO_KEY_ID);
  assert.equal(jwksSnapshot.keys[0].kty, "OKP");
  assert.ok(!("d" in jwksSnapshot.keys[0]));
  assert.equal(jwksStoreSize, 1);
  assert.notEqual(DEMO_UNKNOWN_KEY_ID, DEMO_KEY_ID);

  // The demo request verifies through the store's key resolver.
  assert.equal(jwksVerification.ok, true);
  assert.equal(jwksVerification.keyId, DEMO_KEY_ID);
  assert.equal(jwksVerification.alg, "ed25519");
  // A request signed under a keyid absent from the snapshot fails
  // closed at key resolution, before any signature check.
  assert.equal(jwksUnknownKeyVerification.ok, false);
  assert.equal(jwksUnknownKeyVerification.code, "KEY_RESOLUTION_FAILED");
});

test("demo lines contain the JWKS segment (hit verifies, unknown keyid rejected)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    new RegExp(
      `JWKS key resolution: JwksKeyStore restored offline from a v1 snapshot \\(endpoint ${DEMO_JWKS_URL.replace(/\./g, "\\.")}, fetchedAtSec=${DEMO_JWKS_FETCHED_AT_SEC}, 1 key\\)`,
    ),
  );
  assert.match(
    out,
    new RegExp(`JWKS verification for keyid "${DEMO_KEY_ID}": OK `),
  );
  assert.match(
    out,
    new RegExp(
      `JWKS verification for unknown keyid "${DEMO_UNKNOWN_KEY_ID}": FAILED \\(code KEY_RESOLUTION_FAILED:`,
    ),
  );
});

test("demo thumbprint segment derives the RFC 7638 thumbprint and binds it as keyid", async () => {
  const { thumbprint, thumbprintSigned, thumbprintVerification } = await runDemo();

  // A SHA-256 thumbprint is a 43-char base64url digest (RFC 7638).
  assert.match(thumbprint, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(thumbprint, DEMO_KEY_ID);

  // The segment's request is signed under the thumbprint itself.
  assert.ok(
    thumbprintSigned.headers["signature-input"].includes(
      `keyid="${thumbprint}"`,
    ),
  );
  assert.ok(
    thumbprintSigned.headers["signature-input"].includes(
      `nonce="${DEMO_THUMBPRINT_NONCE}"`,
    ),
  );
  assert.equal(thumbprintSigned.body, DEMO_BODY);

  // Verification with expectedKeyId pinned to the thumbprint passes.
  assert.equal(thumbprintVerification.ok, true);
  assert.equal(thumbprintVerification.keyId, thumbprint);
  assert.equal(thumbprintVerification.alg, "ed25519");
});

test("demo lines contain the thumbprint segment (thumbprint printed, thumbprint-as-keyid verifies)", async () => {
  const { lines, thumbprint } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    new RegExp(
      `JWK thumbprint: RFC 7638 thumbprint of the demo ed25519 public JWK is "${thumbprint}"`,
    ),
  );
  assert.match(
    out,
    new RegExp(
      `Thumbprint-as-keyid verification: OK \\(label sig1, keyid="${thumbprint}", alg="ed25519"\\)`,
    ),
  );
});

test("demo canonicalization segment canonicalizes the fixed corpus to the hand-pinned forms", async () => {
  const { sfCanonicalization } = await runDemo();

  // Expectations are the literal values pinned in
  // DEMO_SF_CANONICALIZATION (hand-derived from RFC 8941 §4, matching
  // test/sfComponent.test.ts and the bench corpus) — the test pins
  // them again here so a drift in either place fails loudly.
  assert.deepEqual(sfCanonicalization, [
    {
      name: "dictionary-decimal",
      input: "limit=1500, remaining=1.5",
      canonical: "limit=1500, remaining=1.500",
    },
    {
      name: "item-leading-zero-integer",
      input: "007",
      canonical: "7",
    },
    {
      name: "dictionary-byte-sequence",
      input: "sig=:aGVsbG8=:;x=?0",
      canonical: "sig=:aGVsbG8=:;x=?0",
    },
  ]);
  assert.deepEqual(
    DEMO_SF_CANONICALIZATION.map((c) => c.expected),
    sfCanonicalization.map((c) => c.canonical),
  );
});

test("demo lines contain the canonicalization segment (raw -> canonical pairs)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Structured-field canonicalization \(;sf\): a verifier compares the parsed value re-serialized strictly, not the wire bytes/);
  assert.ok(out.includes("Canonicalize dictionary-decimal: limit=1500, remaining=1.5 -> limit=1500, remaining=1.500"));
  assert.ok(out.includes("Canonicalize item-leading-zero-integer: 007 -> 7"));
  assert.ok(out.includes("Canonicalize dictionary-byte-sequence: sig=:aGVsbG8=:;x=?0 -> sig=:aGVsbG8=:;x=?0"));
  // The canonicalization segment is followed by the explicit-type
  // segment: its header comes after the last canonicalization pair.
  const canonIdx = lines.findIndex((l) =>
    l.startsWith("Canonicalize dictionary-byte-sequence:"),
  );
  const explicitIdx = lines.findIndex((l) =>
    l.startsWith("Explicit-type canonicalization (;sf):"),
  );
  assert.ok(canonIdx !== -1 && explicitIdx !== -1 && canonIdx < explicitIdx);
});

test("demo explicit-type canonicalization segment pins each fixed value per type and cross-checks the trial order", async () => {
  const { sfExplicitTypeCanonicalization, sfExplicitTypeEmptyError } =
    await runDemo();

  // Expectations are the literal values pinned in
  // DEMO_SF_EXPLICIT_TYPE (hand-derived from the live behavior
  // probed before the segment was written) — the test pins them
  // again here so a drift in either place fails loudly.
  assert.deepEqual(sfExplicitTypeCanonicalization, [
    {
      input: "a=1, b=2",
      dictionary: { ok: true, value: "a=1, b=2" },
      list: {
        ok: false,
        value:
          'not a valid List Structured Field value: expected "," between list members (at offset 1)',
      },
      item: {
        ok: false,
        value:
          "not a valid Item Structured Field value: trailing characters after item",
      },
      auto: "a=1, b=2",
    },
    {
      input: "007",
      dictionary: {
        ok: false,
        value:
          'not a valid Dictionary Structured Field value: expected a key (lowercase letter or "*") (at offset 0)',
      },
      list: { ok: true, value: "7" },
      item: { ok: true, value: "7" },
      auto: "7",
    },
  ]);
  assert.deepEqual(
    DEMO_SF_EXPLICIT_TYPE.map((c) => c.auto),
    sfExplicitTypeCanonicalization.map((c) => c.auto),
  );

  // Re-derive every outcome independently, outside the demo: the
  // same value under the same pinned type must give the same
  // canonical form or the same fail-closed message, and the trial
  // order must agree with the pinned `auto` value.
  for (const c of DEMO_SF_EXPLICIT_TYPE) {
    for (const type of ["dictionary", "list", "item"] as const) {
      let outcome: { ok: boolean; value: string };
      try {
        outcome = {
          ok: true,
          value: canonicalizeStructuredFieldValueAs(c.input, type),
        };
      } catch (err) {
        outcome = {
          ok: false,
          value: err instanceof Error ? err.message : String(err),
        };
      }
      assert.deepEqual(outcome, c[type]);
    }
    assert.equal(canonicalizeStructuredFieldValue(c.input), c.auto);
  }

  // An empty value fails closed for every pinned type with the
  // same message the demo prints.
  assert.equal(
    DEMO_SF_EXPLICIT_TYPE_EMPTY_ERROR,
    "empty value is not a valid Structured Field",
  );
  assert.equal(sfExplicitTypeEmptyError, DEMO_SF_EXPLICIT_TYPE_EMPTY_ERROR);
  for (const type of ["dictionary", "list", "item"] as const) {
    assert.throws(
      () => canonicalizeStructuredFieldValueAs("", type),
      { message: DEMO_SF_EXPLICIT_TYPE_EMPTY_ERROR },
    );
  }
});

test("demo lines contain the explicit-type canonicalization segment (per-type outcomes, trial-order cross-check, empty refusal)", async () => {
  const first = await runDemo();
  const { lines } = first;
  const out = lines.join("\n");

  assert.match(out, /Explicit-type canonicalization \(;sf\): the same field value canonicalizes differently/);
  assert.ok(out.includes('Explicit type for "a=1, b=2" as dictionary: a=1, b=2'));
  assert.ok(out.includes('Explicit type for "a=1, b=2" as list: FAILED (not a valid List Structured Field value: expected "," between list members (at offset 1))'));
  assert.ok(out.includes('Explicit type for "a=1, b=2" as item: FAILED (not a valid Item Structured Field value: trailing characters after item)'));
  assert.ok(out.includes('Explicit type for "a=1, b=2" with no pinned type (trial order): a=1, b=2'));
  assert.ok(out.includes('Explicit type for "007" as dictionary: FAILED (not a valid Dictionary Structured Field value: expected a key (lowercase letter or "*") (at offset 0))'));
  assert.ok(out.includes('Explicit type for "007" as list: 7'));
  assert.ok(out.includes('Explicit type for "007" as item: 7'));
  assert.ok(out.includes('Explicit type for "007" with no pinned type (trial order): 7'));
  assert.ok(out.includes("Explicit type for an empty value: FAILED (empty value is not a valid Structured Field)"));
  // The explicit-type segment sits between the canonicalization
  // segment and the member-extraction segment.
  const explicitIdx = lines.findIndex((l) =>
    l.startsWith("Explicit-type canonicalization (;sf):"),
  );
  const extractIdx = lines.findIndex((l) =>
    l.startsWith("Dictionary-member extraction (;key):"),
  );
  assert.ok(explicitIdx !== -1 && extractIdx !== -1 && explicitIdx < extractIdx);
  // The new lines are byte-identical between runs: only fixed
  // constants are printed, never fresh key material or a clock.
  const second = await runDemo();
  const start = (ls: ReadonlyArray<string>): number =>
    ls.findIndex((l) => l.startsWith("Explicit-type canonicalization (;sf):"));
  const end = (ls: ReadonlyArray<string>): number =>
    ls.findIndex((l) => l.startsWith("Dictionary-member extraction (;key):"));
  assert.deepEqual(
    first.lines.slice(start(first.lines), end(first.lines)),
    second.lines.slice(start(second.lines), end(second.lines)),
  );
});

test("demo member-extraction segment extracts the fixed keys to the hand-pinned values", async () => {
  const { dictMemberExtraction, dictMemberMissingKeyError } = await runDemo();

  // The demo's Dictionary value is the literal pinned here and in
  // the bench corpus — the same multi-member value, pinned
  // independently in both places.
  assert.equal(
    DEMO_DICT_MEMBER_VALUE,
    "a=1, b=2;x=1;y=2, n=1.5, sig=:aGVsbG8=:;x=?0, c=(a b c), d",
  );

  // Expectations are the literal values pinned in
  // DEMO_DICT_MEMBER_EXTRACTION (hand-derived from RFC 8941
  // §4.1.2, matching test/keyComponent.test.ts,
  // test/sfComponent.test.ts and the bench corpus) — the test pins
  // them again here so a drift in either place fails loudly.
  assert.deepEqual(dictMemberExtraction, [
    { key: "a", value: "1" },
    { key: "b", value: "2;x=1;y=2" },
    { key: "n", value: "1.500" },
    { key: "sig", value: ":aGVsbG8=:;x=?0" },
    { key: "c", value: "(a b c)" },
    { key: "d", value: "?1" },
  ]);
  assert.deepEqual(
    DEMO_DICT_MEMBER_EXTRACTION.map((c) => c.expected),
    dictMemberExtraction.map((c) => c.value),
  );
  assert.deepEqual(
    DEMO_DICT_MEMBER_EXTRACTION.map((c) => c.key),
    dictMemberExtraction.map((c) => c.key),
  );

  // A missing key fails closed with the pinned message.
  assert.equal(DEMO_DICT_MEMBER_MISSING_KEY, "zzz");
  assert.equal(
    dictMemberMissingKeyError,
    'dictionary member "zzz" is not present in the field value',
  );
});

test("demo lines contain the member-extraction segment (key -> value pairs, missing key rejected)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Dictionary-member extraction \(;key\): a ;key covered component contributes only the named member, re-serialized without its Dictionary key/);
  assert.ok(out.includes("Dictionary: a=1, b=2;x=1;y=2, n=1.5, sig=:aGVsbG8=:;x=?0, c=(a b c), d"));
  assert.ok(out.includes("Extract member a: 1"));
  assert.ok(out.includes("Extract member b: 2;x=1;y=2"));
  assert.ok(out.includes("Extract member n: 1.500"));
  assert.ok(out.includes("Extract member sig: :aGVsbG8=:;x=?0"));
  assert.ok(out.includes("Extract member c: (a b c)"));
  assert.ok(out.includes("Extract member d: ?1"));
  assert.ok(
    out.includes(
      'Extract member zzz: FAILED (dictionary member "zzz" is not present in the field value)',
    ),
  );
  // The extraction block sits after the canonicalization segment,
  // and the serialization segment follows it: the missing-key line
  // is the extraction block's last line, not the demo's last line.
  const missingIdx = lines.findIndex((l) =>
    l.startsWith("Extract member zzz:"),
  );
  const serializeIdx = lines.findIndex((l) =>
    l.startsWith("Signature-params serialization:"),
  );
  assert.ok(missingIdx !== -1 && serializeIdx !== -1 && missingIdx < serializeIdx);
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Dictionary-member extraction (;key):"),
  );
  const canonIdx = lines.findIndex((l) =>
    l.startsWith("Structured-field canonicalization (;sf):"),
  );
  assert.ok(canonIdx !== -1 && headerIdx !== -1 && canonIdx < headerIdx);
  assert.equal(lines[headerIdx + 1], `Dictionary: ${DEMO_DICT_MEMBER_VALUE}`);
  assert.deepEqual(lines.slice(headerIdx + 2, headerIdx + 8), [
    "Extract member a: 1",
    "Extract member b: 2;x=1;y=2",
    "Extract member n: 1.500",
    "Extract member sig: :aGVsbG8=:;x=?0",
    "Extract member c: (a b c)",
    "Extract member d: ?1",
  ]);
});

test("demo registry segment judges the same ;key component three ways against structuredFieldTypes", async () => {
  const {
    keyRegistryUnregisteredVerification,
    keyRegistryListSignError,
    keyRegistryListVerification,
    keyRegistryDictionaryVerification,
    lines,
  } = await runDemo();
  const out = lines.join("\n");

  // The covered component and the sign-side refusal are the
  // literals pinned in src/demo.ts — the test pins them again here
  // so a drift in either place fails loudly.
  assert.equal(DEMO_KEY_REGISTRY_COMPONENT, 'x-dict;key="b"');
  assert.equal(
    DEMO_KEY_REGISTRY_LIST_SIGN_ERROR,
    'covered header field "x-dict" cannot be serialized with ";key="b"": field "x-dict" is registered as a "list" Structured Field, and ";key" only selects a member of a Dictionary',
  );

  // Unregistered: the ;key component round-trips.
  assert.equal(keyRegistryUnregisteredVerification.ok, true);
  assert.equal(keyRegistryUnregisteredVerification.label, "sig1");
  assert.equal(keyRegistryUnregisteredVerification.keyId, DEMO_KEY_ID);
  assert.equal(keyRegistryUnregisteredVerification.alg, "ed25519");

  // Registered as a List: the sign side throws the pinned message,
  // and the verify side converges on SIGNATURE_BASE_BUILD_FAILED
  // with the same message as its reason.
  assert.equal(keyRegistryListSignError, DEMO_KEY_REGISTRY_LIST_SIGN_ERROR);
  assert.equal(keyRegistryListVerification.ok, false);
  assert.equal(
    keyRegistryListVerification.code,
    "SIGNATURE_BASE_BUILD_FAILED",
  );
  assert.equal(
    keyRegistryListVerification.reason,
    `cannot rebuild signature base: ${DEMO_KEY_REGISTRY_LIST_SIGN_ERROR}`,
  );

  // Registered as a Dictionary: behaviour is unchanged.
  assert.equal(keyRegistryDictionaryVerification.ok, true);
  assert.equal(keyRegistryDictionaryVerification.label, "sig1");
  assert.equal(keyRegistryDictionaryVerification.keyId, DEMO_KEY_ID);
  assert.equal(keyRegistryDictionaryVerification.alg, "ed25519");

  // Independent re-derivation with a fresh key pair (not the
  // demo's): the same three outcomes hold outside the demo.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const req = {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: { "x-dict": DEMO_DICT_MEMBER_VALUE },
  };
  const signOpts = {
    keyId: DEMO_KEY_ID,
    alg: "ed25519" as const,
    key: privateKey,
    created: DEMO_CREATED,
    coveredComponents: [DEMO_KEY_REGISTRY_COMPONENT],
  };
  const plain = signRequest(req, signOpts);
  assert.equal(
    verifyRequest(plain, { key: publicKey, now: DEMO_CREATED + 60 }).ok,
    true,
  );
  assert.throws(
    () =>
      signRequest(req, {
        ...signOpts,
        structuredFieldTypes: { "x-dict": "list" },
      }),
    (e: unknown) =>
      e instanceof Error &&
      e.message === DEMO_KEY_REGISTRY_LIST_SIGN_ERROR,
  );
  const listVerified = verifyRequest(plain, {
    key: publicKey,
    now: DEMO_CREATED + 60,
    structuredFieldTypes: { "x-dict": "list" },
  });
  assert.equal(listVerified.ok, false);
  assert.equal(listVerified.code, "SIGNATURE_BASE_BUILD_FAILED");
  const dictSigned = signRequest(req, {
    ...signOpts,
    structuredFieldTypes: { "x-dict": "dictionary" },
  });
  assert.equal(
    verifyRequest(dictSigned, {
      key: publicKey,
      now: DEMO_CREATED + 60,
      structuredFieldTypes: { "x-dict": "dictionary" },
    }).ok,
    true,
  );

  // Printed lines: the registry header, one line per state, in
  // order, sitting between the member-extraction block and the
  // signature-params serialization segment.
  assert.match(
    out,
    /Structured-field registry and ;key: the same ;key covered component is judged against the caller-supplied structuredFieldTypes registry/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Structured-field registry and ;key:"),
  );
  const extractIdx = lines.findIndex((l) =>
    l.startsWith("Dictionary-member extraction (;key):"),
  );
  const serializeIdx = lines.findIndex((l) =>
    l.startsWith("Signature-params serialization:"),
  );
  assert.ok(
    extractIdx !== -1 &&
      headerIdx !== -1 &&
      serializeIdx !== -1 &&
      extractIdx < headerIdx &&
      headerIdx < serializeIdx,
  );
  assert.equal(lines[headerIdx - 1], "");
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 5), [
    `Registry: unregistered "x-dict" — ;key="b" round-trip: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519")`,
    `Registry: "x-dict" registered as "list" — sign: FAILED (${DEMO_KEY_REGISTRY_LIST_SIGN_ERROR})`,
    `Registry: "x-dict" registered as "list" — verify: FAILED (code SIGNATURE_BASE_BUILD_FAILED: cannot rebuild signature base: ${DEMO_KEY_REGISTRY_LIST_SIGN_ERROR})`,
    `Registry: "x-dict" registered as "dictionary" — ;key="b" round-trip: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519")`,
  ]);
  assert.equal(lines[headerIdx + 5], "");

  // Deterministic double run: the registry segment's lines are
  // pinned constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Structured-field registry and ;key:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 6),
    lines.slice(headerIdx, headerIdx + 6),
  );
});

test("demo signature-params segment serializes the fixed corpus to the hand-pinned strings", async () => {
  const { sigParamsSerialization } = await runDemo();

  // Expectations are the literal values pinned in
  // DEMO_SIG_PARAMS_SERIALIZATION (hand-derived from the
  // serializer's contract, matching the bench corpus and the
  // Appendix B / golden / parameterized-component / nonce test
  // suites) — the test pins them again here so a drift in either
  // place fails loudly.
  assert.deepEqual(sigParamsSerialization, [
    {
      name: "empty",
      serialized:
        '();created=1618884473;keyid="test-key-rsa-pss";nonce="b3k2pp5k7z-50gnwp.yemd"',
    },
    {
      name: "golden",
      serialized:
        '("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="k1";alg="hmac-sha256"',
    },
    {
      name: "full",
      serialized:
        '("@method" "@authority" "@path" "content-digest");created=1700000000;expires=1700000300;keyid="demo-key-1";alg="ed25519";nonce="demo-nonce-001";tag="payment-webhook-v1"',
    },
    {
      name: "parameterized",
      serialized:
        '("@method";req "x-checksum";tr "@query-param";name="amount" "x-dict";key="b");created=1700000000;keyid="k1";alg="ed25519"',
    },
    {
      name: "escaped",
      serialized:
        '("@method");created=1700000000;keyid="k";alg="ed25519";nonce="a\\"b\\\\c d"',
    },
  ]);
  assert.deepEqual(
    DEMO_SIG_PARAMS_SERIALIZATION.map((c) => c.expected),
    sigParamsSerialization.map((c) => c.serialized),
  );
  assert.deepEqual(
    DEMO_SIG_PARAMS_SERIALIZATION.map((c) => c.name),
    sigParamsSerialization.map((c) => c.name),
  );
});

test("demo lines contain the signature-params segment (name -> serialized pairs)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Signature-params serialization: the covered-component inner list plus its parameters in fixed order \(created, expires, keyid, alg, nonce, tag\), strings quoted and escaped/);
  assert.ok(out.includes('Serialize empty: ();created=1618884473;keyid="test-key-rsa-pss";nonce="b3k2pp5k7z-50gnwp.yemd"'));
  assert.ok(out.includes('Serialize golden: ("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="k1";alg="hmac-sha256"'));
  assert.ok(out.includes('Serialize full: ("@method" "@authority" "@path" "content-digest");created=1700000000;expires=1700000300;keyid="demo-key-1";alg="ed25519";nonce="demo-nonce-001";tag="payment-webhook-v1"'));
  assert.ok(out.includes('Serialize parameterized: ("@method";req "x-checksum";tr "@query-param";name="amount" "x-dict";key="b");created=1700000000;keyid="k1";alg="ed25519"'));
  assert.ok(out.includes('Serialize escaped: ("@method");created=1700000000;keyid="k";alg="ed25519";nonce="a\\"b\\\\c d"'));
  // The serialization block sits after the member-extraction
  // segment's missing-key line, and the PEM round-trip segment
  // follows it (the escaped line is no longer the demo's last line).
  const pemIdx = lines.findIndex((l) =>
    l.startsWith("PEM key round-trip:"),
  );
  assert.ok(pemIdx !== -1);
  assert.equal(
    lines[pemIdx - 1],
    "",
  );
  assert.equal(
    lines[pemIdx - 2],
    'Serialize escaped: ("@method");created=1700000000;keyid="k";alg="ed25519";nonce="a\\"b\\\\c d"',
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Signature-params serialization:"),
  );
  const missingIdx = lines.findIndex((l) =>
    l.startsWith("Extract member zzz:"),
  );
  assert.ok(missingIdx !== -1 && headerIdx !== -1 && missingIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 6), [
    'Serialize empty: ();created=1618884473;keyid="test-key-rsa-pss";nonce="b3k2pp5k7z-50gnwp.yemd"',
    'Serialize golden: ("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="k1";alg="hmac-sha256"',
    'Serialize full: ("@method" "@authority" "@path" "content-digest");created=1700000000;expires=1700000300;keyid="demo-key-1";alg="ed25519";nonce="demo-nonce-001";tag="payment-webhook-v1"',
    'Serialize parameterized: ("@method";req "x-checksum";tr "@query-param";name="amount" "x-dict";key="b");created=1700000000;keyid="k1";alg="ed25519"',
    'Serialize escaped: ("@method");created=1700000000;keyid="k";alg="ed25519";nonce="a\\"b\\\\c d"',
  ]);
});

test("demo PEM segment exports the main key pair as PEM, imports it back, and the imported keys sign and verify", async () => {
  const { pemPublicHeader, pemPrivateHeader, pemSigned, pemVerification } =
    await runDemo();

  // Expectations are the literal PEM type headers hand-pinned in
  // DEMO_PEM_*_HEADER (SPKI public / PKCS#8 private, per src/keys.ts)
  // — the test pins them again here so a drift in either place fails.
  assert.equal(DEMO_PEM_PUBLIC_HEADER, "-----BEGIN PUBLIC KEY-----");
  assert.equal(DEMO_PEM_PRIVATE_HEADER, "-----BEGIN PRIVATE KEY-----");
  assert.equal(pemPublicHeader, DEMO_PEM_PUBLIC_HEADER);
  assert.equal(pemPrivateHeader, DEMO_PEM_PRIVATE_HEADER);

  // The round-trip request is the same fixed request, signed under
  // the imported private key with the PEM segment's own nonce.
  assert.equal(pemSigned.body, DEMO_BODY);
  assert.ok(
    pemSigned.headers["signature-input"].includes(`keyid="${DEMO_KEY_ID}"`),
  );
  assert.ok(
    pemSigned.headers["signature-input"].includes(
      `nonce="${DEMO_PEM_NONCE}"`,
    ),
  );
  assert.notEqual(DEMO_PEM_NONCE, DEMO_NONCE);

  // Verification with the imported public key passes.
  assert.equal(pemVerification.ok, true);
  assert.equal(pemVerification.keyId, DEMO_KEY_ID);
  assert.equal(pemVerification.alg, "ed25519");
});

test("demo lines contain the PEM segment (headers printed, round-trip verifies)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    /PEM key round-trip: the main ed25519 key pair exported as PEM, imported back, and the imported keys sign and verify a fresh request/,
  );
  assert.ok(out.includes("PEM public key header: -----BEGIN PUBLIC KEY-----"));
  assert.ok(
    out.includes("PEM private key header: -----BEGIN PRIVATE KEY-----"),
  );
  assert.match(
    out,
    new RegExp(
      `PEM round-trip verification: OK \\(label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519"\\)`,
    ),
  );
  // The PEM block sits after the signature-params segment, and the
  // throwing-verification segment follows it (the PEM verification
  // line is no longer the demo's last line).
  const throwIdx = lines.findIndex((l) =>
    l.startsWith("Throwing verification:"),
  );
  assert.ok(throwIdx !== -1);
  assert.equal(
    lines[throwIdx - 2],
    `PEM round-trip verification: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519")`,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("PEM key round-trip:"),
  );
  const serializeIdx = lines.findIndex((l) =>
    l.startsWith("Serialize escaped:"),
  );
  assert.ok(serializeIdx !== -1 && headerIdx !== -1 && serializeIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 3), [
    "PEM public key header: -----BEGIN PUBLIC KEY-----",
    "PEM private key header: -----BEGIN PRIVATE KEY-----",
  ]);
});

test("demo throwing-verification segment returns the identity on success and throws a VerifyError with the pinned code on tamper", async () => {
  const { throwVerification, throwTamperedError, throwTamperedIsVerifyError } =
    await runDemo();

  // The hand-pinned tamper code is the same BODY_DIGEST_MISMATCH the
  // returning verifyRequest reports for the main line's one-byte
  // tamper — pinned again here so a drift in either place fails.
  assert.equal(DEMO_THROW_TAMPERED_CODE, "BODY_DIGEST_MISMATCH");

  // Success returns the verified identity directly, no result object.
  // Since #557 it also carries the wire timestamps (the main request
  // sends `created` but no `expires`); since #566 it also carries the
  // wire covered-component list, in signature-input order.
  assert.deepEqual(throwVerification, {
    label: "sig1",
    keyId: DEMO_KEY_ID,
    alg: "ed25519",
    nonce: DEMO_NONCE,
    tag: undefined,
    created: DEMO_CREATED,
    expires: undefined,
    coveredComponents: [...DEMO_COVERED_COMPONENTS],
  });

  // The tampered-body call threw, the caught error passes the
  // isVerifyError guard (as recorded by the demo), and it carries
  // the pinned code plus the same identity fields.
  assert.equal(throwTamperedIsVerifyError, true);
  assert.equal(throwTamperedError.name, "VerifyError");
  assert.equal(throwTamperedError.code, DEMO_THROW_TAMPERED_CODE);
  assert.equal(throwTamperedError.message, "body does not match content-digest");
  assert.equal(throwTamperedError.label, "sig1");
  assert.equal(throwTamperedError.keyId, DEMO_KEY_ID);
  assert.equal(throwTamperedError.alg, "ed25519");
  assert.equal(throwTamperedError.nonce, DEMO_NONCE);
  assert.equal(throwTamperedError.created, DEMO_CREATED);
  assert.equal(throwTamperedError.expires, undefined);
});

test("demo lines contain the throwing-verification segment (identity returned, VerifyError thrown, followed by the nonce-generation segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    /Throwing verification: verifyRequestOrThrow returns the verified identity on success and throws a VerifyError carrying a stable code on failure/,
  );
  assert.ok(
    out.includes(
      `verifyRequestOrThrow on the main request: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519", nonce="${DEMO_NONCE}")`,
    ),
  );
  assert.ok(
    out.includes(
      "verifyRequestOrThrow on the tampered-body request: FAILED (threw VerifyError, code BODY_DIGEST_MISMATCH: body does not match content-digest)",
    ),
  );
  // The throwing-verification block sits after the PEM segment, and
  // the nonce-generation segment follows it (the tamper line is no
  // longer the demo's last line).
  const nonceIdx = lines.findIndex((l) => l.startsWith("Nonce generation:"));
  assert.ok(nonceIdx !== -1);
  assert.equal(
    lines[nonceIdx - 2],
    "verifyRequestOrThrow on the tampered-body request: FAILED (threw VerifyError, code BODY_DIGEST_MISMATCH: body does not match content-digest)",
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Throwing verification:"),
  );
  const pemIdx = lines.findIndex((l) => l.startsWith("PEM key round-trip:"));
  assert.ok(pemIdx !== -1 && headerIdx !== -1 && pemIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 3), [
    `verifyRequestOrThrow on the main request: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519", nonce="${DEMO_NONCE}")`,
    "verifyRequestOrThrow on the tampered-body request: FAILED (threw VerifyError, code BODY_DIGEST_MISMATCH: body does not match content-digest)",
  ]);
});

test("demo nonce-generation segment draws pinned-shape base64url nonces and the short one round-trips through sign and verify", async () => {
  const {
    generatedNonce,
    generatedLongNonce,
    generatedNonceSigned,
    generatedNonceVerification,
  } = await runDemo();

  // Expectations are the literals hand-pinned in DEMO_GENERATED_*:
  // the default draw is 16 bytes -> 22 base64url chars, the explicit
  // draw is 32 bytes -> 43 chars — the same shapes pinned
  // independently in test/generateNonce.test.ts and src/keys.ts.
  // The test pins them again here so a drift in either place fails.
  assert.equal(DEMO_GENERATED_NONCE_BYTES, 16);
  assert.equal(DEMO_GENERATED_NONCE_LENGTH, 22);
  assert.equal(DEMO_GENERATED_LONG_NONCE_BYTES, 32);
  assert.equal(DEMO_GENERATED_LONG_NONCE_LENGTH, 43);

  // Shape only: the values are CSPRNG draws, never pinned — charset,
  // character length and decoded byte length are what must hold.
  const BASE64URL = /^[A-Za-z0-9_-]+$/;
  assert.match(generatedNonce, BASE64URL);
  assert.equal(generatedNonce.length, DEMO_GENERATED_NONCE_LENGTH);
  assert.equal(
    Buffer.from(generatedNonce, "base64url").length,
    DEMO_GENERATED_NONCE_BYTES,
  );
  assert.match(generatedLongNonce, BASE64URL);
  assert.equal(generatedLongNonce.length, DEMO_GENERATED_LONG_NONCE_LENGTH);
  assert.equal(
    Buffer.from(generatedLongNonce, "base64url").length,
    DEMO_GENERATED_LONG_NONCE_BYTES,
  );
  assert.notEqual(generatedNonce, generatedLongNonce);

  // The short nonce is the one signed into the segment's request,
  // and the verifier parses exactly that nonce back out.
  assert.ok(
    generatedNonceSigned.headers["signature-input"].includes(
      `nonce="${generatedNonce}"`,
    ),
  );
  assert.equal(generatedNonceSigned.body, DEMO_BODY);
  assert.equal(generatedNonceVerification.ok, true);
  assert.equal(generatedNonceVerification.nonce, generatedNonce);
  assert.equal(generatedNonceVerification.keyId, DEMO_KEY_ID);
  assert.equal(generatedNonceVerification.alg, "ed25519");
});

test("demo lines contain the nonce-generation segment (shapes printed, generated nonce verifies)", async () => {
  const { lines, generatedNonce, generatedLongNonce } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    /Nonce generation: generateNonce draws a fresh nonce from the CSPRNG and base64url-encodes it — the standard entry point for replay-protection nonces, instead of hand-writing a nonce string/,
  );
  assert.ok(
    out.includes(
      `generateNonce(): "${generatedNonce}" (22 chars, base64url, decodes to 16 bytes)`,
    ),
  );
  assert.ok(
    out.includes(
      `generateNonce(32): "${generatedLongNonce}" (43 chars, base64url, decodes to 32 bytes)`,
    ),
  );
  // The nonce-generation segment sits after the throwing segment,
  // and the JWK import segment follows it (the nonce line is no
  // longer the demo's last line).
  const nonceLineIdx = lines.findIndex(
    (l) => l === `Verification with the generated nonce: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519", nonce="${generatedNonce}")`,
  );
  assert.ok(nonceLineIdx !== -1);
  assert.ok(
    lines.findIndex((l) => l.startsWith("JWK public-key import:")) >
      nonceLineIdx,
  );
  const headerIdx = lines.findIndex((l) => l.startsWith("Nonce generation:"));
  const throwIdx = lines.findIndex((l) =>
    l.startsWith("Throwing verification:"),
  );
  assert.ok(throwIdx !== -1 && headerIdx !== -1 && throwIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 4), [
    `generateNonce(): "${generatedNonce}" (22 chars, base64url, decodes to 16 bytes)`,
    `generateNonce(32): "${generatedLongNonce}" (43 chars, base64url, decodes to 32 bytes)`,
    `Verification with the generated nonce: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519", nonce="${generatedNonce}")`,
  ]);
});

test("demo JWK import segment verifies the main request with the imported key and rejects a tampered x", async () => {
  const { exportedJwk, jwkImportedVerification, jwkTamperedVerification } =
    await runDemo();

  // Expectations are the RFC 8037 ed25519 JWK shape hand-pinned in
  // DEMO_JWK_TAMPERED_CODE and test/jwk.test.ts: kty OKP, crv
  // Ed25519, a 43-character base64url x (32 bytes), and no private
  // material — the test pins them again here so a drift in either
  // place fails. The key value itself is fresh per run, never pinned.
  assert.equal(DEMO_JWK_TAMPERED_CODE, "SIGNATURE_MISMATCH");
  assert.equal(exportedJwk.kty, "OKP");
  assert.equal(exportedJwk.crv, "Ed25519");
  assert.match(exportedJwk.x, /^[A-Za-z0-9_-]{43}$/);
  assert.ok(!("d" in exportedJwk), "public JWK must not carry private material");
  assert.deepEqual(Object.keys(exportedJwk).sort(), ["crv", "kty", "x"]);

  // The key imported back from the wire JWK verifies the main
  // signed request, with the main line's identity.
  assert.equal(jwkImportedVerification.ok, true);
  assert.equal(jwkImportedVerification.keyId, DEMO_KEY_ID);
  assert.equal(jwkImportedVerification.alg, "ed25519");
  assert.equal(jwkImportedVerification.nonce, DEMO_NONCE);

  // The tampered copy (first x character flipped) imports as a
  // different well-formed key, so verification against it fails
  // with the pinned code — the wrong key does not verify.
  assert.equal(jwkTamperedVerification.ok, false);
  assert.equal(jwkTamperedVerification.code, DEMO_JWK_TAMPERED_CODE);
});

test("demo lines contain the JWK import segment (imported key verifies, tampered x rejected, followed by the key-resolver memoization segment)", async () => {
  const { lines, exportedJwk } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    /JWK public-key import: exportPublicKeyJwk ships the main ed25519 public key as a JWK, a JSON wire round-trip carries it, and importPublicKeyJwk reads it back/,
  );
  assert.ok(
    out.includes(
      `Exported JWK: kty="OKP", crv="Ed25519", x is ${exportedJwk.x.length} base64url chars (the key itself is fresh per run; only its shape is printed)`,
    ),
  );
  // The JWK import block sits after the nonce-generation segment
  // and is followed by the key-resolver memoization segment.
  const memoIdx = lines.findIndex((l) =>
    l.startsWith("Key-resolver memoization:"),
  );
  const headerIdx = lines.findIndex((l) => l.startsWith("JWK public-key import:"));
  assert.ok(headerIdx !== -1 && memoIdx !== -1 && headerIdx < memoIdx);
  const nonceIdx = lines.findIndex((l) => l.startsWith("Nonce generation:"));
  assert.ok(nonceIdx !== -1 && headerIdx !== -1 && nonceIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "JWK public-key import: exportPublicKeyJwk ships the main ed25519 public key as a JWK, a JSON wire round-trip carries it, and importPublicKeyJwk reads it back — the gateway side of JWK key distribution",
    `Exported JWK: kty="OKP", crv="Ed25519", x is 43 base64url chars (the key itself is fresh per run; only its shape is printed)`,
    `Verification with the imported JWK key: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519")`,
    "Verification with a tampered JWK (first x character flipped): FAILED (code SIGNATURE_MISMATCH: signature mismatch)",
  ]);
});

test("demo signature-labels segment enumerates the dual-signed request's labels in wire order", async () => {
  const { dualSigned, signatureLabels } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_SIGNATURE_LABELS: the main signature carries the library
  // default label `sig1` and the gateway appends `gateway` second —
  // the same two-label wire-order shape the bench pins as
  // PARSER_EXPECTED_LABELS and the addSignature tests pin for
  // their own dual-signed requests.
  assert.deepEqual(DEMO_SIGNATURE_LABELS, ["sig1", "gateway"]);
  assert.equal(DEMO_SIGNATURE_LABELS[1], DEMO_GATEWAY_LABEL);
  assert.deepEqual(signatureLabels, [...DEMO_SIGNATURE_LABELS]);
  assert.ok(dualSigned.headers["signature-input"].startsWith("sig1="));
  assert.ok(dualSigned.headers["signature-input"].includes(", gateway="));
});

test("demo lines contain the signature-labels segment (right after dual verification, before content-type tampering)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.ok(
    out.includes(
      "Signature labels: listSignatureLabels enumerates the labels in the dual-signed request's Signature-Input in wire order — enumerate first, then verify each label",
    ),
  );
  assert.ok(
    out.includes("Signature labels in the dual-signed request: sig1, gateway (2 labels)"),
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Signature labels: listSignatureLabels"),
  );
  const dualIdx = lines.findIndex((l) =>
    l.startsWith("Dual verification gateway:"),
  );
  const tamperIdx = lines.findIndex((l) =>
    l.startsWith("Tampered content-type:"),
  );
  assert.ok(dualIdx !== -1 && headerIdx !== -1 && tamperIdx !== -1);
  assert.ok(dualIdx < headerIdx && headerIdx < tamperIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 2), [
    "Signature labels: listSignatureLabels enumerates the labels in the dual-signed request's Signature-Input in wire order — enumerate first, then verify each label",
    "Signature labels in the dual-signed request: sig1, gateway (2 labels)",
  ]);
});

test("compiled demo script exits 0 and prints success plus tamper rejection", () => {
  const out = execFileSync("node", [path.join(repoRoot, "dist", "src", "demo.js")], {
    encoding: "utf8",
  });

  assert.match(out, /RFC 9421 signing demo \(ed25519\)/);
  assert.match(out, /Signature-Input: sig1=/);
  assert.match(out, /Signature: sig1=:/);
  assert.match(out, /Verification: OK /);
  assert.match(
    out,
    /Verification after tampering: FAILED \(code BODY_DIGEST_MISMATCH:/,
  );
  assert.match(out, /Signature base \(RFC 9421 §2\.5\): the exact string signed/);
  assert.match(out, /"@method": POST\n"@authority": api\.example\.com\n"@path": \/v1\/payments/);
  assert.match(out, /Each base line above is one covered component in order/);
  assert.match(out, /Dual Signature-Input: sig1=.*gateway=/);
  assert.match(out, /Dual verification gateway: OK /);
  assert.match(
    out,
    /After content-type tampering gateway: FAILED \(code SIGNATURE_MISMATCH:/,
  );
  assert.match(out, /Per-label header length limits: maxSignatureInputLengthByLabel \/ maxSignatureLengthByLabel give each label its own limit/);
  assert.match(
    out,
    /Per-label input limit sig1: FAILED \(code SIGNATURE_INPUT_TOO_LARGE: signature-input header is 245 bytes, over the maxSignatureInputLength=50 byte limit\)/,
  );
  assert.match(out, /Per-label input limit gateway: OK /);
  assert.match(
    out,
    /Per-label signature limit gateway: FAILED \(code SIGNATURE_TOO_LARGE: signature header is 151 bytes, over the maxSignatureLength=100 byte limit\)/,
  );
  assert.match(out, /Per-label signature limit sig1: OK /);
  assert.match(out, /Per-label limits at the boundary \(sig1: 245 bytes, gateway: 151 bytes/);
  assert.match(out, /Per-label limit boundary sig1: OK /);
  assert.match(out, /Per-label limit boundary gateway: OK /);
  assert.match(
    out,
    /Replay check, second presentation of the same request: FAILED \(code NONCE_REPLAY:/,
  );
  assert.match(out, /sha-256 Content-Digest: sha-256=:/);
  assert.match(out, /sha-256 verification: OK /);
  assert.match(
    out,
    /sha-256 verification after tampering: FAILED \(code BODY_DIGEST_MISMATCH:/,
  );
  assert.match(out, /Content-Digest algorithm identification: contentDigestAlgOf reads the algorithm off an existing Content-Digest header/);
  assert.match(out, /contentDigestAlgOf on the main line's Content-Digest: sha-512/);
  assert.match(out, /contentDigestAlgOf on the sha-256 peer line's Content-Digest: sha-256/);
  assert.match(out, /contentDigestAlgOf on the unrecognized value "sha-1=:abc=:": undefined/);
  assert.match(out, /Inbound normalization: mock Node IncomingMessage normalized with fromNodeRequest/);
  assert.match(out, /Inbound verification: OK /);
  assert.match(
    out,
    /Inbound verification with wrong scheme "http": FAILED \(code SIGNATURE_MISMATCH:/,
  );
  assert.match(out, /JWKS key resolution: JwksKeyStore restored offline/);
  assert.match(
    out,
    /JWKS verification for unknown keyid "demo-unknown-key-1": FAILED \(code KEY_RESOLUTION_FAILED:/,
  );
  assert.match(out, /JWK thumbprint: RFC 7638 thumbprint of the demo ed25519 public JWK is "[A-Za-z0-9_-]{43}"/);
  assert.match(out, /Thumbprint-as-keyid verification: OK /);
  assert.match(out, /Structured-field canonicalization \(;sf\):/);
  assert.match(out, /Canonicalize dictionary-decimal: limit=1500, remaining=1\.5 -> limit=1500, remaining=1\.500/);
  assert.match(out, /Canonicalize item-leading-zero-integer: 007 -> 7/);
  assert.match(out, /Explicit-type canonicalization \(;sf\):/);
  assert.match(out, /Explicit type for "a=1, b=2" as dictionary: a=1, b=2/);
  assert.match(out, /Explicit type for "a=1, b=2" as list: FAILED \(not a valid List Structured Field value: expected "," between list members \(at offset 1\)\)/);
  assert.match(out, /Explicit type for "a=1, b=2" as item: FAILED \(not a valid Item Structured Field value: trailing characters after item\)/);
  assert.match(out, /Explicit type for "007" as dictionary: FAILED \(not a valid Dictionary Structured Field value: expected a key \(lowercase letter or "\*"\) \(at offset 0\)\)/);
  assert.match(out, /Explicit type for "007" as list: 7/);
  assert.match(out, /Explicit type for an empty value: FAILED \(empty value is not a valid Structured Field\)/);
  assert.match(out, /Dictionary-member extraction \(;key\):/);
  assert.match(out, /Extract member a: 1/);
  assert.match(out, /Extract member b: 2;x=1;y=2/);
  assert.match(out, /Extract member n: 1\.500/);
  assert.match(out, /Extract member sig: :aGVsbG8=:;x=\?0/);
  assert.match(out, /Extract member c: \(a b c\)/);
  assert.match(out, /Extract member d: \?1/);
  assert.match(out, /Extract member zzz: FAILED \(dictionary member "zzz" is not present in the field value\)/);
  assert.match(out, /Signature-params serialization: the covered-component inner list/);
  assert.match(out, /Serialize empty: \(\);created=1618884473;keyid="test-key-rsa-pss";nonce="b3k2pp5k7z-50gnwp\.yemd"/);
  assert.match(out, /Serialize golden: \("@method" "@authority" "@path" "content-digest"\);created=1700000000;keyid="k1";alg="hmac-sha256"/);
  assert.match(out, /Serialize full: \("@method" "@authority" "@path" "content-digest"\);created=1700000000;expires=1700000300;keyid="demo-key-1";alg="ed25519";nonce="demo-nonce-001";tag="payment-webhook-v1"/);
  assert.match(out, /Serialize escaped: \("@method"\);created=1700000000;keyid="k";alg="ed25519";nonce=/);
  assert.match(out, /PEM key round-trip: the main ed25519 key pair exported as PEM, imported back/);
  assert.match(out, /PEM public key header: -----BEGIN PUBLIC KEY-----/);
  assert.match(out, /PEM private key header: -----BEGIN PRIVATE KEY-----/);
  assert.match(out, /PEM round-trip verification: OK /);
  assert.match(out, /Throwing verification: verifyRequestOrThrow returns the verified identity on success/);
  assert.match(out, /verifyRequestOrThrow on the main request: OK \(label sig1, keyid="demo-key-1", alg="ed25519", nonce="demo-nonce-001"\)/);
  assert.match(out, /verifyRequestOrThrow on the tampered-body request: FAILED \(threw VerifyError, code BODY_DIGEST_MISMATCH: body does not match content-digest\)/);
  assert.match(out, /Nonce generation: generateNonce draws a fresh nonce from the CSPRNG and base64url-encodes it/);
  assert.match(out, /generateNonce\(\): "[A-Za-z0-9_-]{22}" \(22 chars, base64url, decodes to 16 bytes\)/);
  assert.match(out, /generateNonce\(32\): "[A-Za-z0-9_-]{43}" \(43 chars, base64url, decodes to 32 bytes\)/);
  assert.match(out, /Verification with the generated nonce: OK \(label sig1, keyid="demo-key-1", alg="ed25519", nonce="[A-Za-z0-9_-]{22}"\)/);
  assert.match(out, /JWK public-key import: exportPublicKeyJwk ships the main ed25519 public key as a JWK/);
  assert.match(out, /Exported JWK: kty="OKP", crv="Ed25519", x is 43 base64url chars/);
  assert.match(out, /Verification with the imported JWK key: OK \(label sig1, keyid="demo-key-1", alg="ed25519"\)/);
  assert.match(out, /Verification with a tampered JWK \(first x character flipped\): FAILED \(code SIGNATURE_MISMATCH:/);
  assert.match(out, /Key-resolver memoization: memoizeKeyResolver caches each keyid's resolved key/);
  assert.match(out, /Memoized verification, first verification of keyid "demo-key-1": OK \(label sig1, keyid="demo-key-1", alg="ed25519"\)/);
  assert.match(out, /Underlying resolver calls after verifying keyid "demo-key-1" twice: 1 \(the second verification was served from the cache\)/);
  assert.match(out, /Memoized verification for keyid "demo-key-2": OK \(label sig1, keyid="demo-key-2", alg="ed25519"\)/);
  assert.match(out, /Underlying resolver calls after verifying keyid "demo-key-2": 2 \(a new keyid misses the cache and resolves once\)/);
  assert.match(out, /HMAC secret-length guard: assertHmacSecretLength enforces the per-algorithm secret floor/);
  assert.match(out, /assertHmacSecretLength for hmac-sha256 with a 32-byte secret: OK \(meets the 32-byte floor\)/);
  assert.match(out, /assertHmacSecretLength for hmac-sha512 with a 64-byte secret: OK \(meets the 64-byte floor\)/);
  assert.match(out, /assertHmacSecretLength for hmac-sha256 with a 31-byte secret: FAILED \(assertHmacSecretLength: hmac-sha256 secret must be at least 32 bytes/);
  assert.match(out, /assertHmacSecretLength for hmac-sha512 with a 63-byte secret: FAILED \(assertHmacSecretLength: hmac-sha512 secret must be at least 64 bytes/);
  assert.match(out, /RSA modulus-length guard: assertRsaModulusLength enforces the RSA modulus floor/);
  assert.match(out, /assertRsaModulusLength for rsa-2048 public key \(2048 bits\): OK \(meets the 2048-bit floor\)/);
  assert.match(out, /assertRsaModulusLength for rsa-1024 public key \(1024 bits\): FAILED \(assertRsaModulusLength demo: RSA modulus must be at least 2048 bits, got 1024 bits\)/);
  assert.match(out, /assertRsaModulusLength for ed25519 public key: FAILED \(assertRsaModulusLength demo: expected an RSA key, got an asymmetric ed25519 key\)/);
});

test("demo key-resolver memoization segment resolves each keyid once (repeat is a cache hit, second keyid advances the count)", async () => {
  const {
    memoizedFirstVerification,
    memoizedRepeatVerification,
    memoizedSecondKeyVerification,
    memoizedResolverCallsAfterRepeat,
    memoizedResolverCallsAfterSecondKey,
  } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_MEMOIZED_CALLS_AFTER_REPEAT /
  // DEMO_MEMOIZED_CALLS_AFTER_SECOND_KEY and cross-checked
  // against test/memoizeKeyResolver.test.ts, whose counting
  // store pins the same shape: three verifies of one keyid cost
  // one underlying call, and distinct keyids cache independently.
  // The test pins the literals again here so a drift in either
  // place fails.
  assert.equal(DEMO_MEMOIZED_SECOND_KEY_ID, "demo-key-2");
  assert.equal(DEMO_MEMOIZED_NONCE, "demo-nonce-memoized-001");
  assert.equal(DEMO_MEMOIZED_TTL_SEC, 300);
  assert.equal(DEMO_MEMOIZED_CALLS_AFTER_REPEAT, 1);
  assert.equal(DEMO_MEMOIZED_CALLS_AFTER_SECOND_KEY, 2);

  assert.equal(memoizedFirstVerification.ok, true);
  assert.equal(memoizedFirstVerification.keyId, DEMO_KEY_ID);
  assert.equal(memoizedFirstVerification.alg, "ed25519");
  assert.equal(memoizedRepeatVerification.ok, true);
  assert.equal(memoizedRepeatVerification.keyId, DEMO_KEY_ID);
  assert.equal(memoizedResolverCallsAfterRepeat, 1);

  assert.equal(memoizedSecondKeyVerification.ok, true);
  assert.equal(memoizedSecondKeyVerification.keyId, DEMO_MEMOIZED_SECOND_KEY_ID);
  assert.equal(memoizedSecondKeyVerification.alg, "ed25519");
  assert.equal(memoizedSecondKeyVerification.nonce, DEMO_MEMOIZED_NONCE);
  assert.equal(memoizedResolverCallsAfterSecondKey, 2);

  // Deterministic double run: the counts are pinned constants,
  // not values read off a wall clock or a random keystore.
  const again = await runDemo();
  assert.equal(again.memoizedResolverCallsAfterRepeat, 1);
  assert.equal(again.memoizedResolverCallsAfterSecondKey, 2);
});

test("demo lines contain the key-resolver memoization segment (counts printed, followed by the HMAC guard segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    /Key-resolver memoization: memoizeKeyResolver caches each keyid's resolved key for a TTL/,
  );
  // The memoization segment sits after the JWK import segment
  // and is followed by the HMAC secret-length guard segment.
  const guardIdx = lines.findIndex((l) =>
    l.startsWith("HMAC secret-length guard:"),
  );
  const memoLineIdx = lines.findIndex((l) =>
    l.startsWith(
      `Underlying resolver calls after verifying keyid "${DEMO_MEMOIZED_SECOND_KEY_ID}"`,
    ),
  );
  assert.ok(memoLineIdx !== -1 && guardIdx !== -1 && memoLineIdx < guardIdx);
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Key-resolver memoization:"),
  );
  const jwkIdx = lines.findIndex((l) => l.startsWith("JWK public-key import:"));
  assert.ok(jwkIdx !== -1 && headerIdx !== -1 && jwkIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), [
    "Key-resolver memoization: memoizeKeyResolver caches each keyid's resolved key for a TTL, so a gateway verifying at high rate pays the keystore lookup once per keyid instead of once per request",
    `Memoized verification, first verification of keyid "${DEMO_KEY_ID}": OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519")`,
    `Underlying resolver calls after verifying keyid "${DEMO_KEY_ID}" twice: 1 (the second verification was served from the cache)`,
    `Memoized verification for keyid "${DEMO_MEMOIZED_SECOND_KEY_ID}": OK (label sig1, keyid="${DEMO_MEMOIZED_SECOND_KEY_ID}", alg="ed25519")`,
    `Underlying resolver calls after verifying keyid "${DEMO_MEMOIZED_SECOND_KEY_ID}": 2 (a new keyid misses the cache and resolves once)`,
  ]);
});

test("demo HMAC secret-length guard segment accepts floor lengths and rejects one byte below (per algorithm)", async () => {
  const { hmacGuardAccepted, hmacGuardRejections } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_HMAC_GUARD_ACCEPTED / DEMO_HMAC_GUARD_REJECTED /
  // DEMO_HMAC_GUARD_ERRORS and cross-checked against
  // src/keys.ts (MIN_HMAC_SECRET_BYTES 32 /
  // MIN_HMAC_SHA512_SECRET_BYTES 64) and the keyLength /
  // hmacSha512 suites. The test pins the literals again here
  // so a drift in either place fails.
  assert.deepEqual(DEMO_HMAC_GUARD_ACCEPTED, [
    { alg: "hmac-sha256", bytes: 32 },
    { alg: "hmac-sha512", bytes: 64 },
  ]);
  assert.deepEqual(DEMO_HMAC_GUARD_REJECTED, [
    { alg: "hmac-sha256", bytes: 31 },
    { alg: "hmac-sha512", bytes: 63 },
  ]);
  assert.deepEqual(DEMO_HMAC_GUARD_ERRORS, [
    "assertHmacSecretLength: hmac-sha256 secret must be at least 32 bytes (RFC 2104: the key SHOULD be at least as long as the hash output; sha-256 → 32 bytes), got 31 bytes",
    "assertHmacSecretLength: hmac-sha512 secret must be at least 64 bytes (RFC 2104: the key SHOULD be at least as long as the hash output; sha-512 → 64 bytes), got 63 bytes",
  ]);
  assert.deepEqual(hmacGuardAccepted, [...DEMO_HMAC_GUARD_ACCEPTED]);
  assert.deepEqual(
    hmacGuardRejections,
    DEMO_HMAC_GUARD_REJECTED.map((r, i) => ({
      ...r,
      error: DEMO_HMAC_GUARD_ERRORS[i],
    })),
  );

  // Cross-check against the library guard called directly:
  // the same lengths pass / throw with the same messages.
  for (const entry of DEMO_HMAC_GUARD_ACCEPTED) {
    assert.doesNotThrow(() =>
      assertHmacSecretLength(
        createSecretKey(Buffer.alloc(entry.bytes, 0xab)),
        entry.alg,
      ),
    );
  }
  DEMO_HMAC_GUARD_REJECTED.forEach((entry, i) => {
    assert.throws(
      () =>
        assertHmacSecretLength(
          createSecretKey(Buffer.alloc(entry.bytes, 0xab)),
          entry.alg,
        ),
      (e: unknown) =>
        e instanceof Error && e.message === DEMO_HMAC_GUARD_ERRORS[i],
    );
  });
});

test("demo lines contain the HMAC secret-length guard segment (accepted and rejected lines, followed by the RSA guard segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    /HMAC secret-length guard: assertHmacSecretLength enforces the per-algorithm secret floor/,
  );
  // The guard block sits after the memoization segment and is
  // followed by the RSA modulus-length guard segment.
  const rsaIdx = lines.findIndex((l) =>
    l.startsWith("RSA modulus-length guard:"),
  );
  assert.ok(rsaIdx !== -1 && rsaIdx > lines.findIndex((l) => l.startsWith("HMAC secret-length guard:")));
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("HMAC secret-length guard:"),
  );
  const memoIdx = lines.findIndex((l) =>
    l.startsWith("Key-resolver memoization:"),
  );
  assert.ok(memoIdx !== -1 && headerIdx !== -1 && memoIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), [
    "HMAC secret-length guard: assertHmacSecretLength enforces the per-algorithm secret floor before any MAC runs — hmac-sha256 secrets at least 32 bytes, hmac-sha512 secrets at least 64 bytes (RFC 2104: the key SHOULD be at least as long as the hash output)",
    "assertHmacSecretLength for hmac-sha256 with a 32-byte secret: OK (meets the 32-byte floor)",
    "assertHmacSecretLength for hmac-sha512 with a 64-byte secret: OK (meets the 64-byte floor)",
    `assertHmacSecretLength for hmac-sha256 with a 31-byte secret: FAILED (${DEMO_HMAC_GUARD_ERRORS[0]})`,
    `assertHmacSecretLength for hmac-sha512 with a 63-byte secret: FAILED (${DEMO_HMAC_GUARD_ERRORS[1]})`,
  ]);

  // Deterministic double run: the guard segment's lines are
  // pinned constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("HMAC secret-length guard:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 5),
    lines.slice(headerIdx, headerIdx + 5),
  );
});

test("demo RSA modulus-length guard segment accepts the floor key and rejects weak and non-RSA keys", async () => {
  const { rsaGuardAccepted, rsaGuardRejections } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_RSA_GUARD_ACCEPTED / DEMO_RSA_GUARD_REJECTED /
  // DEMO_RSA_GUARD_ERRORS and cross-checked against
  // src/keys.ts (MIN_RSA_MODULUS_BITS 2048) and the bench
  // corpus / rsaV15 suite. The test pins the literals again
  // here so a drift in either place fails.
  assert.equal(DEMO_RSA_GUARD_CONTEXT, "assertRsaModulusLength demo");
  assert.deepEqual(DEMO_RSA_GUARD_ACCEPTED, [
    { label: "rsa-2048 public", bits: 2048 },
  ]);
  assert.deepEqual(DEMO_RSA_GUARD_REJECTED, [
    { label: "rsa-1024 public", bits: 1024 },
    { label: "ed25519 public", bits: null },
  ]);
  assert.deepEqual(DEMO_RSA_GUARD_ERRORS, [
    "assertRsaModulusLength demo: RSA modulus must be at least 2048 bits, got 1024 bits",
    "assertRsaModulusLength demo: expected an RSA key, got an asymmetric ed25519 key",
  ]);
  assert.deepEqual(rsaGuardAccepted, [...DEMO_RSA_GUARD_ACCEPTED]);
  assert.deepEqual(
    rsaGuardRejections,
    DEMO_RSA_GUARD_REJECTED.map((r, i) => ({
      ...r,
      error: DEMO_RSA_GUARD_ERRORS[i],
    })),
  );

  // Cross-check against the library guard called directly:
  // the same key shapes pass / throw with the same messages.
  assert.doesNotThrow(() =>
    assertRsaModulusLength(
      generateRsaPssKeyPair().publicKey,
      DEMO_RSA_GUARD_CONTEXT,
    ),
  );
  assert.throws(
    () =>
      assertRsaModulusLength(
        generateKeyPairSync("rsa", { modulusLength: 1024 }).publicKey,
        DEMO_RSA_GUARD_CONTEXT,
      ),
    (e: unknown) =>
      e instanceof Error && e.message === DEMO_RSA_GUARD_ERRORS[0],
  );
  assert.throws(
    () =>
      assertRsaModulusLength(
        generateEd25519KeyPair().publicKey,
        DEMO_RSA_GUARD_CONTEXT,
      ),
    (e: unknown) =>
      e instanceof Error && e.message === DEMO_RSA_GUARD_ERRORS[1],
  );
});

test("demo lines contain the RSA modulus-length guard segment (accepted and rejected lines, followed by the ECDSA P-256 segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    /RSA modulus-length guard: assertRsaModulusLength enforces the RSA modulus floor/,
  );
  // The RSA guard block sits after the HMAC segment and is
  // followed by the ECDSA P-256 signing segment.
  const p256Idx = lines.findIndex((l) =>
    l.startsWith("ECDSA P-256 signing:"),
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("RSA modulus-length guard:"),
  );
  assert.ok(p256Idx !== -1 && headerIdx !== -1 && headerIdx < p256Idx);
  const hmacIdx = lines.findIndex((l) =>
    l.startsWith("HMAC secret-length guard:"),
  );
  assert.ok(hmacIdx !== -1 && headerIdx !== -1 && hmacIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "RSA modulus-length guard: assertRsaModulusLength enforces the RSA modulus floor before any RSA operation runs — RSA keys at least 2048 bits, and non-RSA keys are rejected as a caller configuration error",
    "assertRsaModulusLength for rsa-2048 public key (2048 bits): OK (meets the 2048-bit floor)",
    `assertRsaModulusLength for rsa-1024 public key (1024 bits): FAILED (${DEMO_RSA_GUARD_ERRORS[0]})`,
    `assertRsaModulusLength for ed25519 public key: FAILED (${DEMO_RSA_GUARD_ERRORS[1]})`,
  ]);

  // Deterministic double run: the guard segment's lines are
  // pinned constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("RSA modulus-length guard:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo ECDSA P-256 segment signs the fixed request, verifies, and rejects the one-byte tamper", async () => {
  const { p256Signed, p256Verification, p256TamperedVerification } =
    await runDemo();

  // Expectations are the literals hand-pinned in DEMO_P256_*
  // and cross-checked against test/ecdsaP256.test.ts (its
  // round-trip case pins the same keyid/alg identity shape and
  // its tampered-body case pins the same rejection code).
  // The test pins the literals again here so a drift in
  // either place fails.
  assert.equal(DEMO_P256_KEY_ID, "demo-p256-key-1");
  assert.equal(DEMO_P256_NONCE, "demo-nonce-p256-001");
  assert.equal(DEMO_P256_LABEL, "sig1");
  assert.equal(DEMO_P256_ALG, "ecdsa-p256-sha256");
  assert.equal(DEMO_P256_TAMPERED_CODE, "BODY_DIGEST_MISMATCH");

  assert.equal(
    p256Signed.headers["signature-input"],
    `sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_P256_KEY_ID}";alg="${DEMO_P256_ALG}";nonce="${DEMO_P256_NONCE}"`,
  );
  assert.ok(p256Signed.headers["content-digest"].startsWith("sha-512=:"));
  // RFC 9421 §3.3.4 wire form: the signature is the raw
  // 64-octet r||s concatenation, never a DER value.
  const raw = Buffer.from(
    p256Signed.headers["signature"].slice("sig1=:".length, -1),
    "base64",
  );
  assert.equal(raw.length, 64);

  assert.equal(p256Verification.ok, true);
  assert.equal(p256Verification.label, DEMO_P256_LABEL);
  assert.equal(p256Verification.keyId, DEMO_P256_KEY_ID);
  assert.equal(p256Verification.alg, DEMO_P256_ALG);
  assert.equal(p256Verification.nonce, DEMO_P256_NONCE);

  assert.equal(p256TamperedVerification.ok, false);
  assert.equal(p256TamperedVerification.code, DEMO_P256_TAMPERED_CODE);

  // Cross-check against the library called directly: a fresh
  // P-256 pair signing the same fixed request shape verifies
  // with the same identity, and the same body tamper is
  // rejected with the same code.
  const { publicKey, privateKey } = generateP256KeyPair();
  const direct = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_P256_KEY_ID,
      alg: "ecdsa-p256-sha256",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_P256_NONCE,
    },
  );
  const directOk = verifyRequest(direct, {
    key: publicKey,
    now: DEMO_CREATED + 60,
  });
  assert.equal(directOk.ok, true);
  assert.equal(directOk.keyId, DEMO_P256_KEY_ID);
  assert.equal(directOk.alg, DEMO_P256_ALG);
  const directTampered = verifyRequest(
    { ...direct, body: DEMO_TAMPERED_BODY },
    { key: publicKey, now: DEMO_CREATED + 60 },
  );
  assert.equal(directTampered.ok, false);
  assert.equal(directTampered.code, DEMO_P256_TAMPERED_CODE);
});

test("demo lines contain the ECDSA P-256 signing segment (signature-input, verification and tamper rejection, followed by the Content-Digest guard segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /ECDSA P-256 signing: ecdsa-p256-sha256 signs/);
  // The P-256 block sits after the RSA guard segment and is
  // followed by the Content-Digest algorithm guard segment.
  const digestIdx = lines.findIndex((l) =>
    l.startsWith("Content-Digest algorithm guard:"),
  );
  assert.ok(digestIdx !== -1);
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("ECDSA P-256 signing:"),
  );
  const rsaIdx = lines.findIndex((l) =>
    l.startsWith("RSA modulus-length guard:"),
  );
  assert.ok(rsaIdx !== -1 && headerIdx !== -1 && rsaIdx < headerIdx);
  assert.ok(headerIdx < digestIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "ECDSA P-256 signing: ecdsa-p256-sha256 signs the same fixed payment request with a P-256 key — the NIST curve line the ed25519 main line and the hmac-sha256 gateway line never showed",
    `P-256 Signature-Input: sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_P256_KEY_ID}";alg="${DEMO_P256_ALG}";nonce="${DEMO_P256_NONCE}"`,
    `P-256 verification: OK (label ${DEMO_P256_LABEL}, keyid="${DEMO_P256_KEY_ID}", alg="${DEMO_P256_ALG}", nonce="${DEMO_P256_NONCE}")`,
    "P-256 verification after tampering: FAILED (code BODY_DIGEST_MISMATCH: body does not match content-digest)",
  ]);

  // Deterministic double run: the segment's printed lines
  // carry no key or signature bytes, so they are pinned
  // constants, identical between runs even though the
  // P-256 key pair itself is fresh.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("ECDSA P-256 signing:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo Content-Digest algorithm guard segment accepts the two emittable algorithms and rejects the fixed corpus", async () => {
  const { digestGuardAccepted, digestGuardRejections } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_DIGEST_GUARD_ACCEPTED / DEMO_DIGEST_GUARD_REJECTED /
  // DEMO_DIGEST_GUARD_ERRORS and cross-checked against
  // src/digest.ts and the bench corpus / contentDigestAlg
  // suite. The test pins the literals again here so a drift
  // in either place fails.
  assert.deepEqual(DEMO_DIGEST_GUARD_ACCEPTED, [
    { label: "sha-512", alg: "sha-512" },
    { label: "sha-256", alg: "sha-256" },
  ]);
  assert.deepEqual(DEMO_DIGEST_GUARD_REJECTED, [
    { label: "sha-1", alg: "sha-1" },
    { label: "md5", alg: "md5" },
    { label: "empty string", alg: "" },
    { label: "SHA-512 (uppercase)", alg: "SHA-512" },
    { label: "Sha-256 (mixed case)", alg: "Sha-256" },
    { label: "sha-512 with trailing space", alg: "sha-512 " },
    { label: "undefined", alg: undefined },
    { label: "null", alg: null },
  ]);
  assert.deepEqual(DEMO_DIGEST_GUARD_ERRORS, [
    'contentDigest: "alg" must be "sha-512" or "sha-256", got "sha-1"',
    'contentDigest: "alg" must be "sha-512" or "sha-256", got "md5"',
    'contentDigest: "alg" must be "sha-512" or "sha-256", got ""',
    'contentDigest: "alg" must be "sha-512" or "sha-256", got "SHA-512"',
    'contentDigest: "alg" must be "sha-512" or "sha-256", got "Sha-256"',
    'contentDigest: "alg" must be "sha-512" or "sha-256", got "sha-512 "',
    'contentDigest: "alg" must be "sha-512" or "sha-256", got undefined',
    'contentDigest: "alg" must be "sha-512" or "sha-256", got null',
  ]);
  assert.deepEqual(digestGuardAccepted, [...DEMO_DIGEST_GUARD_ACCEPTED]);
  assert.deepEqual(
    digestGuardRejections,
    DEMO_DIGEST_GUARD_REJECTED.map((r, i) => ({
      ...r,
      error: DEMO_DIGEST_GUARD_ERRORS[i],
    })),
  );

  // Cross-check against the library guard called directly:
  // the same values pass / throw with the same messages.
  for (const entry of DEMO_DIGEST_GUARD_ACCEPTED) {
    assert.doesNotThrow(() => assertContentDigestAlg(entry.alg));
  }
  DEMO_DIGEST_GUARD_REJECTED.forEach((entry, i) => {
    assert.throws(
      () => assertContentDigestAlg(entry.alg),
      (e: unknown) =>
        e instanceof Error && e.message === DEMO_DIGEST_GUARD_ERRORS[i],
    );
  });
});

test("demo lines contain the Content-Digest algorithm guard segment (accepted and rejected lines, followed by the ReplayCache snapshot segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(
    out,
    /Content-Digest algorithm guard: assertContentDigestAlg enforces the emittable digest set/,
  );
  // The digest guard block sits after the ECDSA P-256
  // signing segment and is followed by the ReplayCache
  // snapshot persistence segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Content-Digest algorithm guard:"),
  );
  const p256Idx = lines.findIndex((l) =>
    l.startsWith("ECDSA P-256 signing:"),
  );
  assert.ok(p256Idx !== -1 && headerIdx !== -1 && p256Idx < headerIdx);
  const snapshotIdx = lines.findIndex((l) =>
    l.startsWith("ReplayCache snapshot persistence:"),
  );
  assert.ok(snapshotIdx !== -1 && headerIdx < snapshotIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 11), [
    "Content-Digest algorithm guard: assertContentDigestAlg enforces the emittable digest set before any hashing runs — only \"sha-512\" and \"sha-256\" pass, every other value is rejected as a caller configuration error",
    "assertContentDigestAlg for sha-512: OK (emittable digest algorithm)",
    "assertContentDigestAlg for sha-256: OK (emittable digest algorithm)",
    `assertContentDigestAlg for sha-1: FAILED (${DEMO_DIGEST_GUARD_ERRORS[0]})`,
    `assertContentDigestAlg for md5: FAILED (${DEMO_DIGEST_GUARD_ERRORS[1]})`,
    `assertContentDigestAlg for empty string: FAILED (${DEMO_DIGEST_GUARD_ERRORS[2]})`,
    `assertContentDigestAlg for SHA-512 (uppercase): FAILED (${DEMO_DIGEST_GUARD_ERRORS[3]})`,
    `assertContentDigestAlg for Sha-256 (mixed case): FAILED (${DEMO_DIGEST_GUARD_ERRORS[4]})`,
    `assertContentDigestAlg for sha-512 with trailing space: FAILED (${DEMO_DIGEST_GUARD_ERRORS[5]})`,
    `assertContentDigestAlg for undefined: FAILED (${DEMO_DIGEST_GUARD_ERRORS[6]})`,
    `assertContentDigestAlg for null: FAILED (${DEMO_DIGEST_GUARD_ERRORS[7]})`,
  ]);
  // Deterministic double run: the guard segment's lines are
  // pinned constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Content-Digest algorithm guard:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 11),
    lines.slice(headerIdx, headerIdx + 11),
  );
});

test("demo ReplayCache snapshot segment exports the seen nonce and the restored cache still rejects it", async () => {
  const {
    replaySnapshotSigned,
    replaySnapshotFirstVerification,
    replaySnapshotExport,
    replaySnapshotReplayVerification,
    replaySnapshotFreshVerification,
    replaySnapshotRestoredSize,
    replaySnapshotOriginalSize,
  } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_REPLAY_SNAPSHOT_* and cross-checked against
  // test/replaySnapshot.test.ts (snapshot round-trip shape
  // and the end-to-end NONCE_REPLAY code). The test pins
  // the literals again here so a drift in either place fails.
  assert.equal(DEMO_REPLAY_SNAPSHOT_NONCE, "demo-nonce-replay-snapshot-001");
  assert.equal(
    DEMO_REPLAY_SNAPSHOT_FRESH_NONCE,
    "demo-nonce-replay-snapshot-002",
  );
  assert.deepEqual(DEMO_REPLAY_SNAPSHOT_ENTRIES, [
    [DEMO_KEY_ID, DEMO_REPLAY_SNAPSHOT_NONCE, DEMO_CREATED + 60],
  ]);
  assert.equal(DEMO_REPLAY_SNAPSHOT_CODE, "NONCE_REPLAY");
  assert.equal(DEMO_REPLAY_SNAPSHOT_RESTORED_SIZE, 2);
  assert.equal(DEMO_REPLAY_SNAPSHOT_ORIGINAL_SIZE, 1);

  assert.ok(
    replaySnapshotSigned.headers["signature-input"].includes(
      `nonce="${DEMO_REPLAY_SNAPSHOT_NONCE}"`,
    ),
  );
  assert.equal(replaySnapshotFirstVerification.ok, true);
  assert.equal(
    replaySnapshotFirstVerification.nonce,
    DEMO_REPLAY_SNAPSHOT_NONCE,
  );

  // The exported snapshot is exactly the pinned v2 shape:
  // one entry, the segment nonce at the fixed verify instant,
  // scoped by the demo keyid (backlog #1412).
  assert.deepEqual(replaySnapshotExport, {
    v: 2,
    entries: [...DEMO_REPLAY_SNAPSHOT_ENTRIES],
  });

  // After the "restart" the same request is a replay, while
  // a fresh nonce still verifies against the restored cache.
  assert.equal(replaySnapshotReplayVerification.ok, false);
  assert.equal(
    replaySnapshotReplayVerification.code,
    DEMO_REPLAY_SNAPSHOT_CODE,
  );
  assert.equal(replaySnapshotFreshVerification.ok, true);
  assert.equal(
    replaySnapshotFreshVerification.nonce,
    DEMO_REPLAY_SNAPSHOT_FRESH_NONCE,
  );

  // The fresh record landed only in the restored cache:
  // restored holds both nonces, the original still holds
  // only the exported one.
  assert.equal(replaySnapshotRestoredSize, DEMO_REPLAY_SNAPSHOT_RESTORED_SIZE);
  assert.equal(replaySnapshotOriginalSize, DEMO_REPLAY_SNAPSHOT_ORIGINAL_SIZE);

  // Cross-check against the library called directly: a cache
  // restored from the demo's exported snapshot (through the
  // JSON persistence path) rejects the exported nonce and
  // records a fresh one — the replaySnapshot suite's shape.
  const restored = ReplayCache.restore(
    JSON.parse(JSON.stringify(replaySnapshotExport)),
    {
      maxEntries: DEMO_REPLAY_CACHE_MAX_ENTRIES,
      ttlSec: DEMO_REPLAY_CACHE_TTL_SEC,
      now: () => DEMO_CREATED + 60,
    },
  );
  assert.equal(
    restored.check(DEMO_REPLAY_SNAPSHOT_NONCE, undefined, DEMO_KEY_ID),
    true,
  );
  assert.equal(
    restored.check(DEMO_REPLAY_SNAPSHOT_FRESH_NONCE, undefined, DEMO_KEY_ID),
    false,
  );
});

test("demo lines contain the ReplayCache snapshot segment (export, restored replay rejection and detached original, followed by the ECDSA P-384 segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /ReplayCache snapshot persistence: exportSnapshot carries/);
  // The snapshot block sits after the Content-Digest
  // algorithm guard segment and is followed by the ECDSA
  // P-384 signing segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("ReplayCache snapshot persistence:"),
  );
  const digestIdx = lines.findIndex((l) =>
    l.startsWith("Content-Digest algorithm guard:"),
  );
  assert.ok(digestIdx !== -1 && headerIdx !== -1 && digestIdx < headerIdx);
  const p384Idx = lines.findIndex((l) =>
    l.startsWith("ECDSA P-384 signing:"),
  );
  assert.ok(p384Idx !== -1 && headerIdx < p384Idx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 6), [
    "ReplayCache snapshot persistence: exportSnapshot carries the seen nonces across a restart — ReplayCache.restore rebuilds the cache at startup, so a nonce seen before the restart is still a replay after it",
    `Replay snapshot, first verification of nonce "${DEMO_REPLAY_SNAPSHOT_NONCE}": OK (recorded in the segment's ReplayCache)`,
    `Exported ReplayCache snapshot: 1 entry in a v2 snapshot (nonce "${DEMO_REPLAY_SNAPSHOT_NONCE}", first seen at ${DEMO_CREATED + 60})`,
    `Replay snapshot, same request against the restored cache: FAILED (code NONCE_REPLAY: nonce replay detected: "${DEMO_REPLAY_SNAPSHOT_NONCE}" was already seen)`,
    `Replay snapshot, new request with nonce "${DEMO_REPLAY_SNAPSHOT_FRESH_NONCE}" against the restored cache: OK (a fresh nonce is not a replay — recorded only in the restored cache)`,
    `Original ReplayCache after the restored cache recorded the fresh nonce: 1 entry (restored cache: 2 entries — the restore is detached, the original is unaffected)`,
  ]);
  // Deterministic double run: the segment's printed lines
  // carry no key or signature bytes, so they are pinned
  // constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("ReplayCache snapshot persistence:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 6),
    lines.slice(headerIdx, headerIdx + 6),
  );
});

test("demo ECDSA P-384 segment signs the fixed request, verifies, and rejects the one-byte tamper", async () => {
  const { p384Signed, p384Verification, p384TamperedVerification } =
    await runDemo();

  // Expectations are the literals hand-pinned in DEMO_P384_*
  // and cross-checked against test/ecdsaP384.test.ts (its
  // round-trip case pins the same keyid/alg identity shape and
  // its tampered-body case pins the same rejection code).
  // The test pins the literals again here so a drift in
  // either place fails.
  assert.equal(DEMO_P384_KEY_ID, "demo-p384-key-1");
  assert.equal(DEMO_P384_NONCE, "demo-nonce-p384-001");
  assert.equal(DEMO_P384_LABEL, "sig1");
  assert.equal(DEMO_P384_ALG, "ecdsa-p384-sha384");
  assert.equal(DEMO_P384_TAMPERED_CODE, "BODY_DIGEST_MISMATCH");

  assert.equal(
    p384Signed.headers["signature-input"],
    `sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_P384_KEY_ID}";alg="${DEMO_P384_ALG}";nonce="${DEMO_P384_NONCE}"`,
  );
  assert.ok(p384Signed.headers["content-digest"].startsWith("sha-512=:"));
  // RFC 9421 §3.3.5 wire form: the signature is the raw
  // 96-octet r||s concatenation (48 octets per limb), never
  // a DER value and never the 64-octet P-256 width.
  const raw = Buffer.from(
    p384Signed.headers["signature"].slice("sig1=:".length, -1),
    "base64",
  );
  assert.equal(raw.length, 96);

  assert.equal(p384Verification.ok, true);
  assert.equal(p384Verification.label, DEMO_P384_LABEL);
  assert.equal(p384Verification.keyId, DEMO_P384_KEY_ID);
  assert.equal(p384Verification.alg, DEMO_P384_ALG);
  assert.equal(p384Verification.nonce, DEMO_P384_NONCE);

  assert.equal(p384TamperedVerification.ok, false);
  assert.equal(p384TamperedVerification.code, DEMO_P384_TAMPERED_CODE);

  // Cross-check against the library called directly: a fresh
  // P-384 pair signing the same fixed request shape verifies
  // with the same identity, and the same body tamper is
  // rejected with the same code.
  const { publicKey, privateKey } = generateP384KeyPair();
  const direct = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_P384_KEY_ID,
      alg: "ecdsa-p384-sha384",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_P384_NONCE,
    },
  );
  const directOk = verifyRequest(direct, {
    key: publicKey,
    now: DEMO_CREATED + 60,
  });
  assert.equal(directOk.ok, true);
  assert.equal(directOk.keyId, DEMO_P384_KEY_ID);
  assert.equal(directOk.alg, DEMO_P384_ALG);
  const directTampered = verifyRequest(
    { ...direct, body: DEMO_TAMPERED_BODY },
    { key: publicKey, now: DEMO_CREATED + 60 },
  );
  assert.equal(directTampered.ok, false);
  assert.equal(directTampered.code, DEMO_P384_TAMPERED_CODE);
});

test("demo lines contain the ECDSA P-384 signing segment (signature-input, verification and tamper rejection, followed by the Signature-Input parsing segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /ECDSA P-384 signing: ecdsa-p384-sha384 signs/);
  // The P-384 block sits after the ReplayCache snapshot
  // persistence segment and is followed by the
  // Signature-Input parsing segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("ECDSA P-384 signing:"),
  );
  const snapshotIdx = lines.findIndex((l) =>
    l.startsWith("ReplayCache snapshot persistence:"),
  );
  assert.ok(snapshotIdx !== -1 && headerIdx !== -1 && snapshotIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "ECDSA P-384 signing: ecdsa-p384-sha384 signs the same fixed payment request with a P-384 key — the wider NIST curve whose 96-byte raw signature the P-256 segment's 64-byte form never showed",
    `P-384 Signature-Input: sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_P384_KEY_ID}";alg="${DEMO_P384_ALG}";nonce="${DEMO_P384_NONCE}"`,
    `P-384 verification: OK (label ${DEMO_P384_LABEL}, keyid="${DEMO_P384_KEY_ID}", alg="${DEMO_P384_ALG}", nonce="${DEMO_P384_NONCE}")`,
    "P-384 verification after tampering: FAILED (code BODY_DIGEST_MISMATCH: body does not match content-digest)",
  ]);
  const parseIdx = lines.findIndex((l) =>
    l.startsWith("Signature-Input parsing:"),
  );
  assert.ok(parseIdx !== -1 && headerIdx < parseIdx);

  // Deterministic double run: the segment's printed lines
  // carry no key or signature bytes, so they are pinned
  // constants, identical between runs even though the
  // P-384 key pair itself is fresh.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("ECDSA P-384 signing:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo Signature-Input parsing segment parses the main signature and rejects the truncated copy", async () => {
  const { signed, signatureInputRaw, parsedSignatureInput, parseTamperedError } =
    await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_PARSE_* and cross-checked against the bench parser
  // fixture (its merchant member pins the same parameter
  // shape) and src/components.ts (which builds the pinned
  // tamper message). The test pins the literals again here
  // so a drift in either place fails.
  assert.equal(DEMO_PARSE_LABEL, "sig1");
  assert.equal(DEMO_PARSE_KEY_ID, "demo-key-1");
  assert.equal(DEMO_PARSE_ALG, "ed25519");
  assert.equal(DEMO_PARSE_CREATED, 1700000000);
  assert.equal(DEMO_PARSE_CREATED, DEMO_CREATED);
  assert.equal(DEMO_PARSE_NONCE, "demo-nonce-001");
  assert.equal(DEMO_PARSE_PREVIEW_CHARS, 72);
  assert.equal(
    DEMO_PARSE_RAW_INPUT,
    'sig1=("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="demo-key-1";alg="ed25519";nonce="demo-nonce-001"',
  );
  assert.equal(DEMO_PARSE_RAW_INPUT.length, 129);
  assert.equal(
    DEMO_PARSE_RAW_PREVIEW,
    DEMO_PARSE_RAW_INPUT.slice(0, DEMO_PARSE_PREVIEW_CHARS),
  );
  assert.equal(
    DEMO_PARSE_TAMPERED_ERROR,
    "malformed Signature-Input: unterminated inner list",
  );

  // The raw read-back is the main signed request's own
  // header, byte for byte.
  assert.equal(signatureInputRaw, DEMO_PARSE_RAW_INPUT);
  assert.equal(signatureInputRaw, signed.headers["signature-input"]);

  assert.equal(parsedSignatureInput.label, DEMO_PARSE_LABEL);
  assert.deepEqual(
    parsedSignatureInput.componentIds,
    DEMO_COVERED_COMPONENTS,
  );
  assert.equal(parsedSignatureInput.params.created, DEMO_PARSE_CREATED);
  assert.equal(parsedSignatureInput.params.keyid, DEMO_PARSE_KEY_ID);
  assert.equal(parsedSignatureInput.params.alg, DEMO_PARSE_ALG);
  assert.equal(parsedSignatureInput.params.nonce, DEMO_PARSE_NONCE);
  assert.equal(parsedSignatureInput.params.expires, undefined);

  assert.equal(parseTamperedError, DEMO_PARSE_TAMPERED_ERROR);

  // Cross-check against the library called directly: the
  // same raw read and parse over the demo's signed request
  // give the same shape, and the same truncated copy throws
  // the same pinned message.
  const directRaw = getHeaderRaw(signed.headers, "signature-input");
  assert.equal(directRaw, DEMO_PARSE_RAW_INPUT);
  const direct = parseSignatureInput(directRaw as string, DEMO_PARSE_LABEL);
  assert.deepEqual(direct, parsedSignatureInput);
  const directTampered = (directRaw as string).slice(
    0,
    (directRaw as string).indexOf(")"),
  );
  assert.throws(
    () => parseSignatureInput(directTampered, DEMO_PARSE_LABEL),
    (e: unknown) =>
      e instanceof Error && e.message === DEMO_PARSE_TAMPERED_ERROR,
  );
});

test("demo lines contain the Signature-Input parsing segment (raw preview, parsed fields and tamper rejection, followed by the ECDSA P-521 segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Signature-Input parsing: parseSignatureInput exposes/);
  // The parsing block sits after the ECDSA P-384 signing
  // segment and is followed by the ECDSA P-521 signing
  // segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Signature-Input parsing:"),
  );
  const p384Idx = lines.findIndex((l) =>
    l.startsWith("ECDSA P-384 signing:"),
  );
  assert.ok(p384Idx !== -1 && headerIdx !== -1 && p384Idx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), [
    "Signature-Input parsing: parseSignatureInput exposes the parse layer a receiver debugs first — the raw header value, then the label, parameters and covered components the verifier rebuilds from it",
    `Raw Signature-Input (first ${DEMO_PARSE_PREVIEW_CHARS} of ${DEMO_PARSE_RAW_INPUT.length} chars): ${DEMO_PARSE_RAW_PREVIEW}…`,
    `Parsed ${DEMO_PARSE_LABEL}: keyid="${DEMO_PARSE_KEY_ID}", alg="${DEMO_PARSE_ALG}", created=${DEMO_PARSE_CREATED}, nonce="${DEMO_PARSE_NONCE}"`,
    `Parsed covered components: ${DEMO_COVERED_COMPONENTS.map((c) => `"${c}"`).join(" ")}`,
    `Tampered Signature-Input (closing parenthesis removed): FAILED (${DEMO_PARSE_TAMPERED_ERROR})`,
  ]);
  const p521Idx = lines.findIndex((l) =>
    l.startsWith("ECDSA P-521 signing:"),
  );
  assert.ok(headerIdx !== -1 && p521Idx !== -1 && headerIdx < p521Idx);

  // Deterministic double run: the segment's printed lines
  // carry no key or signature bytes, so they are pinned
  // constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Signature-Input parsing:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 5),
    lines.slice(headerIdx, headerIdx + 5),
  );
});

test("demo ECDSA P-521 segment signs the fixed request, verifies, and rejects the one-byte tamper", async () => {
  const { p521Signed, p521Verification, p521TamperedVerification } =
    await runDemo();

  // Expectations are the literals hand-pinned in DEMO_P521_*
  // and cross-checked against test/ecdsaP521.test.ts (its
  // round-trip case pins the same keyid/alg identity shape and
  // its tampered-body case pins the same rejection code).
  // The test pins the literals again here so a drift in
  // either place fails.
  assert.equal(DEMO_P521_KEY_ID, "demo-p521-key-1");
  assert.equal(DEMO_P521_NONCE, "demo-nonce-p521-001");
  assert.equal(DEMO_P521_LABEL, "sig1");
  assert.equal(DEMO_P521_ALG, "ecdsa-p521-sha512");
  assert.equal(DEMO_P521_TAMPERED_CODE, "BODY_DIGEST_MISMATCH");

  assert.equal(
    p521Signed.headers["signature-input"],
    `sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_P521_KEY_ID}";alg="${DEMO_P521_ALG}";nonce="${DEMO_P521_NONCE}"`,
  );
  assert.ok(p521Signed.headers["content-digest"].startsWith("sha-512=:"));
  // RFC 9421 §3.3.6 wire form: the signature is the raw
  // 132-octet r||s concatenation (66 octets per limb), never
  // a DER value and never the 96-octet P-384 width.
  const raw = Buffer.from(
    p521Signed.headers["signature"].slice("sig1=:".length, -1),
    "base64",
  );
  assert.equal(raw.length, 132);

  assert.equal(p521Verification.ok, true);
  assert.equal(p521Verification.label, DEMO_P521_LABEL);
  assert.equal(p521Verification.keyId, DEMO_P521_KEY_ID);
  assert.equal(p521Verification.alg, DEMO_P521_ALG);
  assert.equal(p521Verification.nonce, DEMO_P521_NONCE);

  assert.equal(p521TamperedVerification.ok, false);
  assert.equal(p521TamperedVerification.code, DEMO_P521_TAMPERED_CODE);

  // Cross-check against the library called directly: a fresh
  // P-521 pair signing the same fixed request shape verifies
  // with the same identity, and the same body tamper is
  // rejected with the same code.
  const { publicKey, privateKey } = generateP521KeyPair();
  const direct = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_P521_KEY_ID,
      alg: "ecdsa-p521-sha512",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_P521_NONCE,
    },
  );
  const directOk = verifyRequest(direct, {
    key: publicKey,
    now: DEMO_CREATED + 60,
  });
  assert.equal(directOk.ok, true);
  assert.equal(directOk.keyId, DEMO_P521_KEY_ID);
  assert.equal(directOk.alg, DEMO_P521_ALG);
  const directTampered = verifyRequest(
    { ...direct, body: DEMO_TAMPERED_BODY },
    { key: publicKey, now: DEMO_CREATED + 60 },
  );
  assert.equal(directTampered.ok, false);
  assert.equal(directTampered.code, DEMO_P521_TAMPERED_CODE);
});

test("demo lines contain the ECDSA P-521 signing segment (signature-input, verification and tamper rejection, followed by the component-resolution segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /ECDSA P-521 signing: ecdsa-p521-sha512 signs/);
  // The P-521 block sits after the Signature-Input parsing
  // segment and is followed by the component-resolution
  // segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("ECDSA P-521 signing:"),
  );
  const parseIdx = lines.findIndex((l) =>
    l.startsWith("Signature-Input parsing:"),
  );
  assert.ok(parseIdx !== -1 && headerIdx !== -1 && parseIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "ECDSA P-521 signing: ecdsa-p521-sha512 signs the same fixed payment request with a P-521 key — the widest NIST curve, whose 132-byte raw signature completes the ladder the P-256 segment's 64-byte and the P-384 segment's 96-byte forms began",
    `P-521 Signature-Input: sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_P521_KEY_ID}";alg="${DEMO_P521_ALG}";nonce="${DEMO_P521_NONCE}"`,
    `P-521 verification: OK (label ${DEMO_P521_LABEL}, keyid="${DEMO_P521_KEY_ID}", alg="${DEMO_P521_ALG}", nonce="${DEMO_P521_NONCE}")`,
    "P-521 verification after tampering: FAILED (code BODY_DIGEST_MISMATCH: body does not match content-digest)",
  ]);
  const resolveIdx = lines.findIndex((l) =>
    l.startsWith("Component resolution:"),
  );
  assert.ok(headerIdx !== -1 && resolveIdx !== -1 && headerIdx < resolveIdx);

  // Deterministic double run: the segment's printed lines
  // carry no key or signature bytes, so they are pinned
  // constants, identical between runs even though the
  // P-521 key pair itself is fresh.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("ECDSA P-521 signing:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo component-resolution segment resolves each covered component and rejects the illegal component", async () => {
  const { resolvedComponents, resolveIllegalComponentError, signed } =
    await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_RESOLVE_* and cross-checked against the
  // signature-base lines the demo prints for the same
  // request and the component suites' own pins (the
  // `;zz` rejection shape is the one
  // test/reqComponent.test.ts pins on the sign side). The
  // test pins the literals again here so a drift in either
  // place fails.
  assert.deepEqual(DEMO_RESOLVE_COMPONENTS, [
    { component: "@method", expected: "POST" },
    { component: "@authority", expected: "api.example.com" },
    { component: "@path", expected: "/v1/payments" },
    {
      component: "content-digest",
      expected:
        "sha-512=:4HIUuHJ8vINiO2AATKEX/LXYfOo9YkjeZ6IyUzYyAPzc5smC+Bn0HzWXfHusb5AvA1kU6qBMf4sGMhFm6OGI0w==:",
    },
  ]);
  assert.equal(DEMO_RESOLVE_ILLEGAL_COMPONENT, "content-digest;zz");
  assert.equal(
    DEMO_RESOLVE_ILLEGAL_ERROR,
    'unsupported component parameter ";zz" on component "content-digest": only ";req", ";bs", ";sf", ";key", ";tr" and ";name" are supported',
  );

  // The segment resolves exactly the main signature's
  // covered components, in covered order.
  assert.deepEqual(
    resolvedComponents.map((r) => r.component),
    [...DEMO_COVERED_COMPONENTS],
  );
  assert.deepEqual(
    resolvedComponents,
    DEMO_RESOLVE_COMPONENTS.map(({ component, expected }) => ({
      component,
      value: expected,
    })),
  );
  assert.equal(resolveIllegalComponentError, DEMO_RESOLVE_ILLEGAL_ERROR);

  // Cross-check against the library called directly: the
  // resolver over a freshly signed copy of the same fixed
  // request returns the same values, and the illegal
  // component throws the same message.
  const { privateKey } = generateEd25519KeyPair();
  const direct = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_KEY_ID,
      alg: "ed25519",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_NONCE,
    },
  );
  const params = {
    created: DEMO_CREATED,
    keyid: DEMO_KEY_ID,
    alg: "ed25519",
    nonce: DEMO_NONCE,
  };
  for (const { component, expected } of DEMO_RESOLVE_COMPONENTS) {
    assert.equal(resolveComponent(component, direct, params), expected);
  }
  assert.throws(
    () => resolveComponent(DEMO_RESOLVE_ILLEGAL_COMPONENT, direct, params),
    (e: unknown) =>
      e instanceof Error && e.message === DEMO_RESOLVE_ILLEGAL_ERROR,
  );
  // The demo's own signed request resolves identically.
  for (const { component, expected } of DEMO_RESOLVE_COMPONENTS) {
    assert.equal(resolveComponent(component, signed, params), expected);
  }
});

test("demo lines contain the component-resolution segment (per-component values and illegal-component rejection, followed by the multi-value header combination segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Component resolution: resolveComponent turns/);
  // The resolution block sits after the ECDSA P-521 signing
  // segment and is followed by the multi-value header
  // combination segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Component resolution:"),
  );
  const p521Idx = lines.findIndex((l) =>
    l.startsWith("ECDSA P-521 signing:"),
  );
  assert.ok(p521Idx !== -1 && headerIdx !== -1 && p521Idx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 6), [
    "Component resolution: resolveComponent turns each covered component into the exact value its signature-base line carries — derived components from the request target, header fields from the normalized field value",
    ...DEMO_RESOLVE_COMPONENTS.map(
      ({ component, expected }) => `Resolve "${component}": ${expected}`,
    ),
    `Resolve "${DEMO_RESOLVE_ILLEGAL_COMPONENT}": FAILED (${DEMO_RESOLVE_ILLEGAL_ERROR})`,
  ]);
  // The multi-value header combination segment follows
  // the resolution segment.
  const joinIdx = lines.findIndex((l) =>
    l.startsWith("Multi-value header combination:"),
  );
  assert.ok(headerIdx !== -1 && joinIdx !== -1 && headerIdx < joinIdx);

  // Deterministic double run: the segment's printed lines
  // are pinned constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Component resolution:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 6),
    lines.slice(headerIdx, headerIdx + 6),
  );
});

test("demo multi-value header combination segment joins the repeated field and rejects the wrong join", async () => {
  const {
    joinedHeaderValue,
    joinSigned,
    joinVerification,
    joinWrongVerification,
  } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_JOIN_* and cross-checked against the multi-value
  // suite's own pins (the padded fixture shape and the
  // SIGNATURE_MISMATCH code for a genuinely different
  // value in test/multiValueHeaderWhitespace.test.ts). The
  // test pins the literals again here so a drift in either
  // place fails.
  assert.equal(DEMO_JOIN_HEADER, "x-foo");
  assert.deepEqual(DEMO_JOIN_VALUES, ["  alpha ", " beta  "]);
  assert.equal(DEMO_JOIN_EXPECTED, "alpha, beta");
  assert.equal(DEMO_JOIN_WRONG_VALUE, "alpha,beta");
  assert.equal(DEMO_JOIN_NONCE, "demo-nonce-join-001");
  assert.equal(DEMO_JOIN_LABEL, "sig1");
  assert.deepEqual(DEMO_JOIN_COVERED_COMPONENTS, [
    "@method",
    "@authority",
    "@path",
    "x-foo",
  ]);
  assert.equal(DEMO_JOIN_WRONG_CODE, "SIGNATURE_MISMATCH");

  // The combination is exact, character for character, and
  // the signer emits it as the field's wire value.
  assert.equal(joinedHeaderValue, DEMO_JOIN_EXPECTED);
  assert.equal(
    joinSigned.headers[DEMO_JOIN_HEADER],
    DEMO_JOIN_EXPECTED,
  );
  assert.equal(joinVerification.ok, true);
  assert.equal(joinVerification.label, DEMO_JOIN_LABEL);
  assert.equal(joinVerification.keyId, DEMO_KEY_ID);
  assert.equal(joinVerification.alg, "ed25519");
  assert.equal(joinVerification.nonce, DEMO_JOIN_NONCE);
  assert.equal(joinWrongVerification.ok, false);
  assert.equal(joinWrongVerification.code, DEMO_JOIN_WRONG_CODE);

  // Cross-check against the library called directly: the
  // helper combines the same values, a freshly signed copy
  // of the same fixed request verifies, and the wrongly
  // joined copy is rejected with the same code.
  assert.equal(joinHeaderValues(DEMO_JOIN_VALUES), DEMO_JOIN_EXPECTED);
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const direct = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: {
        "content-type": "application/json",
        [DEMO_JOIN_HEADER]: [...DEMO_JOIN_VALUES],
      },
    },
    {
      keyId: DEMO_KEY_ID,
      alg: "ed25519",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_JOIN_NONCE,
      coveredComponents: DEMO_JOIN_COVERED_COMPONENTS,
    },
  );
  assert.equal(direct.headers[DEMO_JOIN_HEADER], DEMO_JOIN_EXPECTED);
  assert.equal(
    verifyRequest(direct, { key: publicKey, now: DEMO_CREATED + 60 })
      .ok,
    true,
  );
  const wrong = verifyRequest(
    {
      ...direct,
      headers: {
        ...direct.headers,
        [DEMO_JOIN_HEADER]: DEMO_JOIN_WRONG_VALUE,
      },
    },
    { key: publicKey, now: DEMO_CREATED + 60 },
  );
  assert.equal(wrong.ok, false);
  assert.equal(wrong.code, DEMO_JOIN_WRONG_CODE);
});

test("demo lines contain the multi-value header combination segment (joined value, verification and wrong-join rejection, followed by the Signature field parsing segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Multi-value header combination: joinHeaderValues combines/);
  // The combination block sits after the
  // component-resolution segment and is followed by the
  // Signature field parsing segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Multi-value header combination:"),
  );
  const resolveIdx = lines.findIndex((l) =>
    l.startsWith("Component resolution:"),
  );
  assert.ok(
    resolveIdx !== -1 && headerIdx !== -1 && resolveIdx < headerIdx,
  );
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "Multi-value header combination: joinHeaderValues combines a repeated field's values into the single value its signature-base line carries — each element trimmed, the elements joined with \", \" (RFC 9421 §2.5), so signer, verifier and adapters can never disagree on the bytes",
    `Join "${DEMO_JOIN_HEADER}" values ${JSON.stringify(DEMO_JOIN_VALUES)}: ${DEMO_JOIN_EXPECTED}`,
    `Multi-value verification: OK (label ${DEMO_JOIN_LABEL}, keyid="${DEMO_KEY_ID}", alg="ed25519", nonce="${DEMO_JOIN_NONCE}")`,
    `Multi-value verification with the wrong join "${DEMO_JOIN_WRONG_VALUE}" (space after the comma dropped): FAILED (code SIGNATURE_MISMATCH: signature mismatch)`,
  ]);
  // The Signature field parsing segment follows the
  // combination segment.
  const sigFieldIdx = lines.findIndex((l) =>
    l.startsWith("Signature field parsing:"),
  );
  assert.ok(headerIdx !== -1 && sigFieldIdx !== -1 && headerIdx < sigFieldIdx);

  // Deterministic double run: the segment's printed lines
  // carry no key or signature bytes, so they are pinned
  // constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Multi-value header combination:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo Signature field parsing segment extracts the signer's bytes and rejects the unknown label", async () => {
  const {
    signed,
    signatureFieldBytes,
    signatureFieldHexPrefix,
    signatureFieldUnknownError,
  } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_SIGFIELD_* and cross-checked against
  // src/components.ts (which builds the pinned
  // not-present message) and the ed25519 signature length
  // the golden and round-trip suites pin (64 bytes,
  // RFC 9421 §3.3.2). The test pins the literals again
  // here so a drift in either place fails.
  assert.equal(DEMO_SIGFIELD_LABEL, "sig1");
  assert.equal(DEMO_SIGFIELD_BYTES, 64);
  assert.equal(DEMO_SIGFIELD_PREFIX_BYTES, 8);
  assert.equal(DEMO_SIGFIELD_UNKNOWN_LABEL, "sig-unknown");
  assert.equal(
    DEMO_SIGFIELD_UNKNOWN_ERROR,
    'signature "sig-unknown" not present in Signature field',
  );

  // The extracted bytes are, byte for byte, the bytes the
  // signer emitted: decoded independently here from the
  // main signed request's own Signature header member,
  // without the parser under test.
  const wire = signed.headers["signature"];
  assert.match(wire, /^sig1=:[A-Za-z0-9+/=]+:$/);
  const emitted = Buffer.from(wire.slice("sig1=:".length, -1), "base64");
  assert.equal(emitted.length, DEMO_SIGFIELD_BYTES);
  assert.ok(Buffer.isBuffer(signatureFieldBytes));
  assert.equal(signatureFieldBytes.length, DEMO_SIGFIELD_BYTES);
  assert.ok(signatureFieldBytes.equals(emitted));

  // The printed prefix is exactly the first
  // DEMO_SIGFIELD_PREFIX_BYTES bytes in hex — and only a
  // prefix: it never carries the full signature.
  assert.equal(
    signatureFieldHexPrefix,
    emitted.subarray(0, DEMO_SIGFIELD_PREFIX_BYTES).toString("hex"),
  );
  assert.equal(
    signatureFieldHexPrefix.length,
    DEMO_SIGFIELD_PREFIX_BYTES * 2,
  );
  assert.match(signatureFieldHexPrefix, /^[0-9a-f]+$/);

  assert.equal(signatureFieldUnknownError, DEMO_SIGFIELD_UNKNOWN_ERROR);

  // Cross-check against the library called directly: the
  // same parse over the demo's signed request gives the
  // same bytes, and the unknown label throws the same
  // pinned message.
  const direct = parseSignatureField(wire, DEMO_SIGFIELD_LABEL);
  assert.ok(direct.equals(signatureFieldBytes));
  assert.throws(
    () => parseSignatureField(wire, DEMO_SIGFIELD_UNKNOWN_LABEL),
    (e: unknown) =>
      e instanceof Error && e.message === DEMO_SIGFIELD_UNKNOWN_ERROR,
  );
});

test("demo lines contain the Signature field parsing segment (byte length and hex prefix, unknown-label rejection, followed by the EC JWK segment)", async () => {
  const { lines, signatureFieldBytes, signatureFieldHexPrefix } =
    await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Signature field parsing: parseSignatureField extracts/);
  // The parsing block sits after the multi-value header
  // combination segment and is followed by the EC JWK
  // key distribution segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Signature field parsing:"),
  );
  const joinIdx = lines.findIndex((l) =>
    l.startsWith("Multi-value header combination:"),
  );
  assert.ok(joinIdx !== -1 && headerIdx !== -1 && joinIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 3), [
    "Signature field parsing: parseSignatureField extracts the raw signature bytes for one label from the Signature field — the bytes a verifier feeds to the cryptographic check, decoded from their base64 byte-string wrapper",
    `Parsed Signature for label "${DEMO_SIGFIELD_LABEL}": ${DEMO_SIGFIELD_BYTES} bytes, hex prefix ${signatureFieldHexPrefix}… (only the prefix is printed — never the full signature)`,
    `Parsed Signature for unknown label "${DEMO_SIGFIELD_UNKNOWN_LABEL}": FAILED (${DEMO_SIGFIELD_UNKNOWN_ERROR})`,
  ]);
  // The EC JWK segment follows the parsing segment, and
  // no printed line carries the full signature in hex.
  const ecJwkIdx = lines.findIndex((l) =>
    l.startsWith("EC JWK key distribution:"),
  );
  assert.ok(headerIdx !== -1 && ecJwkIdx !== -1 && headerIdx < ecJwkIdx);
  assert.ok(!out.includes(signatureFieldBytes.toString("hex")));

  // Double run: the header and rejection lines are pinned
  // constants, and the prefix line keeps its pinned shape
  // — the prefix itself differs between runs because the
  // main key pair is fresh, so only its shape is pinned.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Signature field parsing:"),
  );
  assert.equal(again.lines[againIdx], lines[headerIdx]);
  assert.equal(again.lines[againIdx + 2], lines[headerIdx + 2]);
  assert.match(
    again.lines[againIdx + 1],
    new RegExp(
      `^Parsed Signature for label "${DEMO_SIGFIELD_LABEL}": ${DEMO_SIGFIELD_BYTES} bytes, hex prefix [0-9a-f]{${DEMO_SIGFIELD_PREFIX_BYTES * 2}}… \\(only the prefix is printed — never the full signature\\)$`,
    ),
  );
});

test("demo EC JWK segment exports each curve's JWK shape and verifies through the imported keys", async () => {
  const { ecJwkExports, ecJwkSigned, ecJwkVerifications, ecJwkMismatchError } =
    await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_EC_JWK_* and cross-checked against src/keys.ts
  // (which builds the pinned crv-mismatch message) and the
  // coordinate lengths the per-curve JWK suites pin
  // (32-byte -> 43 chars, 48-byte -> 64, 66-byte -> 88).
  // The test pins the literals again here so a drift in
  // either place fails.
  assert.deepEqual(
    DEMO_EC_JWK_CURVES.map((c) => [c.crv, c.alg, c.xLength, c.yLength]),
    [
      ["P-256", "ecdsa-p256-sha256", 43, 43],
      ["P-384", "ecdsa-p384-sha384", 64, 64],
      ["P-521", "ecdsa-p521-sha512", 88, 88],
    ],
  );
  assert.equal(DEMO_EC_JWK_LABEL, "sig1");
  assert.equal(
    DEMO_EC_JWK_MISMATCH_ERROR,
    'importPublicKeyJwkP384: invalid JWK: expected crv "P-384", got "P-256"',
  );

  assert.equal(ecJwkExports.length, 3);
  assert.equal(ecJwkSigned.length, 3);
  assert.equal(ecJwkVerifications.length, 3);
  const importers = [
    importPublicKeyJwkP256,
    importPublicKeyJwkP384,
    importPublicKeyJwkP521,
  ];
  const exporters = [
    exportPublicKeyJwkP256,
    exportPublicKeyJwkP384,
    exportPublicKeyJwkP521,
  ];
  const generators = [
    generateP256KeyPair,
    generateP384KeyPair,
    generateP521KeyPair,
  ];
  for (const [i, expected] of DEMO_EC_JWK_CURVES.entries()) {
    const jwk = ecJwkExports[i]!;
    assert.deepEqual(Object.keys(jwk).sort(), ["crv", "kty", "x", "y"]);
    assert.equal(jwk.kty, "EC");
    assert.equal(jwk.crv, expected.crv);
    assert.equal(jwk.x.length, expected.xLength);
    assert.equal(jwk.y.length, expected.yLength);
    assert.match(jwk.x, /^[A-Za-z0-9_-]+$/);
    assert.match(jwk.y, /^[A-Za-z0-9_-]+$/);
    assert.ok(!("d" in jwk), "public JWK must not carry private material");

    const v = ecJwkVerifications[i]!;
    assert.equal(v.ok, true);
    if (v.ok) {
      assert.equal(v.label, DEMO_EC_JWK_LABEL);
      assert.equal(v.keyId, expected.keyId);
      assert.equal(v.alg, expected.alg);
      assert.equal(v.nonce, expected.nonce);
    }

    // Cross-check against the library called directly: the
    // demo's exported JWK, imported through a JSON wire
    // round-trip, verifies the demo's signed request for
    // that curve.
    const imported = importers[i]!(
      JSON.parse(JSON.stringify(jwk)) as unknown,
    );
    const direct = verifyRequest(ecJwkSigned[i]!, {
      key: imported,
      now: DEMO_CREATED + 60,
    });
    assert.equal(direct.ok, true);

    // And a fresh pair on the same curve exports the same
    // pinned shape through the same exporter.
    const fresh = exporters[i]!(generators[i]!().publicKey);
    assert.equal(fresh.kty, "EC");
    assert.equal(fresh.crv, expected.crv);
    assert.equal(fresh.x.length, expected.xLength);
    assert.equal(fresh.y.length, expected.yLength);
  }

  assert.equal(ecJwkMismatchError, DEMO_EC_JWK_MISMATCH_ERROR);
  assert.throws(
    () => importPublicKeyJwkP384(ecJwkExports[0]),
    (e: unknown) =>
      e instanceof Error && e.message === DEMO_EC_JWK_MISMATCH_ERROR,
  );
});

test("demo lines contain the EC JWK segment (three curve shapes and round-trip verifications, crv mismatch rejection, followed by the RSA JWK segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /EC JWK key distribution: exportPublicKeyJwkP256/);
  // The EC JWK block sits after the Signature field
  // parsing segment and is followed by the RSA JWK
  // key distribution segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("EC JWK key distribution:"),
  );
  const sigFieldIdx = lines.findIndex((l) =>
    l.startsWith("Signature field parsing:"),
  );
  assert.ok(
    sigFieldIdx !== -1 && headerIdx !== -1 && sigFieldIdx < headerIdx,
  );
  const expectedLines = [
    "EC JWK key distribution: exportPublicKeyJwkP256 / exportPublicKeyJwkP384 / exportPublicKeyJwkP521 ship each EC public key as a JWK (kty \"EC\", crv, x/y coordinates), a JSON wire round-trip carries it, and the matching importPublicKeyJwkP* reads it back — the EC key form gateways and webhook verifiers distribute most often",
    ...DEMO_EC_JWK_CURVES.flatMap((c) => [
      `EC JWK ${c.crv}: kty="EC", crv="${c.crv}", x is ${c.xLength} base64url chars, y is ${c.yLength} base64url chars (the keys themselves are fresh per run; only their shapes are printed)`,
      `EC JWK ${c.crv} round-trip verification: OK (label ${DEMO_EC_JWK_LABEL}, keyid="${c.keyId}", alg="${c.alg}", nonce="${c.nonce}")`,
    ]),
    `EC JWK crv mismatch, P-256 JWK fed to importPublicKeyJwkP384: FAILED (${DEMO_EC_JWK_MISMATCH_ERROR})`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 8), expectedLines);
  // The RSA JWK segment follows the EC JWK segment: a
  // blank line, then its header.
  const rsaJwkIdx = lines.findIndex((l) =>
    l.startsWith("RSA JWK key distribution:"),
  );
  assert.ok(headerIdx !== -1 && rsaJwkIdx !== -1 && headerIdx < rsaJwkIdx);
  assert.equal(lines[headerIdx + 8], "");
  assert.equal(rsaJwkIdx, headerIdx + 9);

  // Deterministic double run: the segment's printed lines
  // carry no key bytes, so they are pinned constants,
  // identical between runs even though the key pairs are
  // fresh.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("EC JWK key distribution:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 8),
    lines.slice(headerIdx, headerIdx + 8),
  );
});

test("demo RSA JWK segment exports the RSA JWK shape and verifies through the imported key", async () => {
  const { rsaJwkExport, rsaJwkSigned, rsaJwkVerification, rsaJwkMismatchError, ecJwkExports } =
    await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_RSA_JWK_* and cross-checked against src/keys.ts
  // (which builds the pinned kty-mismatch message) and the
  // shapes test/rsaJwk.test.ts pins (a 2048-bit modulus
  // encodes to 342 base64url chars; the exponent is the
  // standard 65537, "AQAB"). The test pins the literals
  // again here so a drift in either place fails.
  assert.equal(DEMO_RSA_JWK_KEY_ID, "demo-rsa-jwk-1");
  assert.equal(DEMO_RSA_JWK_NONCE, "demo-nonce-rsa-jwk-001");
  assert.equal(DEMO_RSA_JWK_LABEL, "sig1");
  assert.equal(DEMO_RSA_JWK_ALG, "rsa-pss-sha512");
  assert.equal(DEMO_RSA_JWK_N_LENGTH, 342);
  assert.equal(DEMO_RSA_JWK_E, "AQAB");
  assert.equal(DEMO_RSA_JWK_E_LENGTH, 4);
  assert.equal(
    DEMO_RSA_JWK_MISMATCH_ERROR,
    'importPublicKeyJwkRsa: invalid JWK: expected kty "RSA", got "EC"',
  );

  // The exported JWK is exactly the RFC 7518 RSA shape:
  // kty/e/n and nothing else — in particular no private
  // material.
  assert.deepEqual(Object.keys(rsaJwkExport).sort(), ["e", "kty", "n"]);
  assert.equal(rsaJwkExport.kty, "RSA");
  assert.equal(rsaJwkExport.n.length, DEMO_RSA_JWK_N_LENGTH);
  assert.match(rsaJwkExport.n, /^[A-Za-z0-9_-]+$/);
  assert.equal(rsaJwkExport.e, DEMO_RSA_JWK_E);
  assert.equal(rsaJwkExport.e.length, DEMO_RSA_JWK_E_LENGTH);
  assert.ok(!("d" in rsaJwkExport), "public JWK must not carry private material");

  // The segment's request carries the pinned identity,
  // and verification through the imported key passes with
  // that identity.
  assert.equal(rsaJwkSigned.body, DEMO_BODY);
  assert.ok(
    rsaJwkSigned.headers["signature-input"].includes(
      `keyid="${DEMO_RSA_JWK_KEY_ID}"`,
    ),
  );
  assert.ok(
    rsaJwkSigned.headers["signature-input"].includes(
      `nonce="${DEMO_RSA_JWK_NONCE}"`,
    ),
  );
  assert.equal(rsaJwkVerification.ok, true);
  if (rsaJwkVerification.ok) {
    assert.equal(rsaJwkVerification.label, DEMO_RSA_JWK_LABEL);
    assert.equal(rsaJwkVerification.keyId, DEMO_RSA_JWK_KEY_ID);
    assert.equal(rsaJwkVerification.alg, DEMO_RSA_JWK_ALG);
    assert.equal(rsaJwkVerification.nonce, DEMO_RSA_JWK_NONCE);
  }

  // Cross-check against the library called directly: the
  // demo's exported JWK, imported through a JSON wire
  // round-trip, verifies the demo's signed request.
  const imported = importPublicKeyJwkRsa(
    JSON.parse(JSON.stringify(rsaJwkExport)) as unknown,
  );
  const direct = verifyRequest(rsaJwkSigned, {
    key: imported,
    now: DEMO_CREATED + 60,
  });
  assert.equal(direct.ok, true);

  // And a fresh RSA pair exports the same pinned shape
  // through the same exporter.
  const fresh = exportPublicKeyJwkRsa(generateRsaPssKeyPair().publicKey);
  assert.equal(fresh.kty, "RSA");
  assert.equal(fresh.n.length, DEMO_RSA_JWK_N_LENGTH);
  assert.equal(fresh.e, DEMO_RSA_JWK_E);

  // The wrong-type rejection is the pinned message, and
  // the library called directly throws it for the EC
  // segment's P-256 JWK as well.
  assert.equal(rsaJwkMismatchError, DEMO_RSA_JWK_MISMATCH_ERROR);
  assert.throws(
    () => importPublicKeyJwkRsa(ecJwkExports[0]),
    (e: unknown) =>
      e instanceof Error && e.message === DEMO_RSA_JWK_MISMATCH_ERROR,
  );
});

test("demo lines contain the RSA JWK segment (shape, round-trip verification, kty mismatch rejection, followed by the JWKS refresh segment)", async () => {
  const { lines, rsaJwkExport } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /RSA JWK key distribution: exportPublicKeyJwkRsa/);
  // The RSA JWK block sits after the EC JWK segment and
  // before the JWKS refresh segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("RSA JWK key distribution:"),
  );
  const ecJwkIdx = lines.findIndex((l) =>
    l.startsWith("EC JWK key distribution:"),
  );
  assert.ok(ecJwkIdx !== -1 && headerIdx !== -1 && ecJwkIdx < headerIdx);
  const expectedLines = [
    "RSA JWK key distribution: exportPublicKeyJwkRsa ships the RSA public key as a JWK (kty \"RSA\", n/e), a JSON wire round-trip carries it, and importPublicKeyJwkRsa reads it back — the RSA member shape JWKS documents carry most often",
    `RSA JWK: kty="RSA", n is ${DEMO_RSA_JWK_N_LENGTH} base64url chars, e is ${DEMO_RSA_JWK_E_LENGTH} base64url chars ("${DEMO_RSA_JWK_E}") (the key itself is generated once per process; only its shape is printed — never the full modulus)`,
    `RSA JWK round-trip verification: OK (label ${DEMO_RSA_JWK_LABEL}, keyid="${DEMO_RSA_JWK_KEY_ID}", alg="${DEMO_RSA_JWK_ALG}", nonce="${DEMO_RSA_JWK_NONCE}")`,
    `RSA JWK kty mismatch, EC JWK (P-256) fed to importPublicKeyJwkRsa: FAILED (${DEMO_RSA_JWK_MISMATCH_ERROR})`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), expectedLines);
  // The JWKS refresh segment follows the RSA JWK segment,
  // and no printed line carries the full modulus.
  assert.ok(
    lines[headerIdx + 5]?.startsWith("JWKS refresh and rotation:"),
  );
  assert.ok(!out.includes(rsaJwkExport.n));

  // Deterministic double run: the segment's printed lines
  // carry no key bytes, so they are pinned constants,
  // identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("RSA JWK key distribution:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo JWKS refresh segment loads the old key, skips the fresh fetch, rotates past the TTL, and retires the old keyid", async () => {
  const {
    jwksRefreshInitialRefreshed,
    jwksRefreshFetchCallsAfterLoad,
    jwksRefreshOldSigned,
    jwksRefreshOldVerification,
    jwksRefreshFreshRefreshed,
    jwksRefreshFetchCallsAfterFresh,
    jwksRefreshStaleRefreshed,
    jwksRefreshFetchCallsAfterRotation,
    jwksRefreshNewSigned,
    jwksRefreshNewVerification,
    jwksRefreshRetiredVerification,
  } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_JWKS_REFRESH_* (the same return-value, fetch-count
  // and TTL-boundary shapes test/jwksRefreshIfStale.test.ts
  // pins for its own store) — the test pins them again here
  // so a drift in either place fails.
  assert.equal(DEMO_JWKS_REFRESH_OLD_KEY_ID, "demo-jwks-refresh-old-1");
  assert.equal(DEMO_JWKS_REFRESH_NEW_KEY_ID, "demo-jwks-refresh-new-1");
  assert.equal(
    DEMO_JWKS_REFRESH_OLD_NONCE,
    "demo-nonce-jwks-refresh-old-001",
  );
  assert.equal(
    DEMO_JWKS_REFRESH_NEW_NONCE,
    "demo-nonce-jwks-refresh-new-001",
  );
  assert.equal(DEMO_JWKS_REFRESH_LABEL, "sig1");
  assert.equal(DEMO_JWKS_REFRESH_TTL_SEC, 120);
  assert.equal(DEMO_JWKS_REFRESH_FRESH_AT_SEC, DEMO_CREATED + 60);
  assert.equal(DEMO_JWKS_REFRESH_STALE_AT_SEC, DEMO_CREATED + 180);
  assert.equal(DEMO_JWKS_REFRESH_CALLS_AFTER_LOAD, 1);
  assert.equal(DEMO_JWKS_REFRESH_CALLS_AFTER_ROTATION, 2);
  assert.equal(DEMO_JWKS_REFRESH_RETIRED_CODE, "KEY_RESOLUTION_FAILED");

  // Initial load: a never-refreshed store is stale, so the
  // first refreshIfStale() fetches exactly once and returns
  // true; the pre-rotation request then verifies through
  // the store under the old keyid.
  assert.equal(jwksRefreshInitialRefreshed, true);
  assert.equal(
    jwksRefreshFetchCallsAfterLoad,
    DEMO_JWKS_REFRESH_CALLS_AFTER_LOAD,
  );
  assert.ok(
    jwksRefreshOldSigned.headers["signature-input"].includes(
      `keyid="${DEMO_JWKS_REFRESH_OLD_KEY_ID}"`,
    ),
  );
  assert.ok(
    jwksRefreshOldSigned.headers["signature-input"].includes(
      `nonce="${DEMO_JWKS_REFRESH_OLD_NONCE}"`,
    ),
  );
  assert.equal(jwksRefreshOldVerification.ok, true);
  if (jwksRefreshOldVerification.ok) {
    assert.equal(jwksRefreshOldVerification.label, DEMO_JWKS_REFRESH_LABEL);
    assert.equal(jwksRefreshOldVerification.keyId, DEMO_JWKS_REFRESH_OLD_KEY_ID);
    assert.equal(jwksRefreshOldVerification.alg, "ed25519");
    assert.equal(jwksRefreshOldVerification.nonce, DEMO_JWKS_REFRESH_OLD_NONCE);
  }

  // Freshness probe: inside the TTL the second call
  // returns false and the fetch count does not move.
  assert.equal(jwksRefreshFreshRefreshed, false);
  assert.equal(
    jwksRefreshFetchCallsAfterFresh,
    DEMO_JWKS_REFRESH_CALLS_AFTER_LOAD,
  );

  // Rotation: past the TTL, with the endpoint serving only
  // the rotated key, the third call returns true after
  // exactly one more fetch; the rotated request verifies
  // under the new keyid, and the retired keyid fails
  // closed at key resolution.
  assert.equal(jwksRefreshStaleRefreshed, true);
  assert.equal(
    jwksRefreshFetchCallsAfterRotation,
    DEMO_JWKS_REFRESH_CALLS_AFTER_ROTATION,
  );
  assert.ok(
    jwksRefreshNewSigned.headers["signature-input"].includes(
      `keyid="${DEMO_JWKS_REFRESH_NEW_KEY_ID}"`,
    ),
  );
  assert.ok(
    jwksRefreshNewSigned.headers["signature-input"].includes(
      `nonce="${DEMO_JWKS_REFRESH_NEW_NONCE}"`,
    ),
  );
  assert.equal(jwksRefreshNewVerification.ok, true);
  if (jwksRefreshNewVerification.ok) {
    assert.equal(jwksRefreshNewVerification.label, DEMO_JWKS_REFRESH_LABEL);
    assert.equal(jwksRefreshNewVerification.keyId, DEMO_JWKS_REFRESH_NEW_KEY_ID);
    assert.equal(jwksRefreshNewVerification.alg, "ed25519");
    assert.equal(jwksRefreshNewVerification.nonce, DEMO_JWKS_REFRESH_NEW_NONCE);
  }
  assert.equal(jwksRefreshRetiredVerification.ok, false);
  assert.equal(
    jwksRefreshRetiredVerification.code,
    DEMO_JWKS_REFRESH_RETIRED_CODE,
  );

  // Cross-check against the library called directly: an
  // independent store driven by its own counting fake fetch
  // and injected clock reproduces the segment's exact
  // return-value / fetch-count sequence, and after rotation
  // resolves only the new keyid.
  const directOldPair = generateEd25519KeyPair();
  const directNewPair = generateEd25519KeyPair();
  let directRotated = false;
  let directCalls = 0;
  let directNowSec = DEMO_CREATED;
  const directStore = new JwksKeyStore(DEMO_JWKS_URL, {
    fetchImpl: async () => {
      directCalls++;
      const pair = directRotated ? directNewPair : directOldPair;
      const kid = directRotated
        ? DEMO_JWKS_REFRESH_NEW_KEY_ID
        : DEMO_JWKS_REFRESH_OLD_KEY_ID;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          keys: [{ ...exportPublicKeyJwk(pair.publicKey), kid }],
        }),
      };
    },
    ttlSec: DEMO_JWKS_REFRESH_TTL_SEC,
    now: () => directNowSec,
  });
  assert.equal(await directStore.refreshIfStale(), jwksRefreshInitialRefreshed);
  assert.equal(directCalls, jwksRefreshFetchCallsAfterLoad);
  directNowSec = DEMO_JWKS_REFRESH_FRESH_AT_SEC;
  assert.equal(await directStore.refreshIfStale(), jwksRefreshFreshRefreshed);
  assert.equal(directCalls, jwksRefreshFetchCallsAfterFresh);
  directRotated = true;
  directNowSec = DEMO_JWKS_REFRESH_STALE_AT_SEC;
  assert.equal(await directStore.refreshIfStale(), jwksRefreshStaleRefreshed);
  assert.equal(directCalls, jwksRefreshFetchCallsAfterRotation);
  assert.ok(directStore.resolve(DEMO_JWKS_REFRESH_NEW_KEY_ID) !== undefined);
  assert.equal(directStore.resolve(DEMO_JWKS_REFRESH_OLD_KEY_ID), undefined);
});

test("demo lines contain the JWKS refresh segment (initial load, fresh skip, rotation, retired keyid rejection, followed by the JWKS maxStaleSec segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /JWKS refresh and rotation: JwksKeyStore\.refreshIfStale/);
  // The JWKS refresh block sits after the RSA JWK segment
  // and before the JWKS maxStaleSec segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("JWKS refresh and rotation:"),
  );
  const rsaJwkIdx = lines.findIndex((l) =>
    l.startsWith("RSA JWK key distribution:"),
  );
  assert.ok(rsaJwkIdx !== -1 && headerIdx !== -1 && rsaJwkIdx < headerIdx);
  const expectedLines = [
    "JWKS refresh and rotation: JwksKeyStore.refreshIfStale fetches only when the snapshot is stale — a counting fake JWKS fetch (zero network) and an injected clock show the store loading the pre-rotation key, refusing to re-fetch while fresh, then swapping in the rotated key once the TTL passes",
    `JWKS refresh initial load: refreshIfStale() returned true (fetch count ${DEMO_JWKS_REFRESH_CALLS_AFTER_LOAD})`,
    `JWKS verification before rotation: OK (label ${DEMO_JWKS_REFRESH_LABEL}, keyid="${DEMO_JWKS_REFRESH_OLD_KEY_ID}", alg="ed25519", nonce="${DEMO_JWKS_REFRESH_OLD_NONCE}")`,
    `JWKS refresh while fresh (${DEMO_JWKS_REFRESH_FRESH_AT_SEC - DEMO_CREATED}s into the ${DEMO_JWKS_REFRESH_TTL_SEC}s TTL): refreshIfStale() returned false (fetch count still ${DEMO_JWKS_REFRESH_CALLS_AFTER_LOAD})`,
    `JWKS refresh after rotation (clock past the ${DEMO_JWKS_REFRESH_TTL_SEC}s TTL, endpoint now serves only the rotated key): refreshIfStale() returned true (fetch count ${DEMO_JWKS_REFRESH_CALLS_AFTER_ROTATION})`,
    `JWKS verification after rotation: OK (label ${DEMO_JWKS_REFRESH_LABEL}, keyid="${DEMO_JWKS_REFRESH_NEW_KEY_ID}", alg="ed25519", nonce="${DEMO_JWKS_REFRESH_NEW_NONCE}")`,
    `JWKS verification of the retired keyid "${DEMO_JWKS_REFRESH_OLD_KEY_ID}" after rotation: FAILED (code ${DEMO_JWKS_REFRESH_RETIRED_CODE}: keyid "${DEMO_JWKS_REFRESH_OLD_KEY_ID}" could not be resolved to a key)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 7), expectedLines);
  // The JWKS maxStaleSec segment follows the JWKS refresh
  // segment.
  assert.ok(lines[headerIdx + 8]?.startsWith("JWKS maxStaleSec cutoff:"));

  // Deterministic double run: the segment's printed lines
  // carry no key bytes, so they are pinned constants,
  // identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("JWKS refresh and rotation:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 7),
    lines.slice(headerIdx, headerIdx + 7),
  );
});

test("demo getHeader segment shows the normalized lookup, the raw contrast, and undefined for a missing header", async () => {
  const {
    getHeaderHeaders,
    getHeaderValue,
    getHeaderRawValue,
    getHeaderSingleValue,
    getHeaderMissingValue,
    getHeaderRawMissingValue,
  } = await runDemo();

  // The fixture record is exactly the hand-pinned one: the
  // multi-value field under its mixed-case stored key plus
  // the single string field.
  assert.deepEqual(getHeaderHeaders, {
    [DEMO_GET_HEADER_STORED_NAME]: DEMO_GET_HEADER_VALUES,
    [DEMO_GET_HEADER_SINGLE_STORED_NAME]: DEMO_GET_HEADER_SINGLE_VALUE,
  });

  // The normalized read trims and joins; the raw read
  // preserves every element's padding, so the two results
  // differ exactly by the per-element trimming.
  assert.equal(getHeaderValue, DEMO_GET_HEADER_EXPECTED);
  assert.equal(getHeaderRawValue, DEMO_GET_HEADER_RAW_EXPECTED);
  assert.notEqual(getHeaderValue, getHeaderRawValue);
  // A single string value is returned exactly as stored,
  // and a missing field is undefined from both reads.
  assert.equal(getHeaderSingleValue, DEMO_GET_HEADER_SINGLE_VALUE);
  assert.equal(getHeaderMissingValue, undefined);
  assert.equal(getHeaderRawMissingValue, undefined);

  // Direct cross-check against the library functions on
  // the same fixture: the lookup name's case is irrelevant
  // (lower-case and stored-case names read identically),
  // and the raw read of the single field agrees with the
  // normalized one because there is nothing to trim.
  assert.equal(
    getHeader(getHeaderHeaders, DEMO_GET_HEADER_LOOKUP_NAME),
    DEMO_GET_HEADER_EXPECTED,
  );
  assert.equal(
    getHeader(getHeaderHeaders, DEMO_GET_HEADER_STORED_NAME),
    DEMO_GET_HEADER_EXPECTED,
  );
  assert.equal(
    getHeaderRaw(getHeaderHeaders, DEMO_GET_HEADER_LOOKUP_NAME),
    DEMO_GET_HEADER_RAW_EXPECTED,
  );
  assert.equal(
    getHeader(getHeaderHeaders, DEMO_GET_HEADER_SINGLE_LOOKUP_NAME),
    DEMO_GET_HEADER_SINGLE_VALUE,
  );
  assert.equal(
    getHeaderRaw(getHeaderHeaders, DEMO_GET_HEADER_SINGLE_LOOKUP_NAME),
    DEMO_GET_HEADER_SINGLE_VALUE,
  );
  assert.equal(
    getHeader(getHeaderHeaders, DEMO_GET_HEADER_MISSING_NAME),
    undefined,
  );
  assert.equal(
    getHeaderRaw(getHeaderHeaders, DEMO_GET_HEADER_MISSING_NAME),
    undefined,
  );
});

test("demo lines contain the getHeader segment (normalized value, raw contrast, single value, missing undefined, followed by the signature-input construction segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Header lookup: getHeader is the normalized read/);
  // The header lookup block sits after the JWKS maxStaleSec
  // segment and closes the demo.
  const headerIdx = lines.findIndex((l) => l.startsWith("Header lookup:"));
  const refreshIdx = lines.findIndex((l) =>
    l.startsWith("JWKS refresh and rotation:"),
  );
  assert.ok(refreshIdx !== -1 && headerIdx !== -1 && refreshIdx < headerIdx);
  const expectedLines = [
    "Header lookup: getHeader is the normalized read the verifier itself uses — the lookup name's case need not match the stored key, multi-value fields come back trimmed and joined with \", \" (RFC 9421 §2.5), and a missing field comes back undefined — while getHeaderRaw returns the field exactly as stored, the raw read a ;bs component binds",
    `getHeader("${DEMO_GET_HEADER_LOOKUP_NAME}") over the stored "${DEMO_GET_HEADER_STORED_NAME}" values ${JSON.stringify(DEMO_GET_HEADER_VALUES)}: "${DEMO_GET_HEADER_EXPECTED}"`,
    `getHeaderRaw("${DEMO_GET_HEADER_LOOKUP_NAME}") over the same stored values: "${DEMO_GET_HEADER_RAW_EXPECTED}" (every element's padding preserved — the two reads differ exactly by the per-element trimming)`,
    `getHeader("${DEMO_GET_HEADER_SINGLE_LOOKUP_NAME}") over the stored "${DEMO_GET_HEADER_SINGLE_STORED_NAME}": "${DEMO_GET_HEADER_SINGLE_VALUE}" (a single string value is returned exactly as stored)`,
    `getHeader("${DEMO_GET_HEADER_MISSING_NAME}"): undefined (no such field in the record — a missing header is undefined, never an empty string)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), expectedLines);
  // The signature-input construction segment follows the
  // header lookup segment.
  assert.ok(lines[headerIdx + 6]?.startsWith("Signature-Input value construction:"));

  // Deterministic double run: every input is a fixed
  // constant, so the segment's printed lines are identical
  // between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("Header lookup:"));
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 5),
    lines.slice(headerIdx, headerIdx + 5),
  );
});

test("demo signatureInputValue segment builds the main member byte-for-byte and the second label in fixed parameter order", async () => {
  const { signed, signatureInputValueMain, signatureInputValueAlt } =
    await runDemo();

  // The main call replays the main line's own inputs, so its
  // built value equals both the hand-pinned expectation and
  // the main signed request's actual signature-input header.
  assert.equal(signatureInputValueMain, DEMO_SIG_INPUT_EXPECTED);
  assert.equal(signatureInputValueMain, signed.headers["signature-input"]);
  assert.equal(DEMO_SIG_INPUT_EXPECTED, DEMO_PARSE_RAW_INPUT);
  // The second call carries all six parameter slots and
  // equals its own hand-pinned expectation.
  assert.equal(signatureInputValueAlt, DEMO_SIG_INPUT_ALT_EXPECTED);

  // Direct cross-check against the library function on the
  // same pinned inputs: the demo's fields are exactly what
  // a direct call builds, in both cases.
  assert.equal(
    signatureInputValue(DEMO_SIG_INPUT_LABEL, DEMO_COVERED_COMPONENTS, DEMO_SIG_INPUT_PARAMS),
    DEMO_SIG_INPUT_EXPECTED,
  );
  assert.equal(
    signatureInputValue(
      DEMO_SIG_INPUT_ALT_LABEL,
      DEMO_SIG_INPUT_ALT_COMPONENTS,
      DEMO_SIG_INPUT_ALT_PARAMS,
    ),
    DEMO_SIG_INPUT_ALT_EXPECTED,
  );
  // The alt parameters serialize in the fixed order:
  // created before expires before keyid before alg before
  // nonce before tag.
  const order = ["created=", "expires=", "keyid=", "alg=", "nonce=", "tag="].map(
    (k) => signatureInputValueAlt.indexOf(k),
  );
  assert.ok(order.every((v, i) => v !== -1 && (i === 0 || order[i - 1] < v)));
});

test("demo lines contain the signatureInputValue segment (main member, second label, followed by the RSA v1_5 segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Signature-Input value construction: signatureInputValue/);
  // The construction block sits after the header lookup
  // segment and is followed by the RSA v1_5 segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Signature-Input value construction:"),
  );
  const lookupIdx = lines.findIndex((l) => l.startsWith("Header lookup:"));
  assert.ok(lookupIdx !== -1 && headerIdx !== -1 && lookupIdx < headerIdx);
  const expectedLines = [
    "Signature-Input value construction: signatureInputValue(label, componentIds, params) builds one label's Signature-Input member — the label= prefix plus the serialized inner list and parameters — exactly the member signRequest writes into the header when it signs",
    `Main label: signatureInputValue("${DEMO_SIG_INPUT_LABEL}", the main covered components, the main parameters) = "${DEMO_SIG_INPUT_EXPECTED}" — byte-for-byte the main signed request's signature-input header`,
    `Second label: signatureInputValue("${DEMO_SIG_INPUT_ALT_LABEL}", ${DEMO_SIG_INPUT_ALT_COMPONENTS.map((c) => `"${c}"`).join(" ")}, parameters with expires/nonce/tag) = "${DEMO_SIG_INPUT_ALT_EXPECTED}" — parameters serialize in the fixed created, expires, keyid, alg, nonce, tag order`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 3), expectedLines);
  // The RSA v1_5 segment follows the construction segment.
  const rsaV15Idx = lines.findIndex((l) => l.startsWith("RSA v1_5 signing:"));
  assert.ok(headerIdx !== -1 && rsaV15Idx !== -1 && headerIdx < rsaV15Idx);

  // Deterministic double run: every input is a fixed
  // constant, so the segment's printed lines are identical
  // between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Signature-Input value construction:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 3),
    lines.slice(headerIdx, headerIdx + 3),
  );
});

test("demo RSA v1_5 segment signs deterministically, verifies, and rejects the one-byte tamper", async () => {
  const {
    rsaV15Signed,
    rsaV15Resigned,
    rsaV15SignaturesIdentical,
    rsaV15Verification,
    rsaV15TamperedVerification,
  } = await runDemo();

  // Expectations are the literals hand-pinned in DEMO_RSA_V15_*
  // and cross-checked against test/rsaV15.test.ts (its
  // round-trip case pins the same keyid/alg identity shape and
  // its deterministic case pins the byte-identical re-signing).
  // The test pins the literals again here so a drift in
  // either place fails.
  assert.equal(DEMO_RSA_V15_KEY_ID, "demo-rsa-v15-key-1");
  assert.equal(DEMO_RSA_V15_NONCE, "demo-nonce-rsa-v15-001");
  assert.equal(DEMO_RSA_V15_LABEL, "sig1");
  assert.equal(DEMO_RSA_V15_ALG, "rsa-v1_5-sha256");
  assert.equal(DEMO_RSA_V15_TAMPERED_CODE, "BODY_DIGEST_MISMATCH");

  assert.equal(
    rsaV15Signed.headers["signature-input"],
    `sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_RSA_V15_KEY_ID}";alg="${DEMO_RSA_V15_ALG}";nonce="${DEMO_RSA_V15_NONCE}"`,
  );
  assert.ok(rsaV15Signed.headers["content-digest"].startsWith("sha-512=:"));
  // 2048-bit RSA signature -> 256 raw bytes, base64-wrapped.
  const raw = Buffer.from(
    rsaV15Signed.headers["signature"].slice("sig1=:".length, -1),
    "base64",
  );
  assert.equal(raw.length, 256);

  // Determinism: the second signing with the same key and
  // parameters is byte-identical in both headers — the
  // RSASSA-PKCS1-v1_5 property rsaV15.test.ts pins directly.
  assert.equal(rsaV15SignaturesIdentical, true);
  assert.equal(
    rsaV15Resigned.headers["signature"],
    rsaV15Signed.headers["signature"],
  );
  assert.equal(
    rsaV15Resigned.headers["signature-input"],
    rsaV15Signed.headers["signature-input"],
  );

  assert.equal(rsaV15Verification.ok, true);
  assert.equal(rsaV15Verification.label, DEMO_RSA_V15_LABEL);
  assert.equal(rsaV15Verification.keyId, DEMO_RSA_V15_KEY_ID);
  assert.equal(rsaV15Verification.alg, DEMO_RSA_V15_ALG);
  assert.equal(rsaV15Verification.nonce, DEMO_RSA_V15_NONCE);

  assert.equal(rsaV15TamperedVerification.ok, false);
  assert.equal(rsaV15TamperedVerification.code, DEMO_RSA_V15_TAMPERED_CODE);

  // Cross-check against the library called directly: a fresh
  // v1_5 pair signing the same fixed request shape twice
  // verifies with the same identity, the two signatures are
  // byte-identical, and the same body tamper is rejected
  // with the same code.
  const { publicKey, privateKey } = generateRsaV15KeyPair();
  const directOpts = {
    keyId: DEMO_RSA_V15_KEY_ID,
    alg: "rsa-v1_5-sha256" as const,
    key: privateKey,
    created: DEMO_CREATED,
    nonce: DEMO_RSA_V15_NONCE,
  };
  const directReq = {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: { "content-type": "application/json" },
    body: DEMO_BODY,
  };
  const direct = signRequest(directReq, directOpts);
  const directAgain = signRequest(directReq, directOpts);
  assert.equal(directAgain.headers["signature"], direct.headers["signature"]);
  const directOk = verifyRequest(direct, {
    key: publicKey,
    now: DEMO_CREATED + 60,
  });
  assert.equal(directOk.ok, true);
  assert.equal(directOk.keyId, DEMO_RSA_V15_KEY_ID);
  assert.equal(directOk.alg, DEMO_RSA_V15_ALG);
  const directTampered = verifyRequest(
    { ...direct, body: DEMO_TAMPERED_BODY },
    { key: publicKey, now: DEMO_CREATED + 60 },
  );
  assert.equal(directTampered.ok, false);
  assert.equal(directTampered.code, DEMO_RSA_V15_TAMPERED_CODE);
});

test("demo lines contain the RSA v1_5 signing segment (signature-input, determinism, verification and tamper rejection, followed by the JWKS snapshot persistence segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /RSA v1_5 signing: rsa-v1_5-sha256/);
  // The v1_5 block sits after the signature-input
  // construction segment and closes the demo.
  const headerIdx = lines.findIndex((l) => l.startsWith("RSA v1_5 signing:"));
  const sigInputIdx = lines.findIndex((l) =>
    l.startsWith("Signature-Input value construction:"),
  );
  assert.ok(sigInputIdx !== -1 && headerIdx !== -1 && sigInputIdx < headerIdx);
  const expectedLines = [
    "RSA v1_5 signing: rsa-v1_5-sha256 (RSASSA-PKCS1-v1_5, RFC 9421 §3.3.2) signs the same fixed payment request with an RSA key — the legacy-interop line the RSA-PSS lines above never showed, kept for gateways and webhook signers that predate PSS",
    `RSA v1_5 Signature-Input: sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_RSA_V15_KEY_ID}";alg="${DEMO_RSA_V15_ALG}";nonce="${DEMO_RSA_V15_NONCE}"`,
    "RSA v1_5 determinism: signing the same request again with the same key produced byte-identical Signature bytes: true (RSASSA-PKCS1-v1_5 has no random salt, unlike RSA-PSS — the signature bytes themselves are never printed)",
    `RSA v1_5 verification: OK (label ${DEMO_RSA_V15_LABEL}, keyid="${DEMO_RSA_V15_KEY_ID}", alg="${DEMO_RSA_V15_ALG}", nonce="${DEMO_RSA_V15_NONCE}")`,
    "RSA v1_5 verification after tampering: FAILED (code BODY_DIGEST_MISMATCH: body does not match content-digest)",
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), expectedLines);
  // The JWKS snapshot persistence segment follows the v1_5 segment.
  const snapshotIdx = lines.findIndex((l) =>
    l.startsWith("JWKS snapshot persistence:"),
  );
  assert.ok(headerIdx !== -1 && snapshotIdx !== -1 && headerIdx < snapshotIdx);

  // Deterministic double run: the segment's printed lines
  // carry no key or signature bytes, so they are pinned
  // constants, identical between runs even though the RSA
  // key pair itself is generated once per process.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("RSA v1_5 signing:"));
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 5),
    lines.slice(headerIdx, headerIdx + 5),
  );
});

test("demo JWKS snapshot segment exports the refreshed store, cold-starts offline, rejects the poisoned copy, and refuses the unrefreshed export", async () => {
  const {
    jwksSnapshotPersistExport,
    jwksSnapshotPersistFetchCallsAfterRefresh,
    jwksSnapshotPersistFetchCallsAfterRestore,
    jwksSnapshotPersistRestoredSize,
    jwksSnapshotPersistRestoredFetchedAtSec,
    jwksSnapshotPersistSigned,
    jwksSnapshotPersistVerification,
    jwksSnapshotPersistPoisonError,
    jwksSnapshotPersistUnrefreshedError,
  } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_JWKS_SNAPSHOT_* and cross-checked against
  // test/jwksSnapshot.test.ts (its round-trip case pins the
  // export shape and offline restore, its "d" case pins the
  // fail-closed rejection, and its export-before-refresh
  // case pins the refusal). The test pins the literals
  // again here so a drift in either place fails.
  assert.equal(DEMO_JWKS_SNAPSHOT_KEY_ID, "demo-jwks-snapshot-1");
  assert.equal(DEMO_JWKS_SNAPSHOT_NONCE, "demo-nonce-jwks-snapshot-001");
  assert.equal(DEMO_JWKS_SNAPSHOT_LABEL, "sig1");
  assert.equal(DEMO_JWKS_SNAPSHOT_ALG, "ed25519");
  assert.equal(DEMO_JWKS_SNAPSHOT_FETCH_CALLS, 1);
  assert.equal(DEMO_JWKS_SNAPSHOT_KEY_COUNT, 1);
  assert.equal(
    DEMO_JWKS_SNAPSHOT_POISON_D,
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  );
  assert.equal(
    DEMO_JWKS_SNAPSHOT_POISON_ERROR,
    'JwksKeyStore: invalid snapshot: keys[0] for kid "demo-jwks-snapshot-1": importPublicKeyJwk: invalid JWK: private key material ("d") is not accepted; this helper imports public keys only (keep private keys in PEM on the signer side)',
  );
  assert.equal(
    DEMO_JWKS_SNAPSHOT_EXPORT_ERROR,
    "JwksKeyStore: cannot export a snapshot before a successful refresh() (no keys have been fetched yet)",
  );

  // The export itself: v1 envelope, the original fetch
  // time (the injected clock never moves), exactly one
  // public key under the pinned kid — and no "d".
  assert.equal(jwksSnapshotPersistExport.v, 1);
  assert.equal(jwksSnapshotPersistExport.fetchedAtSec, DEMO_CREATED);
  assert.equal(
    jwksSnapshotPersistExport.keys.length,
    DEMO_JWKS_SNAPSHOT_KEY_COUNT,
  );
  assert.equal(
    jwksSnapshotPersistExport.keys[0]?.kid,
    DEMO_JWKS_SNAPSHOT_KEY_ID,
  );
  assert.equal(jwksSnapshotPersistExport.keys[0]?.kty, "OKP");
  assert.equal("d" in (jwksSnapshotPersistExport.keys[0] ?? {}), false);

  // One fetch for the refresh, none for the cold start;
  // the restored store holds the key and still counts its
  // freshness from the original fetch.
  assert.equal(
    jwksSnapshotPersistFetchCallsAfterRefresh,
    DEMO_JWKS_SNAPSHOT_FETCH_CALLS,
  );
  assert.equal(
    jwksSnapshotPersistFetchCallsAfterRestore,
    DEMO_JWKS_SNAPSHOT_FETCH_CALLS,
  );
  assert.equal(
    jwksSnapshotPersistRestoredSize,
    DEMO_JWKS_SNAPSHOT_KEY_COUNT,
  );
  assert.equal(jwksSnapshotPersistRestoredFetchedAtSec, DEMO_CREATED);

  assert.equal(
    jwksSnapshotPersistSigned.headers["signature-input"],
    `sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_JWKS_SNAPSHOT_KEY_ID}";alg="${DEMO_JWKS_SNAPSHOT_ALG}";nonce="${DEMO_JWKS_SNAPSHOT_NONCE}"`,
  );
  // Verification runs after the poisoned restore attempt,
  // so its success also proves the rejection was atomic.
  assert.equal(jwksSnapshotPersistVerification.ok, true);
  assert.equal(jwksSnapshotPersistVerification.label, DEMO_JWKS_SNAPSHOT_LABEL);
  assert.equal(
    jwksSnapshotPersistVerification.keyId,
    DEMO_JWKS_SNAPSHOT_KEY_ID,
  );
  assert.equal(jwksSnapshotPersistVerification.alg, DEMO_JWKS_SNAPSHOT_ALG);
  assert.equal(
    jwksSnapshotPersistVerification.nonce,
    DEMO_JWKS_SNAPSHOT_NONCE,
  );
  assert.equal(jwksSnapshotPersistPoisonError, DEMO_JWKS_SNAPSHOT_POISON_ERROR);
  assert.equal(
    jwksSnapshotPersistUnrefreshedError,
    DEMO_JWKS_SNAPSHOT_EXPORT_ERROR,
  );

  // Cross-check against the library called directly: a
  // fresh pair behind a counting stub fetch refreshes
  // once, exports the same envelope shape, restores from
  // the JSON form into a store whose fetch always throws,
  // verifies, rejects the same poisoned copy with the same
  // message (size unchanged), and a never-refreshed store
  // refuses to export with the same message.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  let directCalls = 0;
  const directFetch = async () => {
    directCalls++;
    return {
      ok: true,
      status: 200,
      json: async () => ({
        keys: [
          { ...exportPublicKeyJwk(publicKey), kid: DEMO_JWKS_SNAPSHOT_KEY_ID },
        ],
      }),
    };
  };
  const directStore = new JwksKeyStore(DEMO_JWKS_URL, {
    fetchImpl: directFetch,
    now: () => DEMO_CREATED,
  });
  await directStore.refresh();
  assert.equal(directCalls, jwksSnapshotPersistFetchCallsAfterRefresh);
  const directExport = directStore.exportSnapshot();
  assert.equal(directExport.v, jwksSnapshotPersistExport.v);
  assert.equal(directExport.fetchedAtSec, jwksSnapshotPersistExport.fetchedAtSec);
  assert.equal(directExport.keys.length, jwksSnapshotPersistExport.keys.length);
  const directRestored = JwksKeyStore.restore(
    JSON.parse(JSON.stringify(directExport)),
    DEMO_JWKS_URL,
    {
      fetchImpl: async () => {
        throw new Error("fetch must not be called by snapshot restore");
      },
      now: () => DEMO_CREATED,
    },
  );
  assert.equal(directRestored.size, jwksSnapshotPersistRestoredSize);
  assert.equal(
    directRestored.lastRefreshedAt,
    jwksSnapshotPersistRestoredFetchedAtSec,
  );
  const directSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_JWKS_SNAPSHOT_KEY_ID,
      alg: "ed25519",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_JWKS_SNAPSHOT_NONCE,
    },
  );
  const directOk = verifyRequest(directSigned, {
    keyResolver: directRestored.resolve,
    now: DEMO_CREATED + 60,
  });
  assert.equal(directOk.ok, true);
  assert.equal(directOk.keyId, DEMO_JWKS_SNAPSHOT_KEY_ID);
  assert.equal(directOk.alg, DEMO_JWKS_SNAPSHOT_ALG);
  const directPoisoned = JSON.parse(JSON.stringify(directExport)) as {
    keys: Array<Record<string, unknown>>;
  };
  directPoisoned.keys[0] = {
    ...directPoisoned.keys[0]!,
    d: DEMO_JWKS_SNAPSHOT_POISON_D,
  };
  let directPoisonError = "";
  try {
    directRestored.restoreSnapshot(directPoisoned);
  } catch (err) {
    directPoisonError = err instanceof Error ? err.message : String(err);
  }
  assert.equal(directPoisonError, jwksSnapshotPersistPoisonError);
  assert.equal(directRestored.size, DEMO_JWKS_SNAPSHOT_KEY_COUNT);
  const directNever = new JwksKeyStore(DEMO_JWKS_URL, {
    fetchImpl: directFetch,
    now: () => DEMO_CREATED,
  });
  let directExportError = "";
  try {
    directNever.exportSnapshot();
  } catch (err) {
    directExportError = err instanceof Error ? err.message : String(err);
  }
  assert.equal(directExportError, jwksSnapshotPersistUnrefreshedError);
  assert.equal(directCalls, jwksSnapshotPersistFetchCallsAfterRestore);
});

test("demo lines contain the JWKS snapshot persistence segment (export shape, offline cold start, poisoned-copy rejection, restored verification, unrefreshed refusal, followed by the JWKS observability segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /JWKS snapshot persistence: JwksKeyStore\.exportSnapshot/);
  // The snapshot block sits after the RSA v1_5 segment
  // and closes the demo.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("JWKS snapshot persistence:"),
  );
  const rsaV15Idx = lines.findIndex((l) => l.startsWith("RSA v1_5 signing:"));
  assert.ok(rsaV15Idx !== -1 && headerIdx !== -1 && rsaV15Idx < headerIdx);
  const expectedLines = [
    "JWKS snapshot persistence: JwksKeyStore.exportSnapshot persists a refreshed store so the next process cold-starts offline — the snapshot crosses a JSON text round-trip and JwksKeyStore.restore() loads it with zero network, exactly the restart path a gateway takes when its JWKS endpoint is down",
    `JWKS snapshot export after one refresh (fetch count ${DEMO_JWKS_SNAPSHOT_FETCH_CALLS}): exportSnapshot() returned v=1, fetchedAtSec=${DEMO_CREATED}, ${DEMO_JWKS_SNAPSHOT_KEY_COUNT} key (only the version, the original fetch time and the key count are printed — never JWK material)`,
    `JWKS snapshot cold start: JwksKeyStore.restore() built a store holding ${DEMO_JWKS_SNAPSHOT_KEY_COUNT} key with fetch count still ${DEMO_JWKS_SNAPSHOT_FETCH_CALLS} (zero network — restoring never fetches) and lastRefreshedAt=${DEMO_CREATED} (the original fetch time — restoring never renews freshness)`,
    `JWKS snapshot with private "d" material mixed into its key: FAILED (${DEMO_JWKS_SNAPSHOT_POISON_ERROR})`,
    `JWKS verification through the restored store after the rejected restore: OK (label ${DEMO_JWKS_SNAPSHOT_LABEL}, keyid="${DEMO_JWKS_SNAPSHOT_KEY_ID}", alg="${DEMO_JWKS_SNAPSHOT_ALG}", nonce="${DEMO_JWKS_SNAPSHOT_NONCE}")`,
    `JWKS snapshot export before any refresh: FAILED (${DEMO_JWKS_SNAPSHOT_EXPORT_ERROR})`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 6), expectedLines);
  // The JWKS observability segment follows the snapshot segment.
  const observabilityIdx = lines.findIndex((l) =>
    l.startsWith("JWKS observability:"),
  );
  assert.ok(headerIdx !== -1 && observabilityIdx !== -1 && headerIdx < observabilityIdx);

  // Deterministic double run: the segment's printed lines
  // carry no key material, so they are pinned constants,
  // identical between runs even though the segment key
  // pair itself is fresh per run.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("JWKS snapshot persistence:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 6),
    lines.slice(headerIdx, headerIdx + 6),
  );
});

test("demo JWKS signed snapshot segment exports a signed envelope, cold-starts offline, rejects the rewritten key, and verifies after the rejection", async () => {
  const {
    jwksSignedSnapshotEnvelope,
    jwksSignedSnapshotFetchCallsAfterRestore,
    jwksSignedSnapshotRestoredSize,
    jwksSignedSnapshotRestoredFetchedAtSec,
    jwksSignedSnapshotSigned,
    jwksSignedSnapshotVerification,
    jwksSignedSnapshotTamperError,
    jwksSignedSnapshotVerificationAfterTamper,
  } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_JWKS_SIGNED_SNAPSHOT_* and cross-checked
  // against test/jwksSignedSnapshot.test.ts (its
  // envelope case pins the shape and offline restore,
  // its tamper case pins the MAC mismatch rejection).
  // The test pins the literals again here so a drift in
  // either place fails.
  assert.equal(DEMO_JWKS_SIGNED_SNAPSHOT_KEY_ID, "demo-jwks-signed-snapshot-1");
  assert.equal(
    DEMO_JWKS_SIGNED_SNAPSHOT_NONCE,
    "demo-nonce-jwks-signed-snapshot-001",
  );
  assert.equal(DEMO_JWKS_SIGNED_SNAPSHOT_LABEL, "sig1");
  assert.equal(DEMO_JWKS_SIGNED_SNAPSHOT_ALG, "ed25519");
  assert.equal(
    DEMO_JWKS_SIGNED_SNAPSHOT_SECRET,
    "demo-jwks-signed-snapshot-secret-001",
  );
  assert.equal(DEMO_JWKS_SIGNED_SNAPSHOT_FETCH_CALLS, 1);
  assert.equal(DEMO_JWKS_SIGNED_SNAPSHOT_KEY_COUNT, 1);
  assert.equal(
    DEMO_JWKS_SIGNED_SNAPSHOT_TAMPER_ERROR,
    "JwksKeyStore: signed snapshot MAC mismatch: the snapshot was tampered with or the secret is wrong",
  );

  // The envelope itself: v1, the original fetch time,
  // exactly one public key under the pinned kid, no "d",
  // and a 64-char lowercase hex MAC (its value is never
  // printed, only its shape is pinned here).
  assert.equal(jwksSignedSnapshotEnvelope.v, 1);
  assert.equal(
    jwksSignedSnapshotEnvelope.snapshot.fetchedAtSec,
    DEMO_CREATED,
  );
  assert.equal(
    jwksSignedSnapshotEnvelope.snapshot.keys.length,
    DEMO_JWKS_SIGNED_SNAPSHOT_KEY_COUNT,
  );
  assert.equal(
    jwksSignedSnapshotEnvelope.snapshot.keys[0]?.kid,
    DEMO_JWKS_SIGNED_SNAPSHOT_KEY_ID,
  );
  assert.equal(jwksSignedSnapshotEnvelope.snapshot.keys[0]?.kty, "OKP");
  assert.equal(
    "d" in (jwksSignedSnapshotEnvelope.snapshot.keys[0] ?? {}),
    false,
  );
  assert.match(jwksSignedSnapshotEnvelope.mac, /^[0-9a-f]{64}$/);

  // No fetch for the signed cold start; the restored
  // store holds the key and still counts its freshness
  // from the original fetch.
  assert.equal(
    jwksSignedSnapshotFetchCallsAfterRestore,
    DEMO_JWKS_SIGNED_SNAPSHOT_FETCH_CALLS,
  );
  assert.equal(
    jwksSignedSnapshotRestoredSize,
    DEMO_JWKS_SIGNED_SNAPSHOT_KEY_COUNT,
  );
  assert.equal(jwksSignedSnapshotRestoredFetchedAtSec, DEMO_CREATED);

  assert.equal(
    jwksSignedSnapshotSigned.headers["signature-input"],
    `sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_JWKS_SIGNED_SNAPSHOT_KEY_ID}";alg="${DEMO_JWKS_SIGNED_SNAPSHOT_ALG}";nonce="${DEMO_JWKS_SIGNED_SNAPSHOT_NONCE}"`,
  );
  assert.equal(jwksSignedSnapshotVerification.ok, true);
  assert.equal(
    jwksSignedSnapshotVerification.label,
    DEMO_JWKS_SIGNED_SNAPSHOT_LABEL,
  );
  assert.equal(
    jwksSignedSnapshotVerification.keyId,
    DEMO_JWKS_SIGNED_SNAPSHOT_KEY_ID,
  );
  assert.equal(
    jwksSignedSnapshotVerification.alg,
    DEMO_JWKS_SIGNED_SNAPSHOT_ALG,
  );
  assert.equal(
    jwksSignedSnapshotVerification.nonce,
    DEMO_JWKS_SIGNED_SNAPSHOT_NONCE,
  );
  assert.equal(
    jwksSignedSnapshotTamperError,
    DEMO_JWKS_SIGNED_SNAPSHOT_TAMPER_ERROR,
  );
  // Verification after the tampered restore attempt, so
  // its success also proves the rejection was atomic.
  assert.equal(jwksSignedSnapshotVerificationAfterTamper.ok, true);
  assert.equal(
    jwksSignedSnapshotVerificationAfterTamper.label,
    DEMO_JWKS_SIGNED_SNAPSHOT_LABEL,
  );
  assert.equal(
    jwksSignedSnapshotVerificationAfterTamper.keyId,
    DEMO_JWKS_SIGNED_SNAPSHOT_KEY_ID,
  );
  assert.equal(
    jwksSignedSnapshotVerificationAfterTamper.nonce,
    DEMO_JWKS_SIGNED_SNAPSHOT_NONCE,
  );

  // Cross-check against the library called directly: a
  // fresh pair behind a counting stub fetch refreshes
  // once, exports the same envelope shape, restores from
  // the JSON form into a store whose fetch always throws,
  // verifies, rejects the same rewritten key with the
  // same message (size unchanged), and verifies again.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  let directCalls = 0;
  const directFetch = async () => {
    directCalls++;
    return {
      ok: true,
      status: 200,
      json: async () => ({
        keys: [
          {
            ...exportPublicKeyJwk(publicKey),
            kid: DEMO_JWKS_SIGNED_SNAPSHOT_KEY_ID,
          },
        ],
      }),
    };
  };
  const directStore = new JwksKeyStore(DEMO_JWKS_URL, {
    fetchImpl: directFetch,
    now: () => DEMO_CREATED,
  });
  await directStore.refresh();
  assert.equal(directCalls, DEMO_JWKS_SIGNED_SNAPSHOT_FETCH_CALLS);
  const directEnvelope = directStore.exportSignedSnapshot(
    DEMO_JWKS_SIGNED_SNAPSHOT_SECRET,
  );
  assert.equal(directEnvelope.v, jwksSignedSnapshotEnvelope.v);
  assert.equal(
    directEnvelope.snapshot.fetchedAtSec,
    jwksSignedSnapshotEnvelope.snapshot.fetchedAtSec,
  );
  assert.equal(
    directEnvelope.snapshot.keys.length,
    jwksSignedSnapshotEnvelope.snapshot.keys.length,
  );
  const directRestored = new JwksKeyStore(DEMO_JWKS_URL, {
    fetchImpl: async () => {
      throw new Error("fetch must not be called by signed snapshot restore");
    },
    now: () => DEMO_CREATED,
  });
  directRestored.restoreSignedSnapshot(
    JSON.parse(JSON.stringify(directEnvelope)),
    DEMO_JWKS_SIGNED_SNAPSHOT_SECRET,
  );
  assert.equal(directCalls, jwksSignedSnapshotFetchCallsAfterRestore);
  assert.equal(directRestored.size, jwksSignedSnapshotRestoredSize);
  assert.equal(
    directRestored.lastRefreshedAt,
    jwksSignedSnapshotRestoredFetchedAtSec,
  );
  const directSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_JWKS_SIGNED_SNAPSHOT_KEY_ID,
      alg: "ed25519",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_JWKS_SIGNED_SNAPSHOT_NONCE,
    },
  );
  const directOk = verifyRequest(directSigned, {
    keyResolver: directRestored.resolve,
    now: DEMO_CREATED + 60,
  });
  assert.equal(directOk.ok, true);
  assert.equal(directOk.keyId, DEMO_JWKS_SIGNED_SNAPSHOT_KEY_ID);
  assert.equal(directOk.alg, DEMO_JWKS_SIGNED_SNAPSHOT_ALG);
  const directTampered = JSON.parse(JSON.stringify(directEnvelope)) as {
    snapshot: { keys: Array<Record<string, unknown>> };
  };
  const directOriginalX = String(
    directTampered.snapshot.keys[0]?.["x"] ?? "",
  );
  directTampered.snapshot.keys[0] = {
    ...directTampered.snapshot.keys[0]!,
    x:
      directOriginalX[0] === "A"
        ? `B${directOriginalX.slice(1)}`
        : `A${directOriginalX.slice(1)}`,
  };
  let directTamperError = "";
  try {
    directRestored.restoreSignedSnapshot(
      directTampered,
      DEMO_JWKS_SIGNED_SNAPSHOT_SECRET,
    );
  } catch (err) {
    directTamperError = err instanceof Error ? err.message : String(err);
  }
  assert.equal(directTamperError, jwksSignedSnapshotTamperError);
  assert.equal(directRestored.size, DEMO_JWKS_SIGNED_SNAPSHOT_KEY_COUNT);
  const directAfterTamper = verifyRequest(directSigned, {
    keyResolver: directRestored.resolve,
    now: DEMO_CREATED + 60,
  });
  assert.equal(directAfterTamper.ok, true);
  assert.equal(directCalls, jwksSignedSnapshotFetchCallsAfterRestore);
});

test("demo lines contain the JWKS signed snapshot restart segment (envelope shape, offline cold start, rewritten-key rejection, restored verification, followed by the per-label ReplayCache signed snapshot segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /JWKS signed snapshot restart: JwksKeyStore\.exportSignedSnapshot/);
  // The signed block sits after the unsigned snapshot
  // persistence segment and before the per-label
  // ReplayCache signed snapshot segment (which in turn
  // sits before the observability segment).
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("JWKS signed snapshot restart:"),
  );
  const snapshotIdx = lines.findIndex((l) =>
    l.startsWith("JWKS snapshot persistence:"),
  );
  const perLabelIdx = lines.findIndex((l) =>
    l.startsWith("Per-label ReplayCache signed snapshots:"),
  );
  const observabilityIdx = lines.findIndex((l) =>
    l.startsWith("JWKS observability:"),
  );
  assert.ok(
    snapshotIdx !== -1 &&
      headerIdx !== -1 &&
      perLabelIdx !== -1 &&
      observabilityIdx !== -1 &&
      snapshotIdx < headerIdx &&
      headerIdx < perLabelIdx &&
      perLabelIdx < observabilityIdx,
  );
  const expectedLines = [
    "JWKS signed snapshot restart: JwksKeyStore.exportSignedSnapshot wraps the refreshed snapshot in an HMAC envelope so a restarted process verifies offline without trusting persisted bytes blindly — a rewritten key is caught at restore instead of silently trusted",
    `JWKS signed snapshot export after one refresh (fetch count ${DEMO_JWKS_SIGNED_SNAPSHOT_FETCH_CALLS}): exportSignedSnapshot() returned envelope v=1 holding ${DEMO_JWKS_SIGNED_SNAPSHOT_KEY_COUNT} key (only the envelope version and the key count are printed — never the secret or the MAC)`,
    `JWKS signed snapshot cold start: restoreSignedSnapshot() rebuilt a store holding ${DEMO_JWKS_SIGNED_SNAPSHOT_KEY_COUNT} key with fetch count still ${DEMO_JWKS_SIGNED_SNAPSHOT_FETCH_CALLS} (zero network — restoring never fetches) and lastRefreshedAt=${DEMO_CREATED} (the original fetch time — restoring never renews freshness)`,
    `JWKS signed snapshot verification through the restored store: OK (label ${DEMO_JWKS_SIGNED_SNAPSHOT_LABEL}, keyid="${DEMO_JWKS_SIGNED_SNAPSHOT_KEY_ID}", alg="${DEMO_JWKS_SIGNED_SNAPSHOT_ALG}", nonce="${DEMO_JWKS_SIGNED_SNAPSHOT_NONCE}")`,
    `JWKS signed snapshot with one key rewritten: FAILED (${DEMO_JWKS_SIGNED_SNAPSHOT_TAMPER_ERROR})`,
    `JWKS verification through the restored store after the rejected signed restore: OK (label ${DEMO_JWKS_SIGNED_SNAPSHOT_LABEL}, keyid="${DEMO_JWKS_SIGNED_SNAPSHOT_KEY_ID}", alg="${DEMO_JWKS_SIGNED_SNAPSHOT_ALG}", nonce="${DEMO_JWKS_SIGNED_SNAPSHOT_NONCE}")`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 6), expectedLines);
  // The printed block carries no secret or MAC bytes, so
  // it is pinned constants, identical between runs even
  // though the segment key pair itself is fresh per run.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("JWKS signed snapshot restart:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 6),
    lines.slice(headerIdx, headerIdx + 6),
  );
});

test("demo per-label ReplayCache signed snapshot segment exports one envelope per label, restores both, replays each, isolates labels, and rejects a rewritten envelope", async () => {
  const {
    replaySignedSnapshotsByLabelEnvelopes,
    replaySignedSnapshotsByLabelRestoredMerchantSize,
    replaySignedSnapshotsByLabelRestoredGatewaySize,
    replaySignedSnapshotsByLabelMerchantSigned,
    replaySignedSnapshotsByLabelGatewaySigned,
    replaySignedSnapshotsByLabelMerchantFirstVerification,
    replaySignedSnapshotsByLabelGatewayFirstVerification,
    replaySignedSnapshotsByLabelMerchantVerification,
    replaySignedSnapshotsByLabelGatewayVerification,
    replaySignedSnapshotsByLabelCrossLabelVerification,
    replaySignedSnapshotsByLabelFreshSigned,
    replaySignedSnapshotsByLabelFreshVerification,
    replaySignedSnapshotsByLabelTamperError,
    replaySignedSnapshotsByLabelVerificationAfterTamper,
  } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_* and
  // cross-checked against
  // test/replaySignedSnapshotsByLabel.test.ts (its
  // envelope case pins the per-label shape and atomic
  // restore, its tamper case pins the MAC mismatch
  // rejection). The test pins the literals again here so
  // a drift in either place fails.
  assert.equal(
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_LABEL,
    "merchant",
  );
  assert.equal(
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_LABEL,
    "gateway",
  );
  assert.equal(
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_NONCE,
    "demo-nonce-replay-signed-snapshots-merchant-001",
  );
  assert.equal(
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_NONCE,
    "demo-nonce-replay-signed-snapshots-gateway-001",
  );
  assert.equal(
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_FRESH_NONCE,
    "demo-nonce-replay-signed-snapshots-fresh-001",
  );
  assert.equal(
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_SECRET,
    "demo-replay-signed-snapshots-by-label-secret-001",
  );
  assert.equal(DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_CODE, "NONCE_REPLAY");
  assert.equal(
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_TAMPER_ERROR,
    "ReplayCache: signed snapshot MAC mismatch: the snapshot was tampered with or the secret is wrong",
  );
  assert.deepEqual(
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_ENTRIES,
    [
      [
        DEMO_KEY_ID,
        DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_NONCE,
        DEMO_CREATED + 60,
      ],
    ],
  );
  assert.deepEqual(
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_ENTRIES,
    [
      [
        DEMO_KEY_ID,
        DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_NONCE,
        DEMO_CREATED + 60,
      ],
    ],
  );
  assert.equal(DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_RESTORED_SIZE, 1);

  // The envelopes: exactly the two labels, v1, the
  // pinned entries, and 64-char lowercase hex MACs (their
  // values are never printed, only their shapes are
  // pinned here).
  assert.deepEqual(
    Object.keys(replaySignedSnapshotsByLabelEnvelopes).sort(),
    ["gateway", "merchant"],
  );
  const merchantEnvelope =
    replaySignedSnapshotsByLabelEnvelopes[
      DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_LABEL
    ]!;
  const gatewayEnvelope =
    replaySignedSnapshotsByLabelEnvelopes[
      DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_LABEL
    ]!;
  assert.equal(merchantEnvelope.v, 1);
  assert.equal(gatewayEnvelope.v, 1);
  assert.deepEqual(merchantEnvelope.snapshot.entries, [
    ...DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_ENTRIES,
  ]);
  assert.deepEqual(gatewayEnvelope.snapshot.entries, [
    ...DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_ENTRIES,
  ]);
  assert.match(merchantEnvelope.mac, /^[0-9a-f]{64}$/);
  assert.match(gatewayEnvelope.mac, /^[0-9a-f]{64}$/);

  // Each restored cache holds exactly its exported entry.
  assert.equal(
    replaySignedSnapshotsByLabelRestoredMerchantSize,
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_RESTORED_SIZE,
  );
  assert.equal(
    replaySignedSnapshotsByLabelRestoredGatewaySize,
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_RESTORED_SIZE,
  );

  // The first verifications recorded the nonces; the
  // signed requests carry the pinned identities.
  assert.equal(
    replaySignedSnapshotsByLabelMerchantFirstVerification.ok,
    true,
  );
  assert.equal(
    replaySignedSnapshotsByLabelMerchantFirstVerification.nonce,
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_NONCE,
  );
  assert.equal(
    replaySignedSnapshotsByLabelGatewayFirstVerification.ok,
    true,
  );
  assert.equal(
    replaySignedSnapshotsByLabelGatewayFirstVerification.nonce,
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_NONCE,
  );
  assert.equal(
    replaySignedSnapshotsByLabelMerchantSigned.headers["signature-input"],
    `sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_KEY_ID}";alg="ed25519";nonce="${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_NONCE}"`,
  );
  assert.equal(
    replaySignedSnapshotsByLabelGatewaySigned.headers["signature-input"],
    `sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_KEY_ID}";alg="ed25519";nonce="${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_NONCE}"`,
  );

  // Each label's own replay is rejected with the pinned
  // code and the exact replay reason.
  assert.equal(replaySignedSnapshotsByLabelMerchantVerification.ok, false);
  assert.equal(
    replaySignedSnapshotsByLabelMerchantVerification.code,
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_CODE,
  );
  assert.equal(
    replaySignedSnapshotsByLabelMerchantVerification.reason,
    `nonce replay detected: "${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_NONCE}" was already seen`,
  );
  assert.equal(replaySignedSnapshotsByLabelGatewayVerification.ok, false);
  assert.equal(
    replaySignedSnapshotsByLabelGatewayVerification.code,
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_CODE,
  );
  assert.equal(
    replaySignedSnapshotsByLabelGatewayVerification.reason,
    `nonce replay detected: "${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_NONCE}" was already seen`,
  );

  // The merchant nonce is fresh under the gateway label
  // (label isolation), and a fresh nonce verifies against
  // the restored merchant cache.
  assert.equal(replaySignedSnapshotsByLabelCrossLabelVerification.ok, true);
  assert.equal(
    replaySignedSnapshotsByLabelCrossLabelVerification.nonce,
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_NONCE,
  );
  assert.equal(
    replaySignedSnapshotsByLabelFreshSigned.headers["signature-input"],
    `sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_KEY_ID}";alg="ed25519";nonce="${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_FRESH_NONCE}"`,
  );
  assert.equal(replaySignedSnapshotsByLabelFreshVerification.ok, true);
  assert.equal(
    replaySignedSnapshotsByLabelFreshVerification.nonce,
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_FRESH_NONCE,
  );

  // The rewritten gateway envelope rejects the whole
  // batch, and the good restored gateway cache still
  // replays afterwards, so the rejection was atomic.
  assert.equal(
    replaySignedSnapshotsByLabelTamperError,
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_TAMPER_ERROR,
  );
  assert.equal(
    replaySignedSnapshotsByLabelVerificationAfterTamper.ok,
    false,
  );
  assert.equal(
    replaySignedSnapshotsByLabelVerificationAfterTamper.code,
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_CODE,
  );
  assert.equal(
    replaySignedSnapshotsByLabelVerificationAfterTamper.reason,
    `nonce replay detected: "${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_NONCE}" was already seen`,
  );

  // Cross-check against the library called directly: fresh
  // caches behind a fresh key pair record one nonce each,
  // export the same envelope shapes, restore from the JSON
  // form pinned to the two labels, replay each label,
  // pass the cross-label check, reject the same rewritten
  // gateway envelope with the same message, and still
  // replay after the rejection.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const directOpts = {
    maxEntries: DEMO_REPLAY_CACHE_MAX_ENTRIES,
    ttlSec: DEMO_REPLAY_CACHE_TTL_SEC,
    now: () => DEMO_CREATED + 60,
  };
  const directMerchant = new ReplayCache(directOpts);
  const directGateway = new ReplayCache(directOpts);
  const directMerchantSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_KEY_ID,
      alg: "ed25519",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_NONCE,
    },
  );
  const directGatewaySigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_KEY_ID,
      alg: "ed25519",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_NONCE,
    },
  );
  assert.equal(
    verifyRequest(directMerchantSigned, {
      key: publicKey,
      now: DEMO_CREATED + 60,
      replayCache: directMerchant,
      // Backlog #1411: the nonce-carrying signature needs a lifetime
      // bounded within the cache TTL (DEMO_MAX_AGE_SEC is inside it).
      maxSignatureAgeSec: DEMO_MAX_AGE_SEC,
    }).ok,
    true,
  );
  assert.equal(
    verifyRequest(directGatewaySigned, {
      key: publicKey,
      now: DEMO_CREATED + 60,
      replayCache: directGateway,
      maxSignatureAgeSec: DEMO_MAX_AGE_SEC,
    }).ok,
    true,
  );
  const directEnvelopes = exportSignedSnapshotsByLabel(
    {
      [DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_LABEL]:
        directMerchant,
      [DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_LABEL]:
        directGateway,
    },
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_SECRET,
  );
  assert.equal(
    directEnvelopes[
      DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_LABEL
    ]?.v,
    merchantEnvelope.v,
  );
  assert.deepEqual(
    directEnvelopes[
      DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_LABEL
    ]?.snapshot.entries,
    merchantEnvelope.snapshot.entries,
  );
  assert.deepEqual(
    directEnvelopes[
      DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_LABEL
    ]?.snapshot.entries,
    gatewayEnvelope.snapshot.entries,
  );
  const directRestored = ReplayCache.restoreSignedSnapshotsByLabel(
    JSON.parse(JSON.stringify(directEnvelopes)),
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_SECRET,
    {
      ...directOpts,
      expectedLabels: [
        DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_LABEL,
        DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_LABEL,
      ],
    },
  );
  const directRestoredMerchant =
    directRestored[
      DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_LABEL
    ]!;
  const directRestoredGateway =
    directRestored[
      DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_LABEL
    ]!;
  assert.equal(
    directRestoredMerchant.size,
    replaySignedSnapshotsByLabelRestoredMerchantSize,
  );
  assert.equal(
    directRestoredGateway.size,
    replaySignedSnapshotsByLabelRestoredGatewaySize,
  );
  const directMerchantReplay = verifyRequest(directMerchantSigned, {
    key: publicKey,
    now: DEMO_CREATED + 60,
    replayCache: directRestoredMerchant,
    maxSignatureAgeSec: DEMO_MAX_AGE_SEC,
  });
  assert.equal(directMerchantReplay.ok, false);
  assert.equal(
    directMerchantReplay.code,
    replaySignedSnapshotsByLabelMerchantVerification.code,
  );
  const directGatewayReplay = verifyRequest(directGatewaySigned, {
    key: publicKey,
    now: DEMO_CREATED + 60,
    replayCache: directRestoredGateway,
    maxSignatureAgeSec: DEMO_MAX_AGE_SEC,
  });
  assert.equal(directGatewayReplay.ok, false);
  assert.equal(
    directGatewayReplay.code,
    replaySignedSnapshotsByLabelGatewayVerification.code,
  );
  const directCross = verifyRequest(directMerchantSigned, {
    key: publicKey,
    now: DEMO_CREATED + 60,
    replayCache: directRestoredGateway,
    maxSignatureAgeSec: DEMO_MAX_AGE_SEC,
  });
  assert.equal(directCross.ok, true);
  const directTampered = JSON.parse(
    JSON.stringify(directEnvelopes),
  ) as {
    gateway: { snapshot: { entries: Array<[string, string, number]> } };
  };
  const directOriginalKeyId = String(
    directTampered.gateway.snapshot.entries[0]?.[0] ?? "",
  );
  const directOriginalNonce = String(
    directTampered.gateway.snapshot.entries[0]?.[1] ?? "",
  );
  directTampered.gateway.snapshot.entries[0] = [
    directOriginalKeyId,
    directOriginalNonce[0] === "d"
      ? `e${directOriginalNonce.slice(1)}`
      : `d${directOriginalNonce.slice(1)}`,
    directTampered.gateway.snapshot.entries[0]?.[2] ?? DEMO_CREATED + 60,
  ];
  let directTamperError = "";
  try {
    ReplayCache.restoreSignedSnapshotsByLabel(
      directTampered,
      DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_SECRET,
      {
        ...directOpts,
        expectedLabels: [
          DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_LABEL,
          DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_LABEL,
        ],
      },
    );
  } catch (err) {
    directTamperError = err instanceof Error ? err.message : String(err);
  }
  assert.equal(directTamperError, replaySignedSnapshotsByLabelTamperError);
  const directAfterTamper = verifyRequest(directGatewaySigned, {
    key: publicKey,
    now: DEMO_CREATED + 60,
    replayCache: directRestoredGateway,
    maxSignatureAgeSec: DEMO_MAX_AGE_SEC,
  });
  assert.equal(directAfterTamper.ok, false);
  assert.equal(
    directAfterTamper.code,
    DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_CODE,
  );
});

test("demo lines contain the per-label ReplayCache signed snapshot segment (export, cold start, per-label replays, cross-label isolation, fresh nonce, tampered-envelope rejection, followed by the JWKS observability segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Per-label ReplayCache signed snapshots: exportSignedSnapshotsByLabel/);
  // The per-label block sits after the JWKS signed
  // snapshot restart segment and before the JWKS
  // observability segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-label ReplayCache signed snapshots:"),
  );
  const jwksSignedIdx = lines.findIndex((l) =>
    l.startsWith("JWKS signed snapshot restart:"),
  );
  const observabilityIdx = lines.findIndex((l) =>
    l.startsWith("JWKS observability:"),
  );
  assert.ok(
    jwksSignedIdx !== -1 &&
      headerIdx !== -1 &&
      observabilityIdx !== -1 &&
      jwksSignedIdx < headerIdx &&
      headerIdx < observabilityIdx,
  );
  const expectedLines = [
    "Per-label ReplayCache signed snapshots: exportSignedSnapshotsByLabel wraps each label's cache in its own HMAC envelope, so a restarted multi-signature deployment restores every label's replay window together — a rewritten entry in any label is caught at restore instead of silently reopening that label's window",
    `Per-label ReplayCache signed snapshot export (labels ${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_LABEL}, ${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_LABEL}): exportSignedSnapshotsByLabel() returned envelopes v=1 holding 1 entry each (only the envelope versions and the entry counts are printed — never the secret or the MACs)`,
    `Per-label ReplayCache signed snapshot cold start: restoreSignedSnapshotsByLabel() rebuilt a merchant cache holding ${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_RESTORED_SIZE} entry and a gateway cache holding ${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_RESTORED_SIZE} entry (zero network — restoring never fetches) with the original first-seen instant ${DEMO_CREATED + 60} (restoring never renews freshness)`,
    `Per-label ReplayCache signed snapshot replay (merchant): FAILED (code ${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_CODE}: nonce replay detected: "${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_MERCHANT_NONCE}" was already seen)`,
    `Per-label ReplayCache signed snapshot replay (gateway): FAILED (code ${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_CODE}: nonce replay detected: "${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_NONCE}" was already seen)`,
    `Per-label ReplayCache signed snapshot cross-label check: the merchant nonce verified against the restored gateway cache: OK (each label keeps its own replay window — a nonce seen under merchant is fresh under gateway)`,
    `Per-label ReplayCache signed snapshot, new request with nonce "${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_FRESH_NONCE}" against the restored merchant cache: OK (a fresh nonce is not a replay — recorded only in the restored cache)`,
    `Per-label ReplayCache signed snapshot with the gateway envelope rewritten: FAILED (${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_TAMPER_ERROR})`,
    `Per-label ReplayCache signed snapshot replay (gateway) after the rejected restore: FAILED (code ${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_CODE}: nonce replay detected: "${DEMO_REPLAY_SIGNED_SNAPSHOTS_BY_LABEL_GATEWAY_NONCE}" was already seen)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 9), expectedLines);
  // The printed block carries no secret or MAC bytes, so
  // it is pinned constants, identical between runs even
  // though the segment signs with the demo's fresh key
  // pair each run.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Per-label ReplayCache signed snapshots:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 9),
    lines.slice(headerIdx, headerIdx + 9),
  );
});

test("demo JWKS observability segment shows lastRefreshedAt, isStale() at the TTL boundary, and stats() after the verification and resolves", async () => {
  const {
    jwksObservabilityLastRefreshedBefore,
    jwksObservabilityStaleBefore,
    jwksObservabilityFetchCalls,
    jwksObservabilityLastRefreshedAfter,
    jwksObservabilityStaleAfterRefresh,
    jwksObservabilityStaleAtBoundary,
    jwksObservabilitySigned,
    jwksObservabilityVerification,
    jwksObservabilityHitResolved,
    jwksObservabilityUnknownResolved,
    jwksObservabilityStats,
  } = await runDemo();
  assert.equal(DEMO_JWKS_OBSERVABILITY_KEY_ID, "demo-jwks-observability-1");
  assert.equal(DEMO_JWKS_OBSERVABILITY_UNKNOWN_KEY_ID, "demo-jwks-observability-unknown-1");
  assert.equal(DEMO_JWKS_OBSERVABILITY_NONCE, "demo-nonce-jwks-observability-001");
  assert.equal(DEMO_JWKS_OBSERVABILITY_LABEL, "sig1");
  assert.equal(DEMO_JWKS_OBSERVABILITY_ALG, "ed25519");
  assert.equal(DEMO_JWKS_OBSERVABILITY_TTL_SEC, 120);
  assert.equal(DEMO_JWKS_OBSERVABILITY_BOUNDARY_AT_SEC, DEMO_CREATED + DEMO_JWKS_OBSERVABILITY_TTL_SEC);
  assert.equal(DEMO_JWKS_OBSERVABILITY_FETCH_CALLS, 1);
  assert.deepEqual(DEMO_JWKS_OBSERVABILITY_STATS, { refreshes: 1, refreshFailures: 0, hits: 2, misses: 1, conditionalRefreshes: 0, notModified: 0, duplicateKids: 0, staleResolutions: 0 });
  assert.equal(jwksObservabilityLastRefreshedBefore, null);
  assert.equal(jwksObservabilityStaleBefore, true);
  assert.equal(jwksObservabilityFetchCalls, DEMO_JWKS_OBSERVABILITY_FETCH_CALLS);
  assert.equal(jwksObservabilityLastRefreshedAfter, DEMO_CREATED);
  assert.equal(jwksObservabilityStaleAfterRefresh, false);
  assert.equal(jwksObservabilityStaleAtBoundary, true);
  assert.equal(jwksObservabilitySigned.headers["signature-input"], `sig1=("@method" "@authority" "@path" "content-digest");created=${DEMO_CREATED};keyid="${DEMO_JWKS_OBSERVABILITY_KEY_ID}";alg="${DEMO_JWKS_OBSERVABILITY_ALG}";nonce="${DEMO_JWKS_OBSERVABILITY_NONCE}"`);
  assert.equal(jwksObservabilityVerification.ok, true);
  assert.equal(jwksObservabilityVerification.label, DEMO_JWKS_OBSERVABILITY_LABEL);
  assert.equal(jwksObservabilityVerification.keyId, DEMO_JWKS_OBSERVABILITY_KEY_ID);
  assert.equal(jwksObservabilityVerification.alg, DEMO_JWKS_OBSERVABILITY_ALG);
  assert.equal(jwksObservabilityVerification.nonce, DEMO_JWKS_OBSERVABILITY_NONCE);
  assert.equal(jwksObservabilityHitResolved, true);
  assert.equal(jwksObservabilityUnknownResolved, false);
  assert.deepEqual(jwksObservabilityStats, DEMO_JWKS_OBSERVABILITY_STATS);
  const { publicKey, privateKey } = generateEd25519KeyPair();
  let directCalls = 0;
  let directNow = DEMO_CREATED;
  const directStore = new JwksKeyStore(DEMO_JWKS_URL, {
    fetchImpl: async () => {
      directCalls++;
      return { ok: true, status: 200, json: async () => ({ keys: [{ ...exportPublicKeyJwk(publicKey), kid: DEMO_JWKS_OBSERVABILITY_KEY_ID }] }) };
    },
    ttlSec: DEMO_JWKS_OBSERVABILITY_TTL_SEC,
    now: () => directNow,
  });
  assert.equal(directStore.lastRefreshedAt, jwksObservabilityLastRefreshedBefore);
  assert.equal(directStore.isStale(), jwksObservabilityStaleBefore);
  await directStore.refresh();
  assert.equal(directCalls, jwksObservabilityFetchCalls);
  assert.equal(directStore.lastRefreshedAt, jwksObservabilityLastRefreshedAfter);
  assert.equal(directStore.isStale(), jwksObservabilityStaleAfterRefresh);
  directNow = DEMO_JWKS_OBSERVABILITY_BOUNDARY_AT_SEC;
  assert.equal(directStore.isStale(), jwksObservabilityStaleAtBoundary);
  const directSigned = signRequest({ method: "POST", url: "https://api.example.com/v1/payments", headers: { "content-type": "application/json" }, body: DEMO_BODY }, { keyId: DEMO_JWKS_OBSERVABILITY_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CREATED, nonce: DEMO_JWKS_OBSERVABILITY_NONCE });
  const directOk = verifyRequest(directSigned, { keyResolver: directStore.resolve, now: DEMO_CREATED + 60 });
  assert.equal(directOk.ok, true);
  assert.equal(directOk.keyId, DEMO_JWKS_OBSERVABILITY_KEY_ID);
  assert.equal(directStore.resolve(DEMO_JWKS_OBSERVABILITY_KEY_ID) !== undefined, jwksObservabilityHitResolved);
  assert.equal(directStore.resolve(DEMO_JWKS_OBSERVABILITY_UNKNOWN_KEY_ID) !== undefined, jwksObservabilityUnknownResolved);
  assert.deepEqual(directStore.stats(), jwksObservabilityStats);
});

test("demo lines contain the JWKS observability segment (before/after reads, TTL-boundary stale verification, resolves, stats, followed by the JWKS clear segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /JWKS observability: JwksKeyStore exposes lastRefreshedAt/);
  const headerIdx = lines.findIndex((l) => l.startsWith("JWKS observability:"));
  const snapshotIdx = lines.findIndex((l) => l.startsWith("JWKS snapshot persistence:"));
  assert.ok(snapshotIdx !== -1 && headerIdx !== -1 && snapshotIdx < headerIdx);
  const expectedLines = [
    "JWKS observability: JwksKeyStore exposes lastRefreshedAt, isStale() and stats() — the health view a gateway operator watches to decide whether its key cache is fresh, stale-but-serving, or missing keys",
    "JWKS observability before any refresh: lastRefreshedAt=null (no refresh has succeeded yet), isStale()=true (a never-refreshed store is stale)",
    `JWKS observability after the first refresh at ${DEMO_CREATED}: lastRefreshedAt=${DEMO_CREATED}, isStale()=false (inside the ${DEMO_JWKS_OBSERVABILITY_TTL_SEC}s TTL), fetch count ${DEMO_JWKS_OBSERVABILITY_FETCH_CALLS}`,
    `JWKS observability at the TTL boundary (${DEMO_JWKS_OBSERVABILITY_BOUNDARY_AT_SEC} — exactly ${DEMO_JWKS_OBSERVABILITY_TTL_SEC}s after the refresh, the >= boundary): isStale()=true (staleness is advisory only — the stale snapshot still serves)`,
    `JWKS verification at the TTL boundary through the stale snapshot: OK (label ${DEMO_JWKS_OBSERVABILITY_LABEL}, keyid="${DEMO_JWKS_OBSERVABILITY_KEY_ID}", alg="${DEMO_JWKS_OBSERVABILITY_ALG}", nonce="${DEMO_JWKS_OBSERVABILITY_NONCE}")`,
    `JWKS observability resolves at the boundary: resolve("${DEMO_JWKS_OBSERVABILITY_KEY_ID}") returned a key (hit), resolve("${DEMO_JWKS_OBSERVABILITY_UNKNOWN_KEY_ID}") returned undefined (miss)`,
    `JWKS observability stats after one refresh, the boundary verification and the two resolves: stats() = { refreshes: ${DEMO_JWKS_OBSERVABILITY_STATS.refreshes}, refreshFailures: ${DEMO_JWKS_OBSERVABILITY_STATS.refreshFailures}, hits: ${DEMO_JWKS_OBSERVABILITY_STATS.hits}, misses: ${DEMO_JWKS_OBSERVABILITY_STATS.misses}, conditionalRefreshes: ${DEMO_JWKS_OBSERVABILITY_STATS.conditionalRefreshes}, notModified: ${DEMO_JWKS_OBSERVABILITY_STATS.notModified}, duplicateKids: ${DEMO_JWKS_OBSERVABILITY_STATS.duplicateKids}, staleResolutions: ${DEMO_JWKS_OBSERVABILITY_STATS.staleResolutions} } (hits + misses equals the total resolve() calls)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 7), expectedLines);
  // The JWKS clear segment follows the JWKS observability segment,
  // and the JWKS fetch retries segment follows the clear segment.
  const clearIdx = lines.findIndex((l) => l.startsWith("JWKS clear:"));
  const fetchRetryIdx = lines.findIndex((l) =>
    l.startsWith("JWKS fetch retries:"),
  );
  assert.ok(
    headerIdx !== -1 &&
      clearIdx !== -1 &&
      fetchRetryIdx !== -1 &&
      headerIdx < clearIdx &&
      clearIdx < fetchRetryIdx,
  );
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("JWKS observability:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 7), lines.slice(headerIdx, headerIdx + 7));
});

test("demo JWKS conditional refresh segment revalidates the remembered ETag with a 304 and keeps the snapshot", async () => {
  const {
    jwksConditionalRefreshFetchCalls,
    jwksConditionalRefreshIfNoneMatch,
    jwksConditionalRefreshKeyIdsAfterFirst,
    jwksConditionalRefreshKeyIdsAfterNotModified,
    jwksConditionalRefreshLastRefreshedAfterNotModified,
    jwksConditionalRefreshVerificationOk,
    jwksConditionalRefreshStats,
  } = await runDemo();
  assert.equal(DEMO_JWKS_CONDITIONAL_REFRESH_KEY_ID, "demo-jwks-conditional-refresh-1");
  assert.equal(DEMO_JWKS_CONDITIONAL_REFRESH_NONCE, "demo-nonce-jwks-conditional-refresh-001");
  assert.equal(DEMO_JWKS_CONDITIONAL_REFRESH_ETAG, '"demo-jwks-conditional-refresh-v1"');
  assert.equal(DEMO_JWKS_CONDITIONAL_REFRESH_TTL_SEC, 120);
  assert.equal(DEMO_JWKS_CONDITIONAL_REFRESH_FETCH_CALLS, 2);
  assert.deepEqual(DEMO_JWKS_CONDITIONAL_REFRESH_STATS, { refreshes: 2, refreshFailures: 0, hits: 2, misses: 0, conditionalRefreshes: 1, notModified: 1, duplicateKids: 0, staleResolutions: 0 });
  assert.equal(jwksConditionalRefreshFetchCalls, DEMO_JWKS_CONDITIONAL_REFRESH_FETCH_CALLS);
  assert.equal(jwksConditionalRefreshIfNoneMatch, DEMO_JWKS_CONDITIONAL_REFRESH_ETAG);
  assert.deepEqual(jwksConditionalRefreshKeyIdsAfterFirst, [DEMO_JWKS_CONDITIONAL_REFRESH_KEY_ID]);
  assert.deepEqual(jwksConditionalRefreshKeyIdsAfterNotModified, [DEMO_JWKS_CONDITIONAL_REFRESH_KEY_ID]);
  assert.equal(jwksConditionalRefreshLastRefreshedAfterNotModified, DEMO_CREATED);
  assert.equal(jwksConditionalRefreshVerificationOk, true);
  assert.deepEqual(jwksConditionalRefreshStats, DEMO_JWKS_CONDITIONAL_REFRESH_STATS);
});

test("demo lines contain the JWKS conditional refresh segment (first 200 with ETag, second 304, kept snapshot still verifies, followed by the JWKS clear segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /JWKS conditional refresh: a JWKS endpoint that answers 304/);
  const headerIdx = lines.findIndex((l) => l.startsWith("JWKS conditional refresh:"));
  const observabilityIdx = lines.findIndex((l) => l.startsWith("JWKS observability:"));
  assert.ok(observabilityIdx !== -1 && headerIdx !== -1 && observabilityIdx < headerIdx);
  const expectedLines = [
    "JWKS conditional refresh: a JWKS endpoint that answers 304 Not Modified lets the store skip re-downloading an unchanged key set — the second refresh revalidates the remembered ETag instead of swapping in a new snapshot",
    `JWKS conditional refresh first refresh over the loopback endpoint: refresh() fetched the JWKS document (ETag ${DEMO_JWKS_CONDITIONAL_REFRESH_ETAG}), the snapshot holds 1 key and resolve("${DEMO_JWKS_CONDITIONAL_REFRESH_KEY_ID}") returned a key (fetch count 1)`,
    `JWKS conditional refresh second refresh sent If-None-Match: ${DEMO_JWKS_CONDITIONAL_REFRESH_ETAG} and the endpoint answered 304 Not Modified: the snapshot still holds 1 key ("${DEMO_JWKS_CONDITIONAL_REFRESH_KEY_ID}"), lastRefreshedAt stayed ${DEMO_CREATED}, stats() = { refreshes: ${DEMO_JWKS_CONDITIONAL_REFRESH_STATS.refreshes}, refreshFailures: ${DEMO_JWKS_CONDITIONAL_REFRESH_STATS.refreshFailures}, hits: ${DEMO_JWKS_CONDITIONAL_REFRESH_STATS.hits}, misses: ${DEMO_JWKS_CONDITIONAL_REFRESH_STATS.misses}, conditionalRefreshes: ${DEMO_JWKS_CONDITIONAL_REFRESH_STATS.conditionalRefreshes}, notModified: ${DEMO_JWKS_CONDITIONAL_REFRESH_STATS.notModified}, duplicateKids: ${DEMO_JWKS_CONDITIONAL_REFRESH_STATS.duplicateKids}, staleResolutions: ${DEMO_JWKS_CONDITIONAL_REFRESH_STATS.staleResolutions} } (the 304 revalidated the remembered ETag — no key was re-downloaded)`,
    `JWKS conditional refresh verification after the 304 through the kept snapshot: OK (label ${DEMO_JWKS_OBSERVABILITY_LABEL}, keyid="${DEMO_JWKS_CONDITIONAL_REFRESH_KEY_ID}", alg="${DEMO_JWKS_OBSERVABILITY_ALG}", nonce="${DEMO_JWKS_CONDITIONAL_REFRESH_NONCE}")`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), expectedLines);
  // The JWKS clear segment follows the JWKS conditional refresh segment,
  // with a blank separator between them.
  const clearIdx = lines.findIndex((l) => l.startsWith("JWKS clear:"));
  assert.ok(headerIdx !== -1 && clearIdx !== -1 && headerIdx < clearIdx);
  assert.equal(lines[clearIdx - 1], "");
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("JWKS conditional refresh:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 4), lines.slice(headerIdx, headerIdx + 4));
});

test("demo JWKS clear segment verifies, clears to zero, rejects the retired key, and re-verifies after a re-fetch", async () => {
  const {
    jwksClearVerificationBefore,
    jwksClearStatsBefore,
    jwksClearSizeAfterClear,
    jwksClearLastRefreshedAfterClear,
    jwksClearStaleAfterClear,
    jwksClearStatsAfterClear,
    jwksClearVerificationAfterClear,
    jwksClearFetchCalls,
    jwksClearVerificationAfterRefetch,
    jwksClearStatsAfterRefetch,
  } = await runDemo();
  assert.equal(DEMO_JWKS_CLEAR_KEY_ID, "demo-jwks-clear-1");
  assert.equal(DEMO_JWKS_CLEAR_NONCE, "demo-nonce-jwks-clear-001");
  assert.equal(DEMO_JWKS_CLEAR_TTL_SEC, 120);
  assert.equal(DEMO_JWKS_CLEAR_FETCH_CALLS, 2);
  assert.equal(DEMO_JWKS_CLEAR_SIZE_AFTER_CLEAR, 0);
  assert.equal(DEMO_JWKS_CLEAR_CODE_AFTER_CLEAR, "KEY_RESOLUTION_FAILED");
  assert.deepEqual(DEMO_JWKS_CLEAR_STATS_BEFORE, {
    refreshes: 1,
    refreshFailures: 0,
    hits: 1,
    misses: 0,
    conditionalRefreshes: 0,
    notModified: 0,
    duplicateKids: 0,
    staleResolutions: 0,
  });
  assert.deepEqual(DEMO_JWKS_CLEAR_STATS_AFTER_CLEAR, {
    refreshes: 0,
    refreshFailures: 0,
    hits: 0,
    misses: 0,
    conditionalRefreshes: 0,
    notModified: 0,
    duplicateKids: 0,
    staleResolutions: 0,
  });
  assert.deepEqual(DEMO_JWKS_CLEAR_STATS_AFTER_REFETCH, {
    refreshes: 1,
    refreshFailures: 0,
    hits: 1,
    misses: 1,
    conditionalRefreshes: 0,
    notModified: 0,
    duplicateKids: 0,
    staleResolutions: 0,
  });
  assert.equal(jwksClearVerificationBefore.ok, true);
  assert.deepEqual(jwksClearStatsBefore, DEMO_JWKS_CLEAR_STATS_BEFORE);
  assert.equal(jwksClearSizeAfterClear, DEMO_JWKS_CLEAR_SIZE_AFTER_CLEAR);
  assert.equal(jwksClearLastRefreshedAfterClear, null);
  assert.equal(jwksClearStaleAfterClear, true);
  assert.deepEqual(jwksClearStatsAfterClear, DEMO_JWKS_CLEAR_STATS_AFTER_CLEAR);
  assert.equal(jwksClearVerificationAfterClear.ok, false);
  assert.equal(
    jwksClearVerificationAfterClear.code,
    DEMO_JWKS_CLEAR_CODE_AFTER_CLEAR,
  );
  assert.equal(jwksClearFetchCalls, DEMO_JWKS_CLEAR_FETCH_CALLS);
  assert.equal(jwksClearVerificationAfterRefetch.ok, true);
  assert.deepEqual(
    jwksClearStatsAfterRefetch,
    DEMO_JWKS_CLEAR_STATS_AFTER_REFETCH,
  );
  // Cross-check against a directly driven store (the same clear
  // semantics test/jwksClear.test.ts pins).
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const direct = new JwksKeyStore(DEMO_JWKS_URL, {
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        keys: [
          {
            ...exportPublicKeyJwk(publicKey),
            kid: DEMO_JWKS_CLEAR_KEY_ID,
          },
        ],
      }),
    }),
    ttlSec: DEMO_JWKS_CLEAR_TTL_SEC,
    now: () => DEMO_CREATED,
  });
  await direct.refresh();
  const directSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_JWKS_CLEAR_KEY_ID,
      alg: "ed25519",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_JWKS_CLEAR_NONCE,
    },
  );
  const directOpts = { keyResolver: direct.resolve, now: DEMO_CREATED + 60 };
  assert.equal(verifyRequest(directSigned, directOpts).ok, true);
  assert.deepEqual(direct.stats(), jwksClearStatsBefore);
  direct.clear();
  assert.equal(direct.size, jwksClearSizeAfterClear);
  assert.equal(direct.lastRefreshedAt, jwksClearLastRefreshedAfterClear);
  assert.equal(direct.isStale(), jwksClearStaleAfterClear);
  assert.deepEqual(direct.stats(), jwksClearStatsAfterClear);
  assert.equal(
    verifyRequest(directSigned, directOpts).code,
    DEMO_JWKS_CLEAR_CODE_AFTER_CLEAR,
  );
  await direct.refresh();
  assert.equal(verifyRequest(directSigned, directOpts).ok, true);
  assert.deepEqual(direct.stats(), jwksClearStatsAfterRefetch);
});

test("demo lines contain the JWKS clear segment (verify, cleared zero state, rejected verification, re-fetch re-verification)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /JWKS clear: JwksKeyStore\.clear\(\) drops the cached keys/);
  const headerIdx = lines.findIndex((l) => l.startsWith("JWKS clear:"));
  const observabilityIdx = lines.findIndex((l) =>
    l.startsWith("JWKS observability:"),
  );
  assert.ok(
    observabilityIdx !== -1 && headerIdx !== -1 && observabilityIdx < headerIdx,
  );
  const fmt = (st: {
    refreshes: number;
    refreshFailures: number;
    hits: number;
    misses: number;
    conditionalRefreshes: number;
    notModified: number;
    duplicateKids: number;
    staleResolutions: number;
  }) =>
    `{ refreshes: ${st.refreshes}, refreshFailures: ${st.refreshFailures}, hits: ${st.hits}, misses: ${st.misses}, conditionalRefreshes: ${st.conditionalRefreshes}, notModified: ${st.notModified}, duplicateKids: ${st.duplicateKids}, staleResolutions: ${st.staleResolutions} }`;
  const expectedLines = [
    "JWKS clear: JwksKeyStore.clear() drops the cached keys and zeroes the stats() counters at once — the explicit reset a gateway runs when an endpoint stops being trusted or a key is known compromised, instead of waiting for the TTL to expire or for a refresh to succeed",
    `JWKS clear verification before clear(): the request signed under "${DEMO_JWKS_CLEAR_KEY_ID}" verifies through the fetched snapshot: OK (label ${DEMO_JWKS_OBSERVABILITY_LABEL}, keyid="${DEMO_JWKS_CLEAR_KEY_ID}", alg="${DEMO_JWKS_OBSERVABILITY_ALG}", nonce="${DEMO_JWKS_CLEAR_NONCE}"), stats() = ${fmt(DEMO_JWKS_CLEAR_STATS_BEFORE)}`,
    `JWKS clear after clear(): size = ${DEMO_JWKS_CLEAR_SIZE_AFTER_CLEAR}, lastRefreshedAt=null, isStale()=true, stats() = ${fmt(DEMO_JWKS_CLEAR_STATS_AFTER_CLEAR)} (every cached key dropped, every counter back at zero)`,
    `JWKS clear verification after clear(): the same signed request: FAILED (code ${DEMO_JWKS_CLEAR_CODE_AFTER_CLEAR}: keyid "${DEMO_JWKS_CLEAR_KEY_ID}" could not be resolved to a key) — the retired key no longer resolves`,
    `JWKS clear after a fresh refresh() (fetch count ${DEMO_JWKS_CLEAR_FETCH_CALLS}): the same signed request verifies again: OK (label ${DEMO_JWKS_OBSERVABILITY_LABEL}, keyid="${DEMO_JWKS_CLEAR_KEY_ID}", alg="${DEMO_JWKS_OBSERVABILITY_ALG}", nonce="${DEMO_JWKS_CLEAR_NONCE}"), stats() = ${fmt(DEMO_JWKS_CLEAR_STATS_AFTER_REFETCH)} (the post-clear miss from the rejected verification stays visible in the counters)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), expectedLines);
  // The JWKS fetch retries segment follows the JWKS clear segment.
  const fetchRetryIdx = lines.findIndex((l) =>
    l.startsWith("JWKS fetch retries:"),
  );
  assert.ok(headerIdx !== -1 && fetchRetryIdx !== -1 && headerIdx < fetchRetryIdx);
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("JWKS clear:"));
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 5),
    lines.slice(headerIdx, headerIdx + 5),
  );
});

test("demo JWKS fetch retries segment retries 500s to a 200 and never retries a 404", async () => {
  const {
    jwksFetchRetryFetchCalls,
    jwksFetchRetrySleeps,
    jwksFetchRetryResolved,
    jwksFetchRetrySize,
    jwksFetchRetryNotFoundFetchCalls,
    jwksFetchRetryNotFoundSleeps,
    jwksFetchRetryNotFoundError,
  } = await runDemo();
  assert.equal(DEMO_JWKS_FETCH_RETRY_KEY_ID, "demo-jwks-fetch-retry-1");
  assert.equal(DEMO_JWKS_FETCH_RETRY_RETRIES, 2);
  assert.equal(DEMO_JWKS_FETCH_RETRY_BACKOFF_MS, 250);
  assert.equal(DEMO_JWKS_FETCH_RETRY_FETCH_CALLS, 3);
  assert.equal(DEMO_JWKS_FETCH_RETRY_SLEEP_CALLS, 2);
  assert.equal(DEMO_JWKS_FETCH_RETRY_SIZE, 1);
  assert.equal(DEMO_JWKS_FETCH_RETRY_NOT_FOUND_FETCH_CALLS, 1);
  assert.equal(DEMO_JWKS_FETCH_RETRY_NOT_FOUND_SLEEP_CALLS, 0);
  assert.equal(
    DEMO_JWKS_FETCH_RETRY_NOT_FOUND_ERROR,
    `JwksKeyStore: JWKS fetch failed: HTTP 404 from ${DEMO_JWKS_URL}`,
  );
  assert.equal(jwksFetchRetryFetchCalls, DEMO_JWKS_FETCH_RETRY_FETCH_CALLS);
  assert.deepEqual(jwksFetchRetrySleeps, [
    DEMO_JWKS_FETCH_RETRY_BACKOFF_MS,
    DEMO_JWKS_FETCH_RETRY_BACKOFF_MS,
  ]);
  assert.equal(jwksFetchRetryResolved, true);
  assert.equal(jwksFetchRetrySize, DEMO_JWKS_FETCH_RETRY_SIZE);
  assert.equal(
    jwksFetchRetryNotFoundFetchCalls,
    DEMO_JWKS_FETCH_RETRY_NOT_FOUND_FETCH_CALLS,
  );
  assert.deepEqual(jwksFetchRetryNotFoundSleeps, []);
  assert.equal(
    jwksFetchRetryNotFoundError,
    DEMO_JWKS_FETCH_RETRY_NOT_FOUND_ERROR,
  );
  // Independent reproduction of the same two scripts, outside runDemo().
  const { publicKey } = generateEd25519KeyPair();
  let directCalls = 0;
  const directSleeps: number[] = [];
  const directStore = new JwksKeyStore(DEMO_JWKS_URL, {
    fetchImpl: async () => {
      directCalls++;
      if (directCalls <= 2)
        return { ok: false, status: 500, json: async () => ({}) };
      return {
        ok: true,
        status: 200,
        json: async () => ({
          keys: [
            {
              ...exportPublicKeyJwk(publicKey),
              kid: DEMO_JWKS_FETCH_RETRY_KEY_ID,
            },
          ],
        }),
      };
    },
    fetchRetries: DEMO_JWKS_FETCH_RETRY_RETRIES,
    fetchBackoffMs: DEMO_JWKS_FETCH_RETRY_BACKOFF_MS,
    sleepImpl: async (ms: number) => {
      directSleeps.push(ms);
    },
  });
  await directStore.refresh();
  assert.equal(directCalls, jwksFetchRetryFetchCalls);
  assert.deepEqual(directSleeps, jwksFetchRetrySleeps);
  assert.equal(
    directStore.resolve(DEMO_JWKS_FETCH_RETRY_KEY_ID) !== undefined,
    jwksFetchRetryResolved,
  );
  assert.equal(directStore.size, jwksFetchRetrySize);
  let directNotFoundCalls = 0;
  const directNotFoundSleeps: number[] = [];
  const directNotFoundStore = new JwksKeyStore(DEMO_JWKS_URL, {
    fetchImpl: async () => {
      directNotFoundCalls++;
      return { ok: false, status: 404, json: async () => ({}) };
    },
    fetchRetries: DEMO_JWKS_FETCH_RETRY_RETRIES,
    fetchBackoffMs: DEMO_JWKS_FETCH_RETRY_BACKOFF_MS,
    sleepImpl: async (ms: number) => {
      directNotFoundSleeps.push(ms);
    },
  });
  await assert.rejects(
    directNotFoundStore.refresh(),
    (err: unknown) =>
      err instanceof Error &&
      err.message === DEMO_JWKS_FETCH_RETRY_NOT_FOUND_ERROR,
  );
  assert.equal(directNotFoundCalls, jwksFetchRetryNotFoundFetchCalls);
  assert.deepEqual(directNotFoundSleeps, jwksFetchRetryNotFoundSleeps);
});

test("demo JWKS fetch timeout segment aborts a hung endpoint, keeps the old snapshot serving, and leaves a fast endpoint alone", async () => {
  const {
    lines,
    jwksFetchTimeoutFetchCalls,
    jwksFetchTimeoutError,
    jwksFetchTimeoutSizeAfterTimeout,
    jwksFetchTimeoutLastRefreshedAfterTimeout,
    jwksFetchTimeoutVerificationOk,
    jwksFetchTimeoutStats,
    jwksFetchTimeoutControlFetchCalls,
    jwksFetchTimeoutControlSize,
    jwksFetchTimeoutControlResolved,
  } = await runDemo();
  assert.equal(DEMO_JWKS_FETCH_TIMEOUT_KEY_ID, "demo-jwks-fetch-timeout-1");
  assert.equal(DEMO_JWKS_FETCH_TIMEOUT_MS, 500);
  assert.equal(
    DEMO_JWKS_FETCH_TIMEOUT_NONCE,
    "demo-nonce-jwks-fetch-timeout-001",
  );
  assert.equal(
    DEMO_JWKS_FETCH_TIMEOUT_ERROR,
    "JwksKeyStore: JWKS fetch timed out after 500ms",
  );
  assert.equal(DEMO_JWKS_FETCH_TIMEOUT_FETCH_CALLS, 2);
  assert.equal(DEMO_JWKS_FETCH_TIMEOUT_SIZE, 1);
  assert.deepEqual(DEMO_JWKS_FETCH_TIMEOUT_STATS, {
    refreshes: 1,
    refreshFailures: 1,
    hits: 1,
    misses: 0,
    conditionalRefreshes: 0,
    notModified: 0,
    duplicateKids: 0,
    staleResolutions: 0,
  });
  assert.equal(
    DEMO_JWKS_FETCH_TIMEOUT_CONTROL_KEY_ID,
    "demo-jwks-fetch-timeout-control-1",
  );
  assert.equal(DEMO_JWKS_FETCH_TIMEOUT_CONTROL_MS, 5000);
  assert.equal(DEMO_JWKS_FETCH_TIMEOUT_CONTROL_FETCH_CALLS, 1);
  assert.equal(DEMO_JWKS_FETCH_TIMEOUT_CONTROL_SIZE, 1);
  assert.equal(
    jwksFetchTimeoutFetchCalls,
    DEMO_JWKS_FETCH_TIMEOUT_FETCH_CALLS,
  );
  assert.equal(jwksFetchTimeoutError, DEMO_JWKS_FETCH_TIMEOUT_ERROR);
  assert.equal(
    jwksFetchTimeoutSizeAfterTimeout,
    DEMO_JWKS_FETCH_TIMEOUT_SIZE,
  );
  assert.equal(jwksFetchTimeoutLastRefreshedAfterTimeout, DEMO_CREATED);
  assert.equal(jwksFetchTimeoutVerificationOk, true);
  assert.deepEqual(jwksFetchTimeoutStats, DEMO_JWKS_FETCH_TIMEOUT_STATS);
  assert.equal(
    jwksFetchTimeoutControlFetchCalls,
    DEMO_JWKS_FETCH_TIMEOUT_CONTROL_FETCH_CALLS,
  );
  assert.equal(
    jwksFetchTimeoutControlSize,
    DEMO_JWKS_FETCH_TIMEOUT_CONTROL_SIZE,
  );
  assert.equal(jwksFetchTimeoutControlResolved, true);

  // Independent reproduction of the same two paths, outside
  // runDemo(): a stubbed default fetch that never resolves is
  // aborted at the deadline with the pinned message and the
  // store stays empty, while a stubbed fetch that answers
  // inside the deadline refreshes normally. The timeout is
  // the library's behavior, not a fixture echo. The global
  // fetch is always restored, so the demo's own loopback
  // fetches in later tests are unaffected.
  const stubGlobalFetch = (
    impl: (url: string, init?: RequestInit) => Promise<unknown>,
  ) => {
    const original = globalThis.fetch;
    globalThis.fetch = (async (url: string, init?: RequestInit) =>
      impl(url, init)) as typeof globalThis.fetch;
    return () => {
      globalThis.fetch = original;
    };
  };
  const hangingFetch =
    () => (_url: string, init?: RequestInit) =>
      new Promise<never>((_resolve, reject) => {
        const signal = init?.signal;
        const onAbort = () =>
          reject(
            new DOMException("This operation was aborted", "AbortError"),
          );
        if (signal?.aborted) {
          onAbort();
          return;
        }
        signal?.addEventListener("abort", onAbort, { once: true });
      });
  const { publicKey } = generateEd25519KeyPair();
  const restoreHang = stubGlobalFetch(hangingFetch());
  try {
    const directStore = new JwksKeyStore(DEMO_JWKS_URL, {
      fetchTimeoutMs: DEMO_JWKS_FETCH_TIMEOUT_MS,
    });
    await assert.rejects(
      () => directStore.refresh(),
      (err: unknown) =>
        err instanceof Error &&
        err.message === DEMO_JWKS_FETCH_TIMEOUT_ERROR,
    );
    assert.equal(directStore.size, 0);
    assert.equal(directStore.lastRefreshedAt, null);
  } finally {
    restoreHang();
  }
  const restoreFast = stubGlobalFetch(async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      keys: [
        {
          ...exportPublicKeyJwk(publicKey),
          kid: DEMO_JWKS_FETCH_TIMEOUT_CONTROL_KEY_ID,
        },
      ],
    }),
  }));
  try {
    const directControl = new JwksKeyStore(DEMO_JWKS_URL, {
      fetchTimeoutMs: DEMO_JWKS_FETCH_TIMEOUT_CONTROL_MS,
    });
    await directControl.refresh();
    assert.equal(directControl.size, 1);
    assert.ok(
      directControl.resolve(DEMO_JWKS_FETCH_TIMEOUT_CONTROL_KEY_ID),
    );
  } finally {
    restoreFast();
  }

  // Printed lines: header, the timed-out refresh, the
  // verification through the kept snapshot, the control —
  // byte-exact, and byte-identical between runs.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("JWKS fetch timeout:"),
  );
  assert.ok(headerIdx !== -1);
  const retryIdx = lines.findIndex((l) =>
    l.startsWith("JWKS fetch retries:"),
  );
  assert.ok(retryIdx !== -1 && retryIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    `JWKS fetch timeout: JwksKeyStore fetchTimeoutMs caps how long a JWKS refresh may wait — a hung endpoint aborts instead of stalling key rotation forever, and the last good snapshot keeps serving`,
    `JWKS fetch timeout over a loopback endpoint that answers once and then hangs (fetchTimeoutMs ${DEMO_JWKS_FETCH_TIMEOUT_MS}ms): the first refresh() seeded the snapshot (size ${DEMO_JWKS_FETCH_TIMEOUT_SIZE}), the second refresh() FAILED (${DEMO_JWKS_FETCH_TIMEOUT_ERROR}) after ${DEMO_JWKS_FETCH_TIMEOUT_FETCH_CALLS} fetches — lastRefreshedAt stayed ${DEMO_CREATED} and size stayed ${DEMO_JWKS_FETCH_TIMEOUT_SIZE}`,
    `JWKS fetch timeout verification after the timed-out refresh: the request signed under "${DEMO_JWKS_FETCH_TIMEOUT_KEY_ID}" still verifies through the kept snapshot: OK (label sig1, keyid="${DEMO_JWKS_FETCH_TIMEOUT_KEY_ID}", alg="ed25519", nonce="${DEMO_JWKS_FETCH_TIMEOUT_NONCE}"), stats() = { refreshes: 1, refreshFailures: 1, hits: 1, misses: 0, conditionalRefreshes: 0, notModified: 0, duplicateKids: 0, staleResolutions: 0 } (the timeout counted one refresh failure, the verification one hit)`,
    `JWKS fetch timeout control store (fetchTimeoutMs ${DEMO_JWKS_FETCH_TIMEOUT_CONTROL_MS}ms) against an endpoint that answers inside the deadline: refresh() succeeded (fetch count ${DEMO_JWKS_FETCH_TIMEOUT_CONTROL_FETCH_CALLS}), the snapshot holds ${DEMO_JWKS_FETCH_TIMEOUT_CONTROL_SIZE} key and resolve("${DEMO_JWKS_FETCH_TIMEOUT_CONTROL_KEY_ID}") returned a key`,
  ]);
  assert.equal(lines[headerIdx + 4], "");
  const replayIdx = lines.findIndex((l) =>
    l.startsWith("ReplayCache observability:"),
  );
  assert.ok(replayIdx !== -1 && headerIdx < replayIdx);
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("JWKS fetch timeout:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo lines contain the JWKS fetch retries segment (500, 500, 200 retry success, terminal 404, followed by the JWKS fetch timeout segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /JWKS fetch retries: JwksKeyStore fetchRetries retries only transient/);
  const headerIdx = lines.findIndex((l) => l.startsWith("JWKS fetch retries:"));
  const observabilityIdx = lines.findIndex((l) => l.startsWith("JWKS observability:"));
  assert.ok(observabilityIdx !== -1 && headerIdx !== -1 && observabilityIdx < headerIdx);
  const expectedLines = [
    "JWKS fetch retries: JwksKeyStore fetchRetries retries only transient JWKS failures — a briefly sick endpoint heals on retry, a wrong request never does",
    `JWKS fetch retries over a 500, 500, 200 script (fetchRetries ${DEMO_JWKS_FETCH_RETRY_RETRIES}, backoff ${DEMO_JWKS_FETCH_RETRY_BACKOFF_MS}ms): refresh() succeeded on attempt ${DEMO_JWKS_FETCH_RETRY_FETCH_CALLS} after ${DEMO_JWKS_FETCH_RETRY_SLEEP_CALLS} sleeps, the snapshot holds ${DEMO_JWKS_FETCH_RETRY_SIZE} key and resolve("${DEMO_JWKS_FETCH_RETRY_KEY_ID}") returned a key`,
    `JWKS fetch retries over a 404 endpoint (same fetchRetries ${DEMO_JWKS_FETCH_RETRY_RETRIES}): refresh() FAILED (${DEMO_JWKS_FETCH_RETRY_NOT_FOUND_ERROR}) after exactly ${DEMO_JWKS_FETCH_RETRY_NOT_FOUND_FETCH_CALLS} fetch and ${DEMO_JWKS_FETCH_RETRY_NOT_FOUND_SLEEP_CALLS} sleeps — a 4xx response is terminal, never retried`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 3), expectedLines);
  // The JWKS fetch timeout segment follows the JWKS fetch retries segment,
  // and the ReplayCache observability segment follows the fetch timeout segment.
  const timeoutIdx = lines.findIndex((l) =>
    l.startsWith("JWKS fetch timeout:"),
  );
  assert.ok(headerIdx !== -1 && timeoutIdx !== -1 && headerIdx < timeoutIdx);
  const replayStatsIdx = lines.findIndex((l) =>
    l.startsWith("ReplayCache observability:"),
  );
  assert.ok(timeoutIdx !== -1 && replayStatsIdx !== -1 && timeoutIdx < replayStatsIdx);
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("JWKS fetch retries:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 3), lines.slice(headerIdx, headerIdx + 3));
});

test("demo ReplayCache observability segment drives a pinned miss/hit/LRU/expiry script and pins stats() at every step", async () => {
  const {
    replayStatsChecks,
    replayStatsSteps,
    replayStatsAfterDetachedMutation,
  } = await runDemo();
  assert.deepEqual(DEMO_REPLAY_STATS_NONCES, [
    "demo-nonce-replay-stats-001",
    "demo-nonce-replay-stats-002",
    "demo-nonce-replay-stats-003",
    "demo-nonce-replay-stats-004",
    "demo-nonce-replay-stats-005",
  ]);
  assert.equal(DEMO_REPLAY_STATS_MAX_ENTRIES, 3);
  assert.equal(DEMO_REPLAY_STATS_TTL_SEC, 100);
  assert.equal(DEMO_REPLAY_STATS_EXPIRED_AT_SEC, DEMO_CREATED + 150);
  assert.deepEqual(DEMO_REPLAY_STATS_CHECKS, [false, false, true, false, false, false]);
  assert.deepEqual(DEMO_REPLAY_STATS_STEPS, [
    { size: 0, hits: 0, misses: 0, evictions: 0 },
    { size: 1, hits: 0, misses: 1, evictions: 0 },
    { size: 2, hits: 0, misses: 2, evictions: 0 },
    { size: 2, hits: 1, misses: 2, evictions: 0 },
    { size: 3, hits: 1, misses: 3, evictions: 0 },
    { size: 3, hits: 1, misses: 4, evictions: 1 },
    { size: 1, hits: 1, misses: 5, evictions: 2 },
  ]);
  assert.deepEqual(DEMO_REPLAY_STATS_FINAL, { size: 1, hits: 1, misses: 5, evictions: 2 });
  assert.deepEqual(replayStatsChecks, DEMO_REPLAY_STATS_CHECKS);
  assert.deepEqual(replayStatsSteps, DEMO_REPLAY_STATS_STEPS);
  assert.deepEqual(replayStatsAfterDetachedMutation, DEMO_REPLAY_STATS_FINAL);
  // Cross-check against a directly driven cache (the same
  // counting rules test/replayStats.test.ts pins).
  let directNow = DEMO_CREATED;
  const direct = new ReplayCache({
    maxEntries: DEMO_REPLAY_STATS_MAX_ENTRIES,
    ttlSec: DEMO_REPLAY_STATS_TTL_SEC,
    now: () => directNow,
  });
  const directSteps = [direct.stats()];
  const directChecks: boolean[] = [];
  for (const nonce of [
    DEMO_REPLAY_STATS_NONCES[0]!,
    DEMO_REPLAY_STATS_NONCES[1]!,
    DEMO_REPLAY_STATS_NONCES[0]!,
    DEMO_REPLAY_STATS_NONCES[2]!,
    DEMO_REPLAY_STATS_NONCES[3]!,
  ]) {
    directChecks.push(direct.check(nonce));
    directSteps.push(direct.stats());
  }
  directNow = DEMO_REPLAY_STATS_EXPIRED_AT_SEC;
  directChecks.push(direct.check(DEMO_REPLAY_STATS_NONCES[4]!));
  directSteps.push(direct.stats());
  assert.deepEqual(directChecks, replayStatsChecks);
  assert.deepEqual(directSteps, replayStatsSteps);
  const detached = direct.stats();
  detached.size = 999;
  detached.hits = 999;
  detached.misses = 999;
  detached.evictions = 999;
  assert.deepEqual(direct.stats(), replayStatsAfterDetachedMutation);
});

test("demo lines contain the ReplayCache observability segment (fresh read, miss/hit/fill/LRU/expiry steps, detached snapshot, followed by the ReplayCache clear segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /ReplayCache observability: ReplayCache\.stats\(\) exposes/);
  const headerIdx = lines.findIndex((l) => l.startsWith("ReplayCache observability:"));
  const jwksObsIdx = lines.findIndex((l) => l.startsWith("JWKS observability:"));
  assert.ok(jwksObsIdx !== -1 && headerIdx !== -1 && jwksObsIdx < headerIdx);
  const fmt = (s: { size: number; hits: number; misses: number; evictions: number }) =>
    `{ size: ${s.size}, hits: ${s.hits}, misses: ${s.misses}, evictions: ${s.evictions} }`;
  const [n0, n1, n2, n3, n4] = DEMO_REPLAY_STATS_NONCES;
  const [c0, c1, c2, c3, c4, c5] = DEMO_REPLAY_STATS_CHECKS;
  const expectedLines = [
    "ReplayCache observability: ReplayCache.stats() exposes { size, hits, misses, evictions } — the health view a gateway operator watches to judge whether its replay cache is absorbing replays, filling up, or churning entries",
    `ReplayCache observability on a fresh cache (capacity ${DEMO_REPLAY_STATS_MAX_ENTRIES}, TTL ${DEMO_REPLAY_STATS_TTL_SEC}s, injected clock pinned at ${DEMO_CREATED}): stats() = ${fmt(DEMO_REPLAY_STATS_STEPS[0]!)} (nothing seen yet)`,
    `ReplayCache observability after check("${n0}"): returned ${c0} (a fresh nonce, recorded — a miss), stats() = ${fmt(DEMO_REPLAY_STATS_STEPS[1]!)}`,
    `ReplayCache observability after check("${n1}"): returned ${c1} (a fresh nonce, recorded — a miss), stats() = ${fmt(DEMO_REPLAY_STATS_STEPS[2]!)}`,
    `ReplayCache observability after check("${n0}") again: returned ${c2} (the nonce was already seen — a replay hit, and the hit refreshes its LRU recency), stats() = ${fmt(DEMO_REPLAY_STATS_STEPS[3]!)}`,
    `ReplayCache observability after check("${n2}"): returned ${c3} (a fresh nonce, recorded — the cache is now full), stats() = ${fmt(DEMO_REPLAY_STATS_STEPS[4]!)}`,
    `ReplayCache observability after check("${n3}"): returned ${c4} (a fresh nonce, recorded — inserting it evicted "${n1}", the least recently seen entry), stats() = ${fmt(DEMO_REPLAY_STATS_STEPS[5]!)}`,
    `ReplayCache observability after the clock advanced to ${DEMO_REPLAY_STATS_EXPIRED_AT_SEC} (150s in, past the ${DEMO_REPLAY_STATS_TTL_SEC}s TTL) and check("${n4}"): returned ${c5} (a fresh nonce, recorded — inserting it reclaimed one expired entry; the other expired entries no longer count toward size), stats() = ${fmt(DEMO_REPLAY_STATS_STEPS[6]!)}`,
    `ReplayCache observability detached snapshot: overwriting a returned stats() object with 999s left the cache unchanged, stats() still = ${fmt(DEMO_REPLAY_STATS_FINAL)} (stats() hands out a copy, never a view)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 9), expectedLines);
  // The ReplayCache clear segment follows the observability segment.
  const clearIdx = lines.findIndex((l) => l.startsWith("ReplayCache clear:"));
  assert.ok(headerIdx !== -1 && clearIdx !== -1 && headerIdx < clearIdx);
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("ReplayCache observability:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 9), lines.slice(headerIdx, headerIdx + 9));
});

test("demo ReplayCache clear segment records, replays, clears to zero, and re-records the same nonce", async () => {
  const {
    replayClearFirstCheck,
    replayClearReplayCheck,
    replayClearStatsBefore,
    replayClearSizeAfterClear,
    replayClearStatsAfterClear,
    replayClearRecheck,
    replayClearStatsAfterRecheck,
  } = await runDemo();
  assert.equal(DEMO_REPLAY_CLEAR_NONCE, "demo-nonce-replay-clear-001");
  assert.deepEqual(DEMO_REPLAY_CLEAR_CHECKS, [false, true, false]);
  assert.deepEqual(DEMO_REPLAY_CLEAR_STATS_BEFORE, { size: 1, hits: 1, misses: 1, evictions: 0 });
  assert.equal(DEMO_REPLAY_CLEAR_SIZE_AFTER_CLEAR, 0);
  assert.deepEqual(DEMO_REPLAY_CLEAR_STATS_AFTER_CLEAR, { size: 0, hits: 0, misses: 0, evictions: 0 });
  assert.deepEqual(DEMO_REPLAY_CLEAR_STATS_AFTER_RECHECK, { size: 1, hits: 0, misses: 1, evictions: 0 });
  assert.equal(replayClearFirstCheck, DEMO_REPLAY_CLEAR_CHECKS[0]);
  assert.equal(replayClearReplayCheck, DEMO_REPLAY_CLEAR_CHECKS[1]);
  assert.deepEqual(replayClearStatsBefore, DEMO_REPLAY_CLEAR_STATS_BEFORE);
  assert.equal(replayClearSizeAfterClear, DEMO_REPLAY_CLEAR_SIZE_AFTER_CLEAR);
  assert.deepEqual(replayClearStatsAfterClear, DEMO_REPLAY_CLEAR_STATS_AFTER_CLEAR);
  assert.equal(replayClearRecheck, DEMO_REPLAY_CLEAR_CHECKS[2]);
  assert.deepEqual(replayClearStatsAfterRecheck, DEMO_REPLAY_CLEAR_STATS_AFTER_RECHECK);
  // Cross-check against a directly driven cache (the same
  // clear semantics test/replay.test.ts and
  // test/replayStats.test.ts pin).
  const direct = new ReplayCache({ now: () => DEMO_CREATED });
  assert.equal(direct.check(DEMO_REPLAY_CLEAR_NONCE), replayClearFirstCheck);
  assert.equal(direct.check(DEMO_REPLAY_CLEAR_NONCE), replayClearReplayCheck);
  assert.deepEqual(direct.stats(), replayClearStatsBefore);
  direct.clear();
  assert.equal(direct.size, replayClearSizeAfterClear);
  assert.deepEqual(direct.stats(), replayClearStatsAfterClear);
  assert.equal(direct.check(DEMO_REPLAY_CLEAR_NONCE), replayClearRecheck);
  assert.deepEqual(direct.stats(), replayClearStatsAfterRecheck);
  // The same clear semantics end-to-end through verifyRequest
  // (the shape test/replay.test.ts pins for its clear case):
  // a verified nonce replays, clear() drops it, and the same
  // request verifies again.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const directCache = new ReplayCache({ now: () => DEMO_CREATED + 60 });
  const directSigned = signRequest(
    { method: "POST", url: "https://api.example.com/v1/payments", headers: { "content-type": "application/json" }, body: DEMO_BODY },
    { keyId: DEMO_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CREATED, nonce: DEMO_REPLAY_CLEAR_NONCE },
  );
  // Backlog #1411: the nonce-carrying signature needs a lifetime bounded within the cache TTL.
  const directOpts = { key: publicKey, now: DEMO_CREATED + 60, replayCache: directCache, maxSignatureAgeSec: DEMO_MAX_AGE_SEC };
  assert.equal(verifyRequest(directSigned, directOpts).ok, true);
  assert.equal(verifyRequest(directSigned, directOpts).code, "NONCE_REPLAY");
  directCache.clear();
  assert.equal(directCache.size, replayClearSizeAfterClear);
  assert.equal(verifyRequest(directSigned, directOpts).ok, true);
});

test("demo ReplayCache release segment records, probes, releases, and re-records the same nonce", async () => {
  const {
    replayReleaseFirstCheck,
    replayReleaseHasBefore,
    replayReleaseStatsBefore,
    replayReleaseReleased,
    replayReleaseHasAfter,
    replayReleaseStatsAfterRelease,
    replayReleaseRecheck,
    replayReleaseStatsAfterRecheck,
    replayReleaseUnseenReleased,
    replayReleaseStatsAfterUnseen,
    replayReleaseInvalidNonceError,
    replayReleaseInvalidNonceNonStringError,
  } = await runDemo();
  assert.equal(DEMO_REPLAY_RELEASE_NONCE, "demo-nonce-replay-release-001");
  assert.equal(
    DEMO_REPLAY_RELEASE_UNSEEN_NONCE,
    "demo-nonce-replay-release-unseen-001",
  );
  assert.deepEqual(DEMO_REPLAY_RELEASE_CHECKS, [false, false]);
  assert.equal(DEMO_REPLAY_RELEASE_HAS_BEFORE, true);
  assert.equal(DEMO_REPLAY_RELEASE_RELEASED, true);
  assert.equal(DEMO_REPLAY_RELEASE_HAS_AFTER, false);
  assert.deepEqual(DEMO_REPLAY_RELEASE_STATS_BEFORE, {
    size: 1,
    hits: 0,
    misses: 1,
    evictions: 0,
  });
  assert.deepEqual(DEMO_REPLAY_RELEASE_STATS_AFTER_RELEASE, {
    size: 0,
    hits: 0,
    misses: 1,
    evictions: 0,
  });
  assert.deepEqual(DEMO_REPLAY_RELEASE_STATS_AFTER_RECHECK, {
    size: 1,
    hits: 0,
    misses: 2,
    evictions: 0,
  });
  assert.equal(DEMO_REPLAY_RELEASE_UNSEEN_RELEASED, false);
  assert.deepEqual(DEMO_REPLAY_RELEASE_STATS_AFTER_UNSEEN, {
    size: 1,
    hits: 0,
    misses: 2,
    evictions: 0,
  });
  assert.equal(
    DEMO_REPLAY_RELEASE_INVALID_NONCE_ERROR,
    "ReplayCache: nonce must be a non-empty string",
  );
  assert.equal(replayReleaseFirstCheck, DEMO_REPLAY_RELEASE_CHECKS[0]);
  assert.equal(replayReleaseHasBefore, DEMO_REPLAY_RELEASE_HAS_BEFORE);
  assert.deepEqual(replayReleaseStatsBefore, DEMO_REPLAY_RELEASE_STATS_BEFORE);
  assert.equal(replayReleaseReleased, DEMO_REPLAY_RELEASE_RELEASED);
  assert.equal(replayReleaseHasAfter, DEMO_REPLAY_RELEASE_HAS_AFTER);
  assert.deepEqual(
    replayReleaseStatsAfterRelease,
    DEMO_REPLAY_RELEASE_STATS_AFTER_RELEASE,
  );
  assert.equal(replayReleaseRecheck, DEMO_REPLAY_RELEASE_CHECKS[1]);
  assert.deepEqual(
    replayReleaseStatsAfterRecheck,
    DEMO_REPLAY_RELEASE_STATS_AFTER_RECHECK,
  );
  assert.equal(replayReleaseUnseenReleased, DEMO_REPLAY_RELEASE_UNSEEN_RELEASED);
  assert.deepEqual(
    replayReleaseStatsAfterUnseen,
    DEMO_REPLAY_RELEASE_STATS_AFTER_UNSEEN,
  );
  assert.equal(
    replayReleaseInvalidNonceError,
    DEMO_REPLAY_RELEASE_INVALID_NONCE_ERROR,
  );
  assert.equal(
    replayReleaseInvalidNonceNonStringError,
    DEMO_REPLAY_RELEASE_INVALID_NONCE_ERROR,
  );
  // Cross-check against a directly driven cache (the same
  // release semantics test/replayCacheRelease.test.ts pins).
  const direct = new ReplayCache({ now: () => DEMO_CREATED });
  assert.equal(direct.check(DEMO_REPLAY_RELEASE_NONCE), replayReleaseFirstCheck);
  assert.equal(direct.has(DEMO_REPLAY_RELEASE_NONCE), replayReleaseHasBefore);
  assert.deepEqual(direct.stats(), replayReleaseStatsBefore);
  assert.equal(direct.release(DEMO_REPLAY_RELEASE_NONCE), replayReleaseReleased);
  assert.equal(direct.has(DEMO_REPLAY_RELEASE_NONCE), replayReleaseHasAfter);
  assert.deepEqual(direct.stats(), replayReleaseStatsAfterRelease);
  assert.equal(direct.check(DEMO_REPLAY_RELEASE_NONCE), replayReleaseRecheck);
  assert.deepEqual(direct.stats(), replayReleaseStatsAfterRecheck);
  assert.equal(
    direct.release(DEMO_REPLAY_RELEASE_UNSEEN_NONCE),
    replayReleaseUnseenReleased,
  );
  assert.deepEqual(direct.stats(), replayReleaseStatsAfterUnseen);
  assert.throws(
    () => direct.release(""),
    (e: unknown) =>
      e instanceof Error && e.message === replayReleaseInvalidNonceError,
  );
  assert.throws(
    () => direct.release(123 as unknown as string),
    (e: unknown) =>
      e instanceof Error &&
      e.message === replayReleaseInvalidNonceNonStringError,
  );
  // The same release semantics end-to-end through verifyRequest
  // (the shape test/replayCacheRelease.test.ts pins for its
  // release case): a verified nonce replays, release() forgets
  // it, and the same request verifies again.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const directCache = new ReplayCache({ now: () => DEMO_CREATED + 60 });
  const directSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_KEY_ID,
      alg: "ed25519",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_REPLAY_RELEASE_NONCE,
    },
  );
  // Backlog #1411: the nonce-carrying signature needs a lifetime bounded within the cache TTL.
  const directOpts = { key: publicKey, now: DEMO_CREATED + 60, replayCache: directCache, maxSignatureAgeSec: DEMO_MAX_AGE_SEC };
  assert.equal(verifyRequest(directSigned, directOpts).ok, true);
  assert.equal(verifyRequest(directSigned, directOpts).code, "NONCE_REPLAY");
  // The verified entry lives under the signature's keyid scope
  // (backlog #1412), so the release must name that scope — an
  // unscoped release would forget nothing here.
  assert.equal(
    directCache.release(
      DEMO_REPLAY_RELEASE_NONCE,
      undefined,
      DEMO_KEY_ID,
    ),
    true,
  );
  assert.equal(verifyRequest(directSigned, directOpts).ok, true);
});

test("demo lines contain the ReplayCache clear segment (record, replay, cleared zero state, fresh re-record)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /ReplayCache clear: ReplayCache\.clear\(\) drops every tracked nonce/);
  const headerIdx = lines.findIndex((l) => l.startsWith("ReplayCache clear:"));
  const statsIdx = lines.findIndex((l) => l.startsWith("ReplayCache observability:"));
  assert.ok(statsIdx !== -1 && headerIdx !== -1 && statsIdx < headerIdx);
  const fmt = (st: { size: number; hits: number; misses: number; evictions: number }) =>
    `{ size: ${st.size}, hits: ${st.hits}, misses: ${st.misses}, evictions: ${st.evictions} }`;
  const [c0, c1, c2] = DEMO_REPLAY_CLEAR_CHECKS;
  const expectedLines = [
    "ReplayCache clear: ReplayCache.clear() drops every tracked nonce and zeroes the observability counters — the explicit reset a gateway runs at key rotation or for test isolation, instead of waiting for entries to expire under the TTL",
    `ReplayCache clear first check("${DEMO_REPLAY_CLEAR_NONCE}") on a fresh cache (injected clock pinned at ${DEMO_CREATED}): returned ${c0} (a fresh nonce, recorded — a miss)`,
    `ReplayCache clear repeat check("${DEMO_REPLAY_CLEAR_NONCE}"): returned ${c1} (the nonce was already seen — a replay), stats() = ${fmt(DEMO_REPLAY_CLEAR_STATS_BEFORE)}`,
    `ReplayCache clear after clear(): size = ${DEMO_REPLAY_CLEAR_SIZE_AFTER_CLEAR}, stats() = ${fmt(DEMO_REPLAY_CLEAR_STATS_AFTER_CLEAR)} (every tracked nonce dropped, every counter back at zero)`,
    `ReplayCache clear check("${DEMO_REPLAY_CLEAR_NONCE}") after clear(): returned ${c2} (the same nonce is fresh again — recorded anew), stats() = ${fmt(DEMO_REPLAY_CLEAR_STATS_AFTER_RECHECK)} (the counters re-accumulate from zero)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), expectedLines);
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("ReplayCache clear:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 5), lines.slice(headerIdx, headerIdx + 5));
});

test("demo lines contain the ReplayCache release segment (record, probe, release, re-record, unseen, illegal nonce, followed by the max-age segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /ReplayCache release: ReplayCache\.release\(nonce\) forgets exactly one tracked nonce/);
  const headerIdx = lines.findIndex((l) => l.startsWith("ReplayCache release:"));
  const clearIdx = lines.findIndex((l) => l.startsWith("ReplayCache clear:"));
  assert.ok(clearIdx !== -1 && headerIdx !== -1 && clearIdx < headerIdx);
  const fmt = (st: { size: number; hits: number; misses: number; evictions: number }) =>
    `{ size: ${st.size}, hits: ${st.hits}, misses: ${st.misses}, evictions: ${st.evictions} }`;
  const [c0, c1] = DEMO_REPLAY_RELEASE_CHECKS;
  const expectedLines = [
    "ReplayCache release: ReplayCache.release(nonce) forgets exactly one tracked nonce — the explicit undo a gateway uses when a verified request's downstream write failed, so the client can retry the same request verbatim instead of minting a fresh nonce; only release a nonce whose request was never executed, because releasing one that already ran reopens its replay window",
    `ReplayCache release first check("${DEMO_REPLAY_RELEASE_NONCE}") on a fresh cache (injected clock pinned at ${DEMO_CREATED}): returned ${c0} (a fresh nonce, recorded — a miss), has("${DEMO_REPLAY_RELEASE_NONCE}") = ${DEMO_REPLAY_RELEASE_HAS_BEFORE} (the nonce is tracked), stats() = ${fmt(DEMO_REPLAY_RELEASE_STATS_BEFORE)}`,
    `ReplayCache release release("${DEMO_REPLAY_RELEASE_NONCE}"): returned ${DEMO_REPLAY_RELEASE_RELEASED} (the nonce is forgotten), has("${DEMO_REPLAY_RELEASE_NONCE}") = ${DEMO_REPLAY_RELEASE_HAS_AFTER} (no longer tracked), stats() = ${fmt(DEMO_REPLAY_RELEASE_STATS_AFTER_RELEASE)} (size dropped by one, the counters are untouched)`,
    `ReplayCache release check("${DEMO_REPLAY_RELEASE_NONCE}") after release: returned ${c1} (the same nonce is first-seen again — recorded anew), stats() = ${fmt(DEMO_REPLAY_RELEASE_STATS_AFTER_RECHECK)} (a second miss recorded)`,
    `ReplayCache release release("${DEMO_REPLAY_RELEASE_UNSEEN_NONCE}") of a nonce never seen: returned ${DEMO_REPLAY_RELEASE_UNSEEN_RELEASED} (nothing to forget), stats() = ${fmt(DEMO_REPLAY_RELEASE_STATS_AFTER_UNSEEN)} (unchanged)`,
    `ReplayCache release release("") of an illegal nonce: rejected (${DEMO_REPLAY_RELEASE_INVALID_NONCE_ERROR}) — an empty or non-string nonce is a configuration error, never a silent no-op`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 6), expectedLines);
  // The max-age segment follows the release segment.
  const maxAgeIdx = lines.findIndex((l) => l.startsWith("Maximum signature age:"));
  assert.ok(headerIdx !== -1 && maxAgeIdx !== -1 && headerIdx < maxAgeIdx);
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("ReplayCache release:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 6), lines.slice(headerIdx, headerIdx + 6));
});

test("demo max-age segment caps a dated signature at maxSignatureAgeSec (within/boundary ok, past-cap SIGNATURE_TOO_OLD, undated bypass)", async () => {
  const {
    maxAgeSigned,
    maxAgeWithinVerification,
    maxAgeBoundaryVerification,
    maxAgeTooOldVerification,
    maxAgeNoCreatedSigned,
    maxAgeNoCreatedVerification,
  } = await runDemo();
  assert.equal(DEMO_MAX_AGE_SEC, 300);
  assert.equal(DEMO_MAX_AGE_KEY_ID, "demo-max-age-key-1");
  assert.deepEqual(DEMO_MAX_AGE_COVERED_COMPONENTS, ["@method", "@authority", "@path"]);
  assert.equal(DEMO_MAX_AGE_WITHIN_AT_SEC, DEMO_CREATED + 60);
  assert.equal(DEMO_MAX_AGE_BOUNDARY_AT_SEC, DEMO_CREATED + DEMO_MAX_AGE_SEC);
  assert.equal(DEMO_MAX_AGE_TOO_OLD_AT_SEC, DEMO_CREATED + DEMO_MAX_AGE_SEC + 1);
  assert.equal(DEMO_MAX_AGE_TOO_OLD_CODE, "SIGNATURE_TOO_OLD");
  assert.equal(DEMO_MAX_AGE_NO_CREATED_EXPIRES, DEMO_CREATED + 3600);
  assert.equal(maxAgeWithinVerification.ok, true);
  assert.equal(maxAgeBoundaryVerification.ok, true);
  assert.equal(maxAgeTooOldVerification.ok, false);
  assert.equal(maxAgeTooOldVerification.code, DEMO_MAX_AGE_TOO_OLD_CODE);
  assert.equal(maxAgeNoCreatedVerification.ok, true);
  // The dated signature carries created and no expires; the
  // hand-built one carries expires and no created.
  assert.match(maxAgeSigned.headers["signature-input"], /created=1700000000/);
  assert.doesNotMatch(maxAgeSigned.headers["signature-input"], /expires=/);
  assert.doesNotMatch(maxAgeNoCreatedSigned.headers["signature-input"], /created=/);
  assert.match(maxAgeNoCreatedSigned.headers["signature-input"], /expires=1700003600/);
  // Independent re-verification against a fresh key pair driven
  // directly (the same age semantics test/signatureMaxAge.test.ts
  // pins): age exactly at the cap passes, one second past fails.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const direct = signRequest(
    { method: "POST", url: "https://api.example.com/v1/payments", headers: {} },
    { keyId: DEMO_MAX_AGE_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CREATED, coveredComponents: [...DEMO_MAX_AGE_COVERED_COMPONENTS] },
  );
  assert.equal(verifyRequest(direct, { key: publicKey, now: DEMO_MAX_AGE_BOUNDARY_AT_SEC, maxSignatureAgeSec: DEMO_MAX_AGE_SEC }).ok, true);
  const directOld = verifyRequest(direct, { key: publicKey, now: DEMO_MAX_AGE_TOO_OLD_AT_SEC, maxSignatureAgeSec: DEMO_MAX_AGE_SEC });
  assert.equal(directOld.ok, false);
  assert.equal(directOld.code, "SIGNATURE_TOO_OLD");
});

test("demo lines contain the max-age segment (within, past-cap rejection, boundary, undated bypass, followed by the clock-tolerance segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Maximum signature age: verifyRequest's opt-in maxSignatureAgeSec caps/);
  const headerIdx = lines.findIndex((l) => l.startsWith("Maximum signature age:"));
  const clearIdx = lines.findIndex((l) => l.startsWith("ReplayCache clear:"));
  assert.ok(clearIdx !== -1 && headerIdx !== -1 && clearIdx < headerIdx);
  const expectedLines = [
    "Maximum signature age: verifyRequest's opt-in maxSignatureAgeSec caps how old a signature's created may be — a signature with created but no expires would otherwise verify forever, so the receiver bounds its age itself",
    `Maximum signature age within the cap: signature created at ${DEMO_CREATED} verified at ${DEMO_MAX_AGE_WITHIN_AT_SEC} (age ${DEMO_MAX_AGE_WITHIN_AT_SEC - DEMO_CREATED}s, maxSignatureAgeSec=${DEMO_MAX_AGE_SEC}): OK (label sig1, keyid="${DEMO_MAX_AGE_KEY_ID}", alg="ed25519")`,
    `Maximum signature age past the cap: signature created at ${DEMO_CREATED} verified at ${DEMO_MAX_AGE_TOO_OLD_AT_SEC} (age ${DEMO_MAX_AGE_TOO_OLD_AT_SEC - DEMO_CREATED}s, maxSignatureAgeSec=${DEMO_MAX_AGE_SEC}): FAILED (code SIGNATURE_TOO_OLD: signature is too old: created ${DEMO_MAX_AGE_TOO_OLD_AT_SEC - DEMO_CREATED}s ago, older than maxSignatureAgeSec=${DEMO_MAX_AGE_SEC})`,
    `Maximum signature age at the boundary: signature created at ${DEMO_CREATED} verified at ${DEMO_MAX_AGE_BOUNDARY_AT_SEC} (age exactly ${DEMO_MAX_AGE_SEC}s): OK (the age check is a strict >, so exactly-at-the-cap still verifies)`,
    `Maximum signature age without created: a hand-built signature carrying no created (expires=${DEMO_MAX_AGE_NO_CREATED_EXPIRES} only) verified at ${DEMO_MAX_AGE_TOO_OLD_AT_SEC} under the same cap: OK (no created bypasses the age check entirely — pair with requireCreated to mandate one)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), expectedLines);
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(lines[headerIdx + 6].startsWith("Clock tolerance:"));
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("Maximum signature age:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 5), lines.slice(headerIdx, headerIdx + 5));
});

test("demo clock-tolerance segment shows skew/grace contrasts (wide ok, narrow rejected, defaults pinned)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_CLOCK_SKEW_SEC, 180);
  assert.equal(DEMO_CLOCK_SKEW_NARROW_SEC, 90);
  assert.equal(DEMO_CLOCK_DEFAULT_SKEW_SEC, 60);
  assert.equal(DEMO_CLOCK_EXPIRED_GRACE_SEC, 60);
  assert.equal(DEMO_CLOCK_EXPIRED_NARROW_GRACE_SEC, 20);
  assert.equal(DEMO_CLOCK_DEFAULT_GRACE_SEC, 0);
  assert.equal(DEMO_CLOCK_TOLERANCE_KEY_ID, "demo-clock-tolerance-key-1");
  assert.deepEqual(DEMO_CLOCK_TOLERANCE_COVERED_COMPONENTS, ["@method", "@authority", "@path"]);
  assert.equal(DEMO_CLOCK_FUTURE_CREATED, DEMO_CREATED + 120);
  assert.equal(DEMO_CLOCK_NEAR_FUTURE_CREATED, DEMO_CREATED + 30);
  assert.equal(DEMO_CLOCK_EXPIRES, DEMO_CREATED + 100);
  assert.equal(DEMO_CLOCK_EXPIRED_AT_SEC, DEMO_CREATED + 130);
  assert.equal(DEMO_CLOCK_DEFAULT_EXPIRED_AT_SEC, DEMO_CREATED + 101);
  assert.equal(DEMO_CLOCK_SKEW_CODE, "CREATED_IN_FUTURE");
  assert.equal(DEMO_CLOCK_EXPIRED_CODE, "EXPIRED");
  assert.equal(r.clockToleranceSkewWithinVerification.ok, true);
  assert.equal(r.clockToleranceSkewBeyondVerification.ok, false);
  assert.equal(r.clockToleranceSkewBeyondVerification.code, DEMO_CLOCK_SKEW_CODE);
  assert.equal(r.clockToleranceSkewDefaultWithinVerification.ok, true);
  assert.equal(r.clockToleranceSkewDefaultBeyondVerification.ok, false);
  assert.equal(r.clockToleranceSkewDefaultBeyondVerification.code, DEMO_CLOCK_SKEW_CODE);
  assert.equal(r.clockToleranceExpiredWithinGraceVerification.ok, true);
  assert.equal(r.clockToleranceExpiredBeyondGraceVerification.ok, false);
  assert.equal(r.clockToleranceExpiredBeyondGraceVerification.code, DEMO_CLOCK_EXPIRED_CODE);
  assert.equal(r.clockToleranceExpiredDefaultVerification.ok, false);
  assert.equal(r.clockToleranceExpiredDefaultVerification.code, DEMO_CLOCK_EXPIRED_CODE);
  assert.match(r.clockToleranceFutureSigned.headers["signature-input"], /created=1700000120/);
  assert.match(r.clockToleranceNearFutureSigned.headers["signature-input"], /created=1700000030/);
  assert.match(r.clockToleranceExpiredSigned.headers["signature-input"], /expires=1700000100/);
  // Independent re-verification with a fresh key pair (same semantics test/freshness.test.ts pins)
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const direct = signRequest(
    { method: "POST", url: "https://api.example.com/v1/payments", headers: {} },
    { keyId: DEMO_CLOCK_TOLERANCE_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CLOCK_FUTURE_CREATED, coveredComponents: [...DEMO_CLOCK_TOLERANCE_COVERED_COMPONENTS] },
  );
  assert.equal(verifyRequest(direct, { key: publicKey, now: DEMO_CREATED, clockSkewToleranceSec: DEMO_CLOCK_SKEW_SEC }).ok, true);
  const directBeyond = verifyRequest(direct, { key: publicKey, now: DEMO_CREATED, clockSkewToleranceSec: DEMO_CLOCK_SKEW_NARROW_SEC });
  assert.equal(directBeyond.ok, false);
  assert.equal(directBeyond.code, "CREATED_IN_FUTURE");
});

test("demo lines contain the clock-tolerance segment (skew within/beyond/default, grace within/beyond/default, followed by the Node trailers segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Clock tolerance: verifyRequest's clockSkewToleranceSec tolerates/);
  const headerIdx = lines.findIndex((l) => l.startsWith("Clock tolerance:"));
  const maxAgeIdx = lines.findIndex((l) => l.startsWith("Maximum signature age:"));
  assert.ok(maxAgeIdx !== -1 && headerIdx !== -1 && maxAgeIdx < headerIdx);
  const expectedLines = [
    "Clock tolerance: verifyRequest's clockSkewToleranceSec tolerates a signer clock running ahead and expiredToleranceSec grants a grace window past expires — both default to strict-ish values (skew 60s, grace 0) when no option is passed",
    `Clock skew within tolerance: signature created at ${DEMO_CLOCK_FUTURE_CREATED} verified at ${DEMO_CREATED} (skew ${DEMO_CLOCK_FUTURE_CREATED - DEMO_CREATED}s, clockSkewToleranceSec=${DEMO_CLOCK_SKEW_SEC}): OK (label sig1, keyid="${DEMO_CLOCK_TOLERANCE_KEY_ID}", alg="ed25519")`,
    `Clock skew beyond tolerance: signature created at ${DEMO_CLOCK_FUTURE_CREATED} verified at ${DEMO_CREATED} (skew ${DEMO_CLOCK_FUTURE_CREATED - DEMO_CREATED}s, clockSkewToleranceSec=${DEMO_CLOCK_SKEW_NARROW_SEC}): FAILED (code CREATED_IN_FUTURE: signature created in the future (clock skew))`,
    `Clock skew default within: signature created at ${DEMO_CLOCK_NEAR_FUTURE_CREATED} verified at ${DEMO_CREATED} (skew ${DEMO_CLOCK_NEAR_FUTURE_CREATED - DEMO_CREATED}s, no clockSkewToleranceSec passed — default ${DEMO_CLOCK_DEFAULT_SKEW_SEC}s): OK (label sig1, keyid="${DEMO_CLOCK_TOLERANCE_KEY_ID}", alg="ed25519")`,
    `Clock skew default beyond: signature created at ${DEMO_CLOCK_FUTURE_CREATED} verified at ${DEMO_CREATED} (skew ${DEMO_CLOCK_FUTURE_CREATED - DEMO_CREATED}s, no clockSkewToleranceSec passed — default ${DEMO_CLOCK_DEFAULT_SKEW_SEC}s): FAILED (code CREATED_IN_FUTURE: signature created in the future (clock skew))`,
    `Expired within grace: signature expired at ${DEMO_CLOCK_EXPIRES} verified at ${DEMO_CLOCK_EXPIRED_AT_SEC} (${DEMO_CLOCK_EXPIRED_AT_SEC - DEMO_CLOCK_EXPIRES}s past expires, expiredToleranceSec=${DEMO_CLOCK_EXPIRED_GRACE_SEC}): OK (label sig1, keyid="${DEMO_CLOCK_TOLERANCE_KEY_ID}", alg="ed25519")`,
    `Expired beyond grace: signature expired at ${DEMO_CLOCK_EXPIRES} verified at ${DEMO_CLOCK_EXPIRED_AT_SEC} (${DEMO_CLOCK_EXPIRED_AT_SEC - DEMO_CLOCK_EXPIRES}s past expires, expiredToleranceSec=${DEMO_CLOCK_EXPIRED_NARROW_GRACE_SEC}): FAILED (code EXPIRED: signature expired)`,
    `Expired default (no grace): signature expired at ${DEMO_CLOCK_EXPIRES} verified at ${DEMO_CLOCK_DEFAULT_EXPIRED_AT_SEC} (${DEMO_CLOCK_DEFAULT_EXPIRED_AT_SEC - DEMO_CLOCK_EXPIRES}s past expires, no expiredToleranceSec passed — default ${DEMO_CLOCK_DEFAULT_GRACE_SEC}): FAILED (code EXPIRED: signature expired)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 8), expectedLines);
  assert.equal(lines[headerIdx + 8], "");
  assert.ok(lines[headerIdx + 9].startsWith("Node trailers:"));
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("Clock tolerance:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 8), lines.slice(headerIdx, headerIdx + 8));
});

test("demo Node trailers segment normalizes parsed/raw/no trailers and verifies a ;tr round-trip", async () => {
  const r = await runDemo();
  assert.equal(DEMO_NODE_TRAILERS_KEY_ID, "demo-node-trailers-key-1");
  assert.equal(DEMO_NODE_TRAILERS_NONCE, "demo-nonce-node-trailers-001");
  assert.equal(DEMO_NODE_TRAILERS_HOST, "hooks.example.com");
  assert.equal(DEMO_NODE_TRAILERS_URL, `https://${DEMO_NODE_TRAILERS_HOST}/webhook`);
  assert.equal(DEMO_NODE_TRAILERS_BODY, "hello");
  assert.deepEqual(DEMO_NODE_TRAILERS_COVERED_COMPONENTS, ["@method", "@authority", "@path", "x-checksum;tr"]);
  assert.deepEqual(DEMO_NODE_TRAILERS_PARSED, { "x-checksum": "trailer-value", "x-dup": "alpha, beta" });
  assert.deepEqual(DEMO_NODE_TRAILERS_RAW, { "x-checksum": "trailer-value", "x-dup": "a, b" });
  assert.deepEqual(DEMO_NODE_TRAILERS_ROUNDTRIP, { "x-checksum": "trailer-value" });
  assert.deepEqual(r.nodeTrailersParsed.trailers, DEMO_NODE_TRAILERS_PARSED);
  assert.deepEqual(r.nodeTrailersRaw.trailers, DEMO_NODE_TRAILERS_RAW);
  assert.equal(r.nodeTrailersNone.trailers, undefined);
  assert.equal("trailers" in r.nodeTrailersNone, false);
  assert.deepEqual(r.nodeTrailersNormalized.trailers, DEMO_NODE_TRAILERS_ROUNDTRIP);
  assert.equal(r.nodeTrailersVerification.ok, true);
  if (r.nodeTrailersVerification.ok) {
    assert.equal(r.nodeTrailersVerification.keyId, DEMO_NODE_TRAILERS_KEY_ID);
    assert.equal(r.nodeTrailersVerification.alg, "ed25519");
    assert.equal(r.nodeTrailersVerification.nonce, DEMO_NODE_TRAILERS_NONCE);
  }
  assert.match(r.nodeTrailersSigned.headers["signature-input"], /"x-checksum";tr/);
  // Independent round-trip driven directly (the same normalization
  // test/nodeHttpTrailers.test.ts pins): sign a ;tr request with a
  // fresh key pair, rebuild it from a mock message, verify.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const direct = signRequest(
    {
      method: "POST",
      url: DEMO_NODE_TRAILERS_URL,
      headers: { "content-type": "application/json" },
      trailers: { ...DEMO_NODE_TRAILERS_ROUNDTRIP },
      body: DEMO_NODE_TRAILERS_BODY,
    },
    { keyId: DEMO_NODE_TRAILERS_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CREATED, nonce: DEMO_NODE_TRAILERS_NONCE, coveredComponents: [...DEMO_NODE_TRAILERS_COVERED_COMPONENTS] },
  );
  const rebuilt = fromNodeRequest(
    {
      method: "POST",
      url: "/webhook",
      headers: {
        Host: DEMO_NODE_TRAILERS_HOST,
        "Content-Type": "application/json",
        "Signature-Input": direct.headers["signature-input"] as string,
        Signature: direct.headers["signature"] as string,
      },
      trailers: DEMO_NODE_TRAILERS_ROUNDTRIP_INPUT,
      socket: { encrypted: true },
    },
    DEMO_NODE_TRAILERS_BODY,
  );
  assert.deepEqual(rebuilt.trailers, DEMO_NODE_TRAILERS_ROUNDTRIP);
  assert.equal(verifyRequest(rebuilt, { key: publicKey, now: DEMO_CREATED + 60 }).ok, true);
  // Independent raw-precedence check driven directly.
  const rawDirect = fromNodeRequest({
    method: "POST",
    url: "/webhook",
    headers: { host: DEMO_NODE_TRAILERS_HOST },
    trailers: DEMO_NODE_TRAILERS_STALE_PARSED,
    rawTrailers: [...DEMO_NODE_TRAILERS_RAW_INPUT],
  });
  assert.deepEqual(rawDirect.trailers, DEMO_NODE_TRAILERS_RAW);
});

test("demo lines contain the Node trailers segment (parsed, raw precedence, no trailers, round-trip, followed by the application-tag segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Node trailers: fromNodeRequest normalizes/);
  const headerIdx = lines.findIndex((l) => l.startsWith("Node trailers:"));
  const clockIdx = lines.findIndex((l) => l.startsWith("Clock tolerance:"));
  assert.ok(clockIdx !== -1 && headerIdx !== -1 && clockIdx < headerIdx);
  const expectedLines = [
    "Node trailers: fromNodeRequest normalizes a message's trailers with the header conventions — names lowercased, multi-value fields trimmed and joined with \", \" — a non-empty rawTrailers wins over the parsed trailers object, and a message with no trailers gains no trailers field at all",
    `Parsed trailers ${JSON.stringify(DEMO_NODE_TRAILERS_PARSED_INPUT)}: normalized to ${JSON.stringify(DEMO_NODE_TRAILERS_PARSED)}`,
    `Raw trailers ${JSON.stringify(DEMO_NODE_TRAILERS_RAW_INPUT)} over a stale parsed trailers object (${JSON.stringify(DEMO_NODE_TRAILERS_STALE_PARSED)}): normalized to ${JSON.stringify(DEMO_NODE_TRAILERS_RAW)} (rawTrailers takes precedence, duplicate raw names merged)`,
    `No trailers: normalized trailers is undefined and "trailers" in the normalized request is false (no trailers field is attached)`,
    `Trailer-covered verification: OK (label sig1, keyid="${DEMO_NODE_TRAILERS_KEY_ID}", alg="ed25519", nonce="${DEMO_NODE_TRAILERS_NONCE}")`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), expectedLines);
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(lines[headerIdx + 6].startsWith("Application tag binding:"));
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("Node trailers:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 5), lines.slice(headerIdx, headerIdx + 5));
});

test("demo application-tag segment pins expectedTag (match passes, other tag and no tag rejected, unpinned unchanged)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_EXPECTED_TAG_KEY_ID, "demo-expected-tag-key-1");
  assert.equal(DEMO_EXPECTED_TAG_NONCE, "demo-nonce-expected-tag-001");
  assert.equal(DEMO_EXPECTED_TAG_URL, "https://api.example.com/v1/webhooks");
  assert.equal(DEMO_EXPECTED_TAG_BODY, "{}");
  assert.equal(DEMO_EXPECTED_TAG, "payment-webhook-v1");
  assert.equal(DEMO_EXPECTED_TAG_OTHER_TAG, "admin-api-v1");
  assert.equal(DEMO_EXPECTED_TAG_MISMATCH_REASON, 'tag mismatch: expected "payment-webhook-v1", got "admin-api-v1"');
  assert.equal(DEMO_EXPECTED_TAG_MISSING_REASON, 'tag mismatch: expected "payment-webhook-v1", got no tag');
  assert.match(r.expectedTagSigned.headers["signature-input"], /;tag="payment-webhook-v1"/);
  assert.match(r.expectedTagMismatchSigned.headers["signature-input"], /;tag="admin-api-v1"/);
  assert.ok(!/;tag=/.test(r.expectedTagMissingSigned.headers["signature-input"]));
  assert.equal(r.expectedTagMatchVerification.ok, true);
  assert.equal(r.expectedTagMatchVerification.tag, DEMO_EXPECTED_TAG);
  assert.equal(r.expectedTagMismatchVerification.ok, false);
  assert.equal(r.expectedTagMismatchVerification.code, "TAG_MISMATCH");
  assert.equal(r.expectedTagMismatchVerification.reason, DEMO_EXPECTED_TAG_MISMATCH_REASON);
  assert.equal(r.expectedTagMismatchVerification.tag, DEMO_EXPECTED_TAG_OTHER_TAG);
  assert.equal(r.expectedTagMissingVerification.ok, false);
  assert.equal(r.expectedTagMissingVerification.code, "TAG_MISMATCH");
  assert.equal(r.expectedTagMissingVerification.reason, DEMO_EXPECTED_TAG_MISSING_REASON);
  assert.equal(r.expectedTagMissingVerification.tag, undefined);
  assert.equal(r.expectedTagUnsetVerification.ok, true);
  assert.equal(r.expectedTagUnsetVerification.tag, DEMO_EXPECTED_TAG);
  // Independent checks driven directly (the same tag semantics
  // test/tag.test.ts pins): a fresh key pair, the pinned tag
  // passes, the other protocol's tag and a missing tag are
  // rejected with the pinned reasons.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const req = { method: "POST", url: DEMO_EXPECTED_TAG_URL, headers: {}, body: DEMO_EXPECTED_TAG_BODY };
  const directTagged = signRequest(req, { keyId: DEMO_EXPECTED_TAG_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CREATED, nonce: DEMO_EXPECTED_TAG_NONCE, tag: DEMO_EXPECTED_TAG });
  const directOther = signRequest(req, { keyId: DEMO_EXPECTED_TAG_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CREATED, nonce: DEMO_EXPECTED_TAG_NONCE, tag: DEMO_EXPECTED_TAG_OTHER_TAG });
  const directUntagged = signRequest(req, { keyId: DEMO_EXPECTED_TAG_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CREATED, nonce: DEMO_EXPECTED_TAG_NONCE });
  assert.equal(verifyRequest(directTagged, { key: publicKey, now: DEMO_CREATED + 60, expectedTag: DEMO_EXPECTED_TAG }).ok, true);
  const directMismatch = verifyRequest(directOther, { key: publicKey, now: DEMO_CREATED + 60, expectedTag: DEMO_EXPECTED_TAG });
  assert.equal(directMismatch.ok, false);
  assert.equal(directMismatch.code, "TAG_MISMATCH");
  assert.equal(directMismatch.reason, DEMO_EXPECTED_TAG_MISMATCH_REASON);
  const directMissing = verifyRequest(directUntagged, { key: publicKey, now: DEMO_CREATED + 60, expectedTag: DEMO_EXPECTED_TAG });
  assert.equal(directMissing.ok, false);
  assert.equal(directMissing.code, "TAG_MISMATCH");
  assert.equal(directMissing.reason, DEMO_EXPECTED_TAG_MISSING_REASON);
  assert.equal(verifyRequest(directTagged, { key: publicKey, now: DEMO_CREATED + 60 }).ok, true);
});

test("demo lines contain the application-tag segment (match, mismatch, missing, unpinned, closing the demo)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Application tag binding: verifyRequest's expectedTag pins/);
  const headerIdx = lines.findIndex((l) => l.startsWith("Application tag binding:"));
  const trailersIdx = lines.findIndex((l) => l.startsWith("Node trailers:"));
  assert.ok(trailersIdx !== -1 && headerIdx !== -1 && trailersIdx < headerIdx);
  const expectedLines = [
    "Application tag binding: verifyRequest's expectedTag pins the application protocol a signature was minted for (RFC 9421 §2.3) — the tag check runs after the cryptographic check passes, so a signature minted for another protocol is rejected even when it shares the same key",
    `Expected tag match: signature with tag "${DEMO_EXPECTED_TAG}" verified with expectedTag "${DEMO_EXPECTED_TAG}": OK (label sig1, keyid="${DEMO_EXPECTED_TAG_KEY_ID}", alg="ed25519", nonce="${DEMO_EXPECTED_TAG_NONCE}", tag="${DEMO_EXPECTED_TAG}")`,
    `Expected tag mismatch: signature with tag "${DEMO_EXPECTED_TAG_OTHER_TAG}" verified with expectedTag "${DEMO_EXPECTED_TAG}": FAILED (code TAG_MISMATCH: ${DEMO_EXPECTED_TAG_MISMATCH_REASON})`,
    `Expected tag missing: signature with no tag verified with expectedTag "${DEMO_EXPECTED_TAG}": FAILED (code TAG_MISMATCH: ${DEMO_EXPECTED_TAG_MISSING_REASON})`,
    `No expectedTag pinned: the same signature with tag "${DEMO_EXPECTED_TAG}" verified without the option: OK (label sig1, keyid="${DEMO_EXPECTED_TAG_KEY_ID}", alg="ed25519", nonce="${DEMO_EXPECTED_TAG_NONCE}", tag="${DEMO_EXPECTED_TAG}") (no check is made — backwards compatible)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), expectedLines);
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(lines[headerIdx + 6].startsWith("Required tag:"));
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("Application tag binding:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 5), lines.slice(headerIdx, headerIdx + 5));
});

test("demo required-tag segment pins requireTag (missing rejected, unset unchanged, tagged passes)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_REQUIRE_TAG_KEY_ID, "demo-require-tag-key-1");
  assert.equal(DEMO_REQUIRE_TAG_NONCE, "demo-nonce-require-tag-001");
  assert.equal(DEMO_REQUIRE_TAG_URL, "https://api.example.com/v1/webhooks");
  assert.equal(DEMO_REQUIRE_TAG_BODY, "{}");
  assert.equal(DEMO_REQUIRE_TAG, "payment-webhook-v1");
  assert.equal(DEMO_REQUIRE_TAG_MISSING_REASON, "signature carries no `tag` but requireTag is set");
  assert.ok(!/;tag=/.test(r.requireTagMissingSigned.headers["signature-input"]));
  assert.match(r.requireTagTaggedSigned.headers["signature-input"], /;tag="payment-webhook-v1"/);
  assert.equal(r.requireTagMissingVerification.ok, false);
  assert.equal(r.requireTagMissingVerification.code, "MISSING_TAG");
  assert.equal(r.requireTagMissingVerification.reason, DEMO_REQUIRE_TAG_MISSING_REASON);
  assert.equal(r.requireTagMissingVerification.tag, undefined);
  assert.equal(r.requireTagUnsetVerification.ok, true);
  assert.equal(r.requireTagUnsetVerification.tag, undefined);
  assert.equal(r.requireTagTaggedVerification.ok, true);
  assert.equal(r.requireTagTaggedVerification.tag, DEMO_REQUIRE_TAG);
  // Independent checks driven directly (the same require-tag
  // semantics test/requireTag.test.ts pins): a fresh key pair,
  // the untagged signature is rejected with the pinned code
  // and reason, verifies with no option set, and the tagged
  // one passes with the option set.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const req = { method: "POST", url: DEMO_REQUIRE_TAG_URL, headers: {}, body: DEMO_REQUIRE_TAG_BODY };
  const directUntagged = signRequest(req, { keyId: DEMO_REQUIRE_TAG_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CREATED, nonce: DEMO_REQUIRE_TAG_NONCE });
  const directTagged = signRequest(req, { keyId: DEMO_REQUIRE_TAG_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CREATED, nonce: DEMO_REQUIRE_TAG_NONCE, tag: DEMO_REQUIRE_TAG });
  const directMissing = verifyRequest(directUntagged, { key: publicKey, now: DEMO_CREATED + 60, requireTag: true });
  assert.equal(directMissing.ok, false);
  assert.equal(directMissing.code, "MISSING_TAG");
  assert.equal(directMissing.reason, DEMO_REQUIRE_TAG_MISSING_REASON);
  assert.equal(verifyRequest(directUntagged, { key: publicKey, now: DEMO_CREATED + 60 }).ok, true);
  assert.equal(verifyRequest(directTagged, { key: publicKey, now: DEMO_CREATED + 60, requireTag: true }).ok, true);
});

test("demo lines contain the required-tag segment (missing, unset, tagged, closing the demo)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Required tag: verifyRequest's requireTag option demands/);
  const headerIdx = lines.findIndex((l) => l.startsWith("Required tag:"));
  const tagIdx = lines.findIndex((l) => l.startsWith("Application tag binding:"));
  assert.ok(tagIdx !== -1 && headerIdx !== -1 && tagIdx < headerIdx);
  const expectedLines = [
    "Required tag: verifyRequest's requireTag option demands that a signature carry a tag at all, without pinning its value — the presence counterpart to expectedTag's value pin (RFC 9421 §2.3), with requireTagByLabel as the per-label form — the check runs after the cryptographic check passes, so a forged tag-less signature is still reported as a signature failure rather than a policy violation",
    `Tag missing: signature with no tag verified with requireTag: FAILED (code MISSING_TAG: ${DEMO_REQUIRE_TAG_MISSING_REASON})`,
    `No requireTag set: the same tag-less signature verified without the option: OK (label sig1, keyid="${DEMO_REQUIRE_TAG_KEY_ID}", alg="ed25519", nonce="${DEMO_REQUIRE_TAG_NONCE}") (no check is made — backwards compatible)`,
    `Tag present: signature with tag "${DEMO_REQUIRE_TAG}" verified with requireTag: OK (label sig1, keyid="${DEMO_REQUIRE_TAG_KEY_ID}", alg="ed25519", nonce="${DEMO_REQUIRE_TAG_NONCE}", tag="${DEMO_REQUIRE_TAG}") (presence only — any non-empty tag passes, the value pin is expectedTag's job)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), expectedLines);
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(lines[headerIdx + 5].startsWith("Alg fallback inference:"));
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("Required tag:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 4), lines.slice(headerIdx, headerIdx + 4));
});

test("demo alg-fallback segment pins algFallback infer (inferred passes, legacy default fails, incompatible and uninferrable throw)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_ALG_FALLBACK_LABEL, "sig-b25");
  assert.equal(DEMO_ALG_FALLBACK_KEY_ID, "test-shared-secret");
  assert.equal(DEMO_ALG_FALLBACK_URL, "http://example.com/foo?param=Value&Pet=dog");
  assert.equal(DEMO_ALG_FALLBACK_DATE, "Tue, 20 Apr 2021 02:07:55 GMT");
  assert.equal(DEMO_ALG_FALLBACK_SIGNATURE_INPUT, 'sig-b25=("date" "@authority" "content-type");created=1618884473;keyid="test-shared-secret"');
  assert.ok(!DEMO_ALG_FALLBACK_SIGNATURE_INPUT.includes("alg="));
  assert.equal(DEMO_ALG_FALLBACK_SIGNATURE, "sig-b25=:pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=:");
  assert.equal(DEMO_ALG_FALLBACK_INFERRED_ALG, "hmac-sha256");
  assert.equal(DEMO_ALG_FALLBACK_DEFAULT_CODE, "VERIFICATION_ERROR");
  assert.equal(DEMO_ALG_FALLBACK_INCOMPATIBLE_ERROR, 'verifyRequest: wire alg "ed25519" is incompatible with the configured key (a secret (symmetric) key) — pass a matching key or remove the algFallback "infer" opt-in');
  assert.equal(DEMO_ALG_FALLBACK_UNINFERRABLE_ERROR, 'verifyRequest: algFallback "infer" cannot infer an algorithm for an asymmetric ec key (secp256k1) — supported key shapes are secret keys (hmac-sha256), ed25519 keys, P-256 (prime256v1) EC keys, P-384 (secp384r1) EC keys, P-521 (secp521r1) EC keys, and RSA keys (rsa-pss-sha512)');
  assert.equal(r.algFallbackWire.headers["signature-input"], DEMO_ALG_FALLBACK_SIGNATURE_INPUT);
  assert.equal(r.algFallbackWire.headers["signature"], DEMO_ALG_FALLBACK_SIGNATURE);
  assert.equal(r.algFallbackInferVerification.ok, true);
  assert.equal(r.algFallbackInferVerification.alg, DEMO_ALG_FALLBACK_INFERRED_ALG);
  assert.equal(r.algFallbackInferVerification.keyId, DEMO_ALG_FALLBACK_KEY_ID);
  assert.equal(r.algFallbackInferVerification.label, DEMO_ALG_FALLBACK_LABEL);
  assert.equal(r.algFallbackDefaultVerification.ok, false);
  assert.equal(r.algFallbackDefaultVerification.code, DEMO_ALG_FALLBACK_DEFAULT_CODE);
  assert.equal(r.algFallbackIncompatibleError, DEMO_ALG_FALLBACK_INCOMPATIBLE_ERROR);
  assert.equal(r.algFallbackUninferrableError, DEMO_ALG_FALLBACK_UNINFERRABLE_ERROR);
  // Independent checks driven directly (the same inference
  // semantics test/algFallback.test.ts pins): the B.2.5 wire
  // verifies under infer, fails under the legacy default,
  // and both configuration errors throw verbatim.
  const secret = secretKey(Buffer.from(DEMO_ALG_FALLBACK_SECRET_B64, "base64"));
  const directInfer = verifyRequest(r.algFallbackWire, { key: secret, label: DEMO_ALG_FALLBACK_LABEL, algFallback: "infer" });
  assert.equal(directInfer.ok, true);
  assert.equal(directInfer.alg, "hmac-sha256");
  const directDefault = verifyRequest(r.algFallbackWire, { key: secret, label: DEMO_ALG_FALLBACK_LABEL });
  assert.equal(directDefault.ok, false);
  assert.equal(directDefault.code, "VERIFICATION_ERROR");
  assert.throws(
    () => verifyRequest(r.signed, { key: secretKey(DEMO_GATEWAY_SECRET), algFallback: "infer" }),
    (err: unknown) => err instanceof Error && err.message === DEMO_ALG_FALLBACK_INCOMPATIBLE_ERROR,
  );
  const { publicKey: k1Public } = generateKeyPairSync("ec", { namedCurve: "secp256k1" });
  assert.throws(
    () => verifyRequest(r.algFallbackWire, { key: k1Public, label: DEMO_ALG_FALLBACK_LABEL, algFallback: "infer" }),
    (err: unknown) => err instanceof Error && err.message === DEMO_ALG_FALLBACK_UNINFERRABLE_ERROR,
  );
});

test("demo lines contain the alg-fallback segment (inferred, default, incompatible, uninferrable, closing the demo)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Alg fallback inference: verifyRequest's algFallback "infer" opt-in infers/);
  const headerIdx = lines.findIndex((l) => l.startsWith("Alg fallback inference:"));
  const tagIdx = lines.findIndex((l) => l.startsWith("Application tag binding:"));
  assert.ok(tagIdx !== -1 && headerIdx !== -1 && tagIdx < headerIdx);
  const expectedLines = [
    'Alg fallback inference: verifyRequest\'s algFallback "infer" opt-in infers the algorithm from the verifying key\'s shape when a foreign signature omits the optional alg parameter (RFC 9421 §2.3) — inference is never automatic: without the opt-in a missing alg keeps the legacy ed25519 default, a wire alg that contradicts the key\'s shape throws a configuration error, and so does a key shape with no supported mapping',
    `Inferred alg: RFC 9421 B.2.5 signature with no alg parameter verified with algFallback "infer" against its shared secret: OK (label ${DEMO_ALG_FALLBACK_LABEL}, keyid="${DEMO_ALG_FALLBACK_KEY_ID}", alg="${DEMO_ALG_FALLBACK_INFERRED_ALG}")`,
    `No opt-in: the same no-alg signature verified without algFallback: FAILED (code ${DEMO_ALG_FALLBACK_DEFAULT_CODE}) (the legacy ed25519 default is tried against the secret key and the crypto layer rejects the shape)`,
    `Incompatible wire alg: the main ed25519 signature verified with algFallback "infer" against a secret key: rejected with configuration error "${DEMO_ALG_FALLBACK_INCOMPATIBLE_ERROR}"`,
    `Uninferrable key shape: the same no-alg signature verified with algFallback "infer" against a secp256k1 key: rejected with configuration error "${DEMO_ALG_FALLBACK_UNINFERRABLE_ERROR}"`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), expectedLines);
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(lines[headerIdx + 6].startsWith("Required components:"));
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("Alg fallback inference:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 5), lines.slice(headerIdx, headerIdx + 5));
});

test("demo required-components segment pins requiredComponents (covered passes, missing rejected, case-insensitive passes, malformed throws, unset unchanged)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_REQUIRED_COMPONENTS_KEY_ID, "demo-required-components-key-1");
  assert.equal(DEMO_REQUIRED_COMPONENTS_NONCE, "demo-nonce-required-components-001");
  assert.equal(DEMO_REQUIRED_COMPONENTS_URL, "https://api.example.com/v1/payments");
  assert.equal(DEMO_REQUIRED_COMPONENTS_BODY, '{"amount":100}');
  assert.deepEqual(DEMO_REQUIRED_COMPONENTS_COVERED_COMPONENTS, ["@method", "@path", "content-digest"]);
  assert.deepEqual(DEMO_REQUIRED_COMPONENTS_NARROW_COMPONENTS, ["@method"]);
  assert.deepEqual(DEMO_REQUIRED_COMPONENTS_REQUIRED, ["content-digest", "@method", "@path"]);
  assert.deepEqual(DEMO_REQUIRED_COMPONENTS_MISSING_REQUIRED, ["content-digest"]);
  assert.deepEqual(DEMO_REQUIRED_COMPONENTS_CASE_REQUIRED, ["Content-Digest", "@METHOD"]);
  assert.equal(DEMO_REQUIRED_COMPONENTS_MISSING_CODE, "MISSING_REQUIRED_COMPONENT");
  assert.equal(DEMO_REQUIRED_COMPONENTS_MISSING_REASON, 'signature does not cover required component: "content-digest"');
  assert.deepEqual(DEMO_REQUIRED_COMPONENTS_MALFORMED, ["@method", ""]);
  assert.equal(DEMO_REQUIRED_COMPONENTS_MALFORMED_ERROR, "verifyRequest: `requiredComponents` entries must be non-empty strings, got \"\"");
  assert.match(r.requiredComponentsSigned.headers["signature-input"], /"@method" "@path" "content-digest"/);
  assert.match(r.requiredComponentsNarrowSigned.headers["signature-input"], /\("@method"\)/);
  assert.equal(r.requiredComponentsCoveredVerification.ok, true);
  assert.equal(r.requiredComponentsMissingVerification.ok, false);
  assert.equal(r.requiredComponentsMissingVerification.code, DEMO_REQUIRED_COMPONENTS_MISSING_CODE);
  assert.equal(r.requiredComponentsMissingVerification.reason, DEMO_REQUIRED_COMPONENTS_MISSING_REASON);
  assert.equal(r.requiredComponentsMissingVerification.keyId, DEMO_REQUIRED_COMPONENTS_KEY_ID);
  assert.equal(r.requiredComponentsCaseVerification.ok, true);
  assert.equal(r.requiredComponentsMalformedError, DEMO_REQUIRED_COMPONENTS_MALFORMED_ERROR);
  assert.equal(r.requiredComponentsUnsetVerification.ok, true);
  // Independent checks driven directly (the same coverage
  // semantics test/requiredComponents.test.ts pins): a fresh
  // key pair, the fully covered signature passes, the narrow
  // one is rejected with the pinned reason, differently-cased
  // names pass, the malformed list throws verbatim, and the
  // narrow signature verifies with no option set.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const req = { method: "POST", url: DEMO_REQUIRED_COMPONENTS_URL, headers: {}, body: DEMO_REQUIRED_COMPONENTS_BODY };
  const directFull = signRequest(req, { keyId: DEMO_REQUIRED_COMPONENTS_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CREATED, nonce: DEMO_REQUIRED_COMPONENTS_NONCE, coveredComponents: DEMO_REQUIRED_COMPONENTS_COVERED_COMPONENTS });
  const directNarrow = signRequest(req, { keyId: DEMO_REQUIRED_COMPONENTS_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CREATED, nonce: DEMO_REQUIRED_COMPONENTS_NONCE, coveredComponents: DEMO_REQUIRED_COMPONENTS_NARROW_COMPONENTS });
  assert.equal(verifyRequest(directFull, { key: publicKey, now: DEMO_CREATED + 60, requiredComponents: DEMO_REQUIRED_COMPONENTS_REQUIRED }).ok, true);
  const directMissing = verifyRequest(directNarrow, { key: publicKey, now: DEMO_CREATED + 60, requiredComponents: DEMO_REQUIRED_COMPONENTS_MISSING_REQUIRED });
  assert.equal(directMissing.ok, false);
  assert.equal(directMissing.code, "MISSING_REQUIRED_COMPONENT");
  assert.equal(directMissing.reason, DEMO_REQUIRED_COMPONENTS_MISSING_REASON);
  assert.equal(verifyRequest(directFull, { key: publicKey, now: DEMO_CREATED + 60, requiredComponents: DEMO_REQUIRED_COMPONENTS_CASE_REQUIRED }).ok, true);
  assert.throws(
    () => verifyRequest(directFull, { key: publicKey, now: DEMO_CREATED + 60, requiredComponents: DEMO_REQUIRED_COMPONENTS_MALFORMED }),
    (err: unknown) => err instanceof Error && err.message === DEMO_REQUIRED_COMPONENTS_MALFORMED_ERROR,
  );
  assert.equal(verifyRequest(directNarrow, { key: publicKey, now: DEMO_CREATED + 60 }).ok, true);
});

test("demo lines contain the required-components segment (covered, missing, case-insensitive, malformed, unset, closing the demo)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Required components: verifyRequest's requiredComponents policy requires/);
  const headerIdx = lines.findIndex((l) => l.startsWith("Required components:"));
  const algIdx = lines.findIndex((l) => l.startsWith("Alg fallback inference:"));
  assert.ok(algIdx !== -1 && headerIdx !== -1 && algIdx < headerIdx);
  const expectedLines = [
    'Required components: verifyRequest\'s requiredComponents policy requires a signature to cover the components a verifier depends on — the check runs before any cryptographic work, so a signature covering only "@method" is rejected as a policy violation even though it is cryptographically valid',
    `Fully covered: signature covering "@method", "@path", "content-digest" verified with requiredComponents "content-digest", "@method", "@path": OK (label sig1, keyid="${DEMO_REQUIRED_COMPONENTS_KEY_ID}", alg="ed25519", nonce="${DEMO_REQUIRED_COMPONENTS_NONCE}")`,
    `Missing required component: signature covering only "@method" verified with requiredComponents "content-digest": FAILED (code ${DEMO_REQUIRED_COMPONENTS_MISSING_CODE}: ${DEMO_REQUIRED_COMPONENTS_MISSING_REASON})`,
    `Case-insensitive required names: the fully covered signature verified with requiredComponents "Content-Digest", "@METHOD": OK (label sig1, keyid="${DEMO_REQUIRED_COMPONENTS_KEY_ID}", alg="ed25519", nonce="${DEMO_REQUIRED_COMPONENTS_NONCE}")`,
    `Malformed requiredComponents: the fully covered signature verified with a requiredComponents list containing an empty string: rejected with configuration error "${DEMO_REQUIRED_COMPONENTS_MALFORMED_ERROR}"`,
    `No requiredComponents set: the same "@method"-only signature verified without the option: OK (label sig1, keyid="${DEMO_REQUIRED_COMPONENTS_KEY_ID}", alg="ed25519", nonce="${DEMO_REQUIRED_COMPONENTS_NONCE}") (no check is made — backwards compatible)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 6), expectedLines);
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("Required components:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 6), lines.slice(headerIdx, headerIdx + 6));
});

test("demo required-nonce segment pins requireNonce (nonce present passes, missing rejected, empty rejected, unset unchanged)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_REQUIRE_NONCE_KEY_ID, "demo-require-nonce-key-1");
  assert.equal(DEMO_REQUIRE_NONCE_NONCE, "demo-nonce-require-nonce-001");
  assert.equal(DEMO_REQUIRE_NONCE_URL, "https://api.example.com/v1/payments");
  assert.deepEqual(DEMO_REQUIRE_NONCE_COVERED_COMPONENTS, ["@method", "@authority", "@path"]);
  assert.equal(DEMO_REQUIRE_NONCE_MISSING_CODE, "MISSING_NONCE");
  assert.equal(DEMO_REQUIRE_NONCE_MISSING_REASON, "signature carries no `nonce` but requireNonce is set");
  assert.match(r.requireNonceSigned.headers["signature-input"], /;nonce="demo-nonce-require-nonce-001"/);
  assert.doesNotMatch(r.requireNonceMissingSigned.headers["signature-input"], /;nonce=/);
  assert.match(r.requireNonceEmptySigned.headers["signature-input"], /;nonce=""/);
  assert.equal(r.requireNonceWithNonceVerification.ok, true);
  assert.equal(r.requireNonceWithNonceVerification.nonce, DEMO_REQUIRE_NONCE_NONCE);
  assert.equal(r.requireNonceMissingVerification.ok, false);
  assert.equal(r.requireNonceMissingVerification.code, DEMO_REQUIRE_NONCE_MISSING_CODE);
  assert.equal(r.requireNonceMissingVerification.reason, DEMO_REQUIRE_NONCE_MISSING_REASON);
  assert.equal(r.requireNonceMissingVerification.keyId, DEMO_REQUIRE_NONCE_KEY_ID);
  assert.equal(r.requireNonceEmptyVerification.ok, false);
  assert.equal(r.requireNonceEmptyVerification.code, DEMO_REQUIRE_NONCE_MISSING_CODE);
  assert.equal(r.requireNonceEmptyVerification.reason, DEMO_REQUIRE_NONCE_MISSING_REASON);
  assert.equal(r.requireNonceUnsetVerification.ok, true);
  // Independent checks driven directly (the same require-nonce
  // semantics test/requireNonce.test.ts pins): a fresh key pair,
  // the nonce-carrying signature passes, hand-built nonce-less
  // and empty-nonce signatures are rejected with the pinned
  // reason, and the nonce-less one verifies with no option set.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const req = { method: "POST", url: DEMO_REQUIRE_NONCE_URL, headers: {} };
  const directWithNonce = signRequest(req, { keyId: DEMO_REQUIRE_NONCE_KEY_ID, alg: "ed25519", key: privateKey, created: DEMO_CREATED, nonce: DEMO_REQUIRE_NONCE_NONCE, coveredComponents: DEMO_REQUIRE_NONCE_COVERED_COMPONENTS });
  assert.equal(verifyRequest(directWithNonce, { key: publicKey, now: DEMO_CREATED + 60, requireNonce: true }).ok, true);
  const handBuilt = (params: { keyid: string; alg: "ed25519"; created: number; nonce?: string }) => {
    const base = buildSignatureBase(DEMO_REQUIRE_NONCE_COVERED_COMPONENTS, req, params);
    const sig = edSign(null, Buffer.from(base, "utf8"), privateKey);
    return { method: req.method, url: req.url, headers: { "signature-input": signatureInputValue("sig1", DEMO_REQUIRE_NONCE_COVERED_COMPONENTS, params), signature: `sig1=:${sig.toString("base64")}:` } };
  };
  const directMissing = verifyRequest(handBuilt({ keyid: DEMO_REQUIRE_NONCE_KEY_ID, alg: "ed25519", created: DEMO_CREATED }), { key: publicKey, now: DEMO_CREATED + 60, requireNonce: true });
  assert.equal(directMissing.ok, false);
  assert.equal(directMissing.code, "MISSING_NONCE");
  assert.equal(directMissing.reason, DEMO_REQUIRE_NONCE_MISSING_REASON);
  const directEmpty = verifyRequest(handBuilt({ keyid: DEMO_REQUIRE_NONCE_KEY_ID, alg: "ed25519", created: DEMO_CREATED, nonce: "" }), { key: publicKey, now: DEMO_CREATED + 60, requireNonce: true });
  assert.equal(directEmpty.ok, false);
  assert.equal(directEmpty.code, "MISSING_NONCE");
  assert.equal(verifyRequest(handBuilt({ keyid: DEMO_REQUIRE_NONCE_KEY_ID, alg: "ed25519", created: DEMO_CREATED }), { key: publicKey, now: DEMO_CREATED + 60 }).ok, true);
});

test("demo lines contain the required-nonce segment (present, missing, empty, unset)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Required nonce: verifyRequest's requireNonce option closes/);
  const headerIdx = lines.findIndex((l) => l.startsWith("Required nonce:"));
  const rcIdx = lines.findIndex((l) => l.startsWith("Required components:"));
  assert.ok(rcIdx !== -1 && headerIdx !== -1 && rcIdx < headerIdx);
  const expectedLines = [
    "Required nonce: verifyRequest's requireNonce option closes the replay-cache bypass — the replay store is only consulted for signatures carrying a non-empty nonce, so without the option a nonce-less signature silently skips replay protection even when a cache is configured; with it, the missing nonce is an explicit rejection after the cryptographic check",
    `Nonce present: signature carrying nonce "${DEMO_REQUIRE_NONCE_NONCE}" verified with requireNonce: OK (label sig1, keyid="${DEMO_REQUIRE_NONCE_KEY_ID}", alg="ed25519", nonce="${DEMO_REQUIRE_NONCE_NONCE}")`,
    `Nonce missing: hand-built signature with no nonce verified with requireNonce: FAILED (code ${DEMO_REQUIRE_NONCE_MISSING_CODE}: ${DEMO_REQUIRE_NONCE_MISSING_REASON})`,
    `Nonce empty: hand-built signature with an empty-string nonce verified with requireNonce: FAILED (code ${DEMO_REQUIRE_NONCE_MISSING_CODE}: ${DEMO_REQUIRE_NONCE_MISSING_REASON})`,
    `No requireNonce set: the same nonce-less signature verified without the option: OK (label sig1, keyid="${DEMO_REQUIRE_NONCE_KEY_ID}", alg="ed25519") (no check is made — backwards compatible)`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), expectedLines);
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("Required nonce:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 5), lines.slice(headerIdx, headerIdx + 5));
});

test("demo per-label keyid pinning segment pins expectedKeyIds (all match passes, wrong pin rejects one label, fallback both ways, empty value throws)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_EXPECTED_KEY_IDS_MERCHANT_LABEL, "merchant");
  assert.equal(DEMO_EXPECTED_KEY_IDS_GATEWAY_LABEL, "gateway");
  assert.equal(DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID, "demo-expected-key-ids-merchant-1");
  assert.equal(DEMO_EXPECTED_KEY_IDS_GATEWAY_KEY_ID, "demo-expected-key-ids-gateway-7");
  assert.equal(DEMO_EXPECTED_KEY_IDS_GATEWAY_WRONG_KEY_ID, "demo-expected-key-ids-gateway-other");
  assert.equal(DEMO_EXPECTED_KEY_IDS_URL, "https://api.example.com/v1/payments");
  assert.equal(DEMO_EXPECTED_KEY_IDS_MISMATCH_CODE, "KEYID_MISMATCH");
  assert.equal(DEMO_EXPECTED_KEY_IDS_MISMATCH_REASON, 'keyid mismatch: expected "demo-expected-key-ids-gateway-other", got "demo-expected-key-ids-gateway-7"');
  assert.equal(DEMO_EXPECTED_KEY_IDS_FALLBACK_MISMATCH_REASON, 'keyid mismatch: expected "demo-expected-key-ids-merchant-1", got "demo-expected-key-ids-gateway-7"');
  assert.equal(DEMO_EXPECTED_KEY_IDS_EMPTY_ERROR, 'verifyAllLabels: `expectedKeyIds["merchant"]` must be a non-empty string, got ""');
  assert.match(r.expectedKeyIdsSigned.headers["signature-input"], /merchant=\(/);
  assert.match(r.expectedKeyIdsSigned.headers["signature-input"], /gateway=\(/);
  assert.match(r.expectedKeyIdsSigned.headers["signature-input"], /;keyid="demo-expected-key-ids-merchant-1"/);
  assert.match(r.expectedKeyIdsSigned.headers["signature-input"], /;keyid="demo-expected-key-ids-gateway-7"/);
  assert.equal(r.expectedKeyIdsMatchVerification.length, 2);
  assert.deepEqual(r.expectedKeyIdsMatchVerification.map((x) => [x.label, x.ok, x.keyId]), [[DEMO_EXPECTED_KEY_IDS_MERCHANT_LABEL, true, DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID], [DEMO_EXPECTED_KEY_IDS_GATEWAY_LABEL, true, DEMO_EXPECTED_KEY_IDS_GATEWAY_KEY_ID]]);
  assert.equal(r.expectedKeyIdsMismatchVerification[0].ok, true);
  assert.equal(r.expectedKeyIdsMismatchVerification[1].ok, false);
  assert.equal(r.expectedKeyIdsMismatchVerification[1].code, DEMO_EXPECTED_KEY_IDS_MISMATCH_CODE);
  assert.equal(r.expectedKeyIdsMismatchVerification[1].reason, DEMO_EXPECTED_KEY_IDS_MISMATCH_REASON);
  assert.equal(r.expectedKeyIdsMismatchVerification[1].keyId, DEMO_EXPECTED_KEY_IDS_GATEWAY_KEY_ID);
  assert.equal(r.expectedKeyIdsFallbackVerification.every((x) => x.ok), true);
  assert.equal(r.expectedKeyIdsFallbackMismatchVerification[0].ok, true);
  assert.equal(r.expectedKeyIdsFallbackMismatchVerification[1].ok, false);
  assert.equal(r.expectedKeyIdsFallbackMismatchVerification[1].code, DEMO_EXPECTED_KEY_IDS_MISMATCH_CODE);
  assert.equal(r.expectedKeyIdsFallbackMismatchVerification[1].reason, DEMO_EXPECTED_KEY_IDS_FALLBACK_MISMATCH_REASON);
  assert.equal(r.expectedKeyIdsEmptyError, DEMO_EXPECTED_KEY_IDS_EMPTY_ERROR);
  // Independent checks driven directly (the same per-label
  // pinning semantics test/keyidPinningPerLabel.test.ts pins):
  // two fresh key pairs, a dual-label fixture, the matching
  // map passes, a wrong gateway pin rejects only that label,
  // the missing-label fallback passes, and an empty-string
  // map value throws the pinned configuration error.
  const merchant = generateEd25519KeyPair();
  const gateway = generateEd25519KeyPair();
  const req = { method: "POST", url: DEMO_EXPECTED_KEY_IDS_URL, headers: { "content-type": "application/json" }, body: "{}" };
  const first = signRequest(req, { keyId: DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID, alg: "ed25519", key: merchant.privateKey, created: DEMO_CREATED, label: DEMO_EXPECTED_KEY_IDS_MERCHANT_LABEL });
  const dual = addSignature(first, { keyId: DEMO_EXPECTED_KEY_IDS_GATEWAY_KEY_ID, alg: "ed25519", key: gateway.privateKey, created: DEMO_CREATED, label: DEMO_EXPECTED_KEY_IDS_GATEWAY_LABEL });
  const keys = { merchant: merchant.publicKey, gateway: gateway.publicKey };
  assert.equal(verifyAllLabels(dual, { keys, now: DEMO_CREATED + 60, expectedKeyIds: { merchant: DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID, gateway: DEMO_EXPECTED_KEY_IDS_GATEWAY_KEY_ID } }).every((x) => x.ok), true);
  const directMismatch = verifyAllLabels(dual, { keys, now: DEMO_CREATED + 60, expectedKeyIds: { merchant: DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID, gateway: DEMO_EXPECTED_KEY_IDS_GATEWAY_WRONG_KEY_ID } });
  assert.equal(directMismatch[0].ok, true);
  assert.equal(directMismatch[1].ok, false);
  assert.equal(directMismatch[1].code, "KEYID_MISMATCH");
  assert.equal(directMismatch[1].reason, DEMO_EXPECTED_KEY_IDS_MISMATCH_REASON);
  assert.equal(verifyAllLabels(dual, { keys, now: DEMO_CREATED + 60, expectedKeyId: DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID, expectedKeyIds: { gateway: DEMO_EXPECTED_KEY_IDS_GATEWAY_KEY_ID } }).every((x) => x.ok), true);
  assert.throws(() => verifyAllLabels(dual, { keys, now: DEMO_CREATED + 60, expectedKeyIds: { merchant: "" } }), (e: unknown) => e instanceof Error && e.message === DEMO_EXPECTED_KEY_IDS_EMPTY_ERROR);
});

test("demo lines contain the per-label keyid pinning segment (match, wrong pin, fallback, fallback mismatch, empty value, closing the demo)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Per-label keyid pinning: verifyAllLabels' expectedKeyIds option pins/);
  const headerIdx = lines.findIndex((l) => l.startsWith("Per-label keyid pinning:"));
  const rnIdx = lines.findIndex((l) => l.startsWith("Required nonce:"));
  assert.ok(rnIdx !== -1 && headerIdx !== -1 && rnIdx < headerIdx);
  const expectedLines = [
    "Per-label keyid pinning: verifyAllLabels' expectedKeyIds option pins each label's keyid independently (key-confusion defense when the merchant and the gateway use different key ids) — a label missing from the map falls back to the global expectedKeyId, and a malformed map value is a caller configuration error thrown before any verification runs",
    `All pins match: dual-signed request verified with expectedKeyIds merchant="${DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID}", gateway="${DEMO_EXPECTED_KEY_IDS_GATEWAY_KEY_ID}": merchant OK (label merchant, keyid="${DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID}", alg="ed25519"), gateway OK (label gateway, keyid="${DEMO_EXPECTED_KEY_IDS_GATEWAY_KEY_ID}", alg="ed25519")`,
    `Gateway pin wrong: the same request verified with the gateway label pinned to "${DEMO_EXPECTED_KEY_IDS_GATEWAY_WRONG_KEY_ID}": gateway FAILED (code ${DEMO_EXPECTED_KEY_IDS_MISMATCH_CODE}: ${DEMO_EXPECTED_KEY_IDS_MISMATCH_REASON}), merchant still OK (label merchant, keyid="${DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID}", alg="ed25519")`,
    `Missing label falls back: the same request verified with expectedKeyIds naming only gateway and the global expectedKeyId "${DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID}": merchant OK (label merchant, keyid="${DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID}", alg="ed25519") via the global fallback, gateway OK (label gateway, keyid="${DEMO_EXPECTED_KEY_IDS_GATEWAY_KEY_ID}", alg="ed25519")`,
    `Empty map falls back for every label: the same request verified with an empty expectedKeyIds map and the global expectedKeyId "${DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID}": gateway FAILED (code ${DEMO_EXPECTED_KEY_IDS_MISMATCH_CODE}: ${DEMO_EXPECTED_KEY_IDS_FALLBACK_MISMATCH_REASON}), merchant still OK (label merchant, keyid="${DEMO_EXPECTED_KEY_IDS_MERCHANT_KEY_ID}", alg="ed25519")`,
    `Empty pin value: the same request verified with expectedKeyIds merchant set to an empty string: rejected with configuration error "${DEMO_EXPECTED_KEY_IDS_EMPTY_ERROR}"`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 6), expectedLines);
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("Per-label keyid pinning:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 6), lines.slice(headerIdx, headerIdx + 6));
});

test("demo per-label application-tag pinning segment pins expectedTags (all match passes with tags reported, wrong gateway pin rejects one label, missing label falls back to the global tag)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_EXPECTED_TAGS_MERCHANT_LABEL, "merchant");
  assert.equal(DEMO_EXPECTED_TAGS_GATEWAY_LABEL, "gateway");
  assert.equal(DEMO_EXPECTED_TAGS_MERCHANT_KEY_ID, "demo-expected-tags-merchant-1");
  assert.equal(DEMO_EXPECTED_TAGS_GATEWAY_KEY_ID, "demo-expected-tags-gateway-7");
  assert.equal(DEMO_EXPECTED_TAGS_URL, "https://api.example.com/v1/payments");
  assert.equal(DEMO_EXPECTED_TAGS_MERCHANT_TAG, "payment-initiation-v1");
  assert.equal(DEMO_EXPECTED_TAGS_GATEWAY_TAG, "settlement-webhook-v1");
  assert.equal(DEMO_EXPECTED_TAGS_GATEWAY_WRONG_TAG, "admin-api-v1");
  assert.equal(DEMO_EXPECTED_TAGS_MISMATCH_CODE, "TAG_MISMATCH");
  assert.equal(DEMO_EXPECTED_TAGS_MISMATCH_REASON, 'tag mismatch: expected "admin-api-v1", got "settlement-webhook-v1"');
  assert.match(r.expectedTagsSigned.headers["signature-input"], /merchant=\(/);
  assert.match(r.expectedTagsSigned.headers["signature-input"], /gateway=\(/);
  assert.match(r.expectedTagsSigned.headers["signature-input"], /;tag="payment-initiation-v1"/);
  assert.match(r.expectedTagsSigned.headers["signature-input"], /;tag="settlement-webhook-v1"/);
  assert.equal(r.expectedTagsMatchVerification.length, 2);
  assert.deepEqual(r.expectedTagsMatchVerification.map((x) => [x.label, x.ok, x.tag]), [[DEMO_EXPECTED_TAGS_MERCHANT_LABEL, true, DEMO_EXPECTED_TAGS_MERCHANT_TAG], [DEMO_EXPECTED_TAGS_GATEWAY_LABEL, true, DEMO_EXPECTED_TAGS_GATEWAY_TAG]]);
  assert.equal(r.expectedTagsMismatchVerification[0].ok, true);
  assert.equal(r.expectedTagsMismatchVerification[0].tag, DEMO_EXPECTED_TAGS_MERCHANT_TAG);
  assert.equal(r.expectedTagsMismatchVerification[1].ok, false);
  assert.equal(r.expectedTagsMismatchVerification[1].code, DEMO_EXPECTED_TAGS_MISMATCH_CODE);
  assert.equal(r.expectedTagsMismatchVerification[1].reason, DEMO_EXPECTED_TAGS_MISMATCH_REASON);
  assert.equal(r.expectedTagsMismatchVerification[1].tag, DEMO_EXPECTED_TAGS_GATEWAY_TAG);
  assert.equal(r.expectedTagsFallbackVerification.every((x) => x.ok), true);
  assert.deepEqual(r.expectedTagsFallbackVerification.map((x) => [x.label, x.tag]), [[DEMO_EXPECTED_TAGS_MERCHANT_LABEL, DEMO_EXPECTED_TAGS_MERCHANT_TAG], [DEMO_EXPECTED_TAGS_GATEWAY_LABEL, DEMO_EXPECTED_TAGS_GATEWAY_TAG]]);
  // Independent checks driven directly (the same per-label
  // pinning semantics test/expectedTagsPerLabel.test.ts pins):
  // two fresh key pairs, a dual-label fixture, the matching
  // map passes with tags reported, a wrong gateway pin
  // rejects only that label, and the missing-label
  // fallback passes.
  const merchant = generateEd25519KeyPair();
  const gateway = generateEd25519KeyPair();
  const req = { method: "POST", url: DEMO_EXPECTED_TAGS_URL, headers: { "content-type": "application/json" }, body: "{}" };
  const first = signRequest(req, { keyId: DEMO_EXPECTED_TAGS_MERCHANT_KEY_ID, alg: "ed25519", key: merchant.privateKey, created: DEMO_CREATED, label: DEMO_EXPECTED_TAGS_MERCHANT_LABEL, tag: DEMO_EXPECTED_TAGS_MERCHANT_TAG });
  const dual = addSignature(first, { keyId: DEMO_EXPECTED_TAGS_GATEWAY_KEY_ID, alg: "ed25519", key: gateway.privateKey, created: DEMO_CREATED, label: DEMO_EXPECTED_TAGS_GATEWAY_LABEL, tag: DEMO_EXPECTED_TAGS_GATEWAY_TAG });
  const keys = { merchant: merchant.publicKey, gateway: gateway.publicKey };
  assert.deepEqual(verifyAllLabels(dual, { keys, now: DEMO_CREATED + 60, expectedTags: { merchant: DEMO_EXPECTED_TAGS_MERCHANT_TAG, gateway: DEMO_EXPECTED_TAGS_GATEWAY_TAG } }).map((x) => [x.label, x.ok, x.tag]), [[DEMO_EXPECTED_TAGS_MERCHANT_LABEL, true, DEMO_EXPECTED_TAGS_MERCHANT_TAG], [DEMO_EXPECTED_TAGS_GATEWAY_LABEL, true, DEMO_EXPECTED_TAGS_GATEWAY_TAG]]);
  const directMismatch = verifyAllLabels(dual, { keys, now: DEMO_CREATED + 60, expectedTags: { merchant: DEMO_EXPECTED_TAGS_MERCHANT_TAG, gateway: DEMO_EXPECTED_TAGS_GATEWAY_WRONG_TAG } });
  assert.equal(directMismatch[0].ok, true);
  assert.equal(directMismatch[1].ok, false);
  assert.equal(directMismatch[1].code, "TAG_MISMATCH");
  assert.equal(directMismatch[1].reason, DEMO_EXPECTED_TAGS_MISMATCH_REASON);
  assert.equal(verifyAllLabels(dual, { keys, now: DEMO_CREATED + 60, expectedTag: DEMO_EXPECTED_TAGS_MERCHANT_TAG, expectedTags: { gateway: DEMO_EXPECTED_TAGS_GATEWAY_TAG } }).every((x) => x.ok), true);
});

test("demo lines contain the per-label application-tag pinning segment (match, wrong pin, fallback, followed by the key resolver segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Per-label application tags: verifyAllLabels' expectedTags option pins/);
  const headerIdx = lines.findIndex((l) => l.startsWith("Per-label application tags:"));
  const pinIdx = lines.findIndex((l) => l.startsWith("Per-label keyid pinning:"));
  const resolverIdx = lines.findIndex((l) => l.startsWith("Per-label key resolvers:"));
  assert.ok(pinIdx !== -1 && headerIdx !== -1 && resolverIdx !== -1 && pinIdx < headerIdx && headerIdx < resolverIdx);
  const expectedLines = [
    "Per-label application tags: verifyAllLabels' expectedTags option pins each label's tag independently (cross-protocol replay defense when the merchant signs for payment initiation and the gateway for the settlement webhook) — a label missing from the map falls back to the global expectedTag",
    `All pins match: dual-signed request verified with expectedTags merchant="${DEMO_EXPECTED_TAGS_MERCHANT_TAG}", gateway="${DEMO_EXPECTED_TAGS_GATEWAY_TAG}": merchant OK (label merchant, tag="${DEMO_EXPECTED_TAGS_MERCHANT_TAG}", alg="ed25519"), gateway OK (label gateway, tag="${DEMO_EXPECTED_TAGS_GATEWAY_TAG}", alg="ed25519")`,
    `Gateway pin wrong: the same request verified with the gateway label pinned to "${DEMO_EXPECTED_TAGS_GATEWAY_WRONG_TAG}": gateway FAILED (code ${DEMO_EXPECTED_TAGS_MISMATCH_CODE}: ${DEMO_EXPECTED_TAGS_MISMATCH_REASON}), merchant still OK (label merchant, tag="${DEMO_EXPECTED_TAGS_MERCHANT_TAG}", alg="ed25519")`,
    `Missing label falls back: the same request verified with expectedTags naming only gateway and the global expectedTag "${DEMO_EXPECTED_TAGS_MERCHANT_TAG}": merchant OK (label merchant, tag="${DEMO_EXPECTED_TAGS_MERCHANT_TAG}", alg="ed25519") via the global fallback, gateway OK (label gateway, tag="${DEMO_EXPECTED_TAGS_GATEWAY_TAG}", alg="ed25519")`,
    "",
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), expectedLines);
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("Per-label application tags:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 5), lines.slice(headerIdx, headerIdx + 5));
});

test("demo per-label key resolver segment pins keyResolvers (each label through its own keystore, unresolved gateway fails alone, missing label falls back to the global resolver, non-function value throws)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_KEY_RESOLVERS_MERCHANT_LABEL, "merchant");
  assert.equal(DEMO_KEY_RESOLVERS_GATEWAY_LABEL, "gateway");
  assert.equal(DEMO_KEY_RESOLVERS_MERCHANT_KEY_ID, "demo-key-resolvers-merchant-1");
  assert.equal(DEMO_KEY_RESOLVERS_GATEWAY_KEY_ID, "demo-key-resolvers-gateway-7");
  assert.equal(DEMO_KEY_RESOLVERS_URL, "https://api.example.com/v1/payments");
  assert.equal(DEMO_KEY_RESOLVERS_UNRESOLVED_CODE, "KEY_RESOLUTION_FAILED");
  assert.equal(DEMO_KEY_RESOLVERS_UNRESOLVED_REASON, 'keyid "demo-key-resolvers-gateway-7" could not be resolved to a key');
  assert.equal(DEMO_KEY_RESOLVERS_NON_FUNCTION_ERROR, 'verifyAllLabels: `keyResolvers["merchant"]` must be a function, got string');
  assert.match(r.keyResolversSigned.headers["signature-input"], /merchant=\(/);
  assert.match(r.keyResolversSigned.headers["signature-input"], /gateway=\(/);
  assert.match(r.keyResolversSigned.headers["signature-input"], /;keyid="demo-key-resolvers-merchant-1"/);
  assert.match(r.keyResolversSigned.headers["signature-input"], /;keyid="demo-key-resolvers-gateway-7"/);
  assert.equal(r.keyResolversMatchVerification.length, 2);
  assert.deepEqual(r.keyResolversMatchVerification.map((x) => [x.label, x.ok, x.keyId]), [[DEMO_KEY_RESOLVERS_MERCHANT_LABEL, true, DEMO_KEY_RESOLVERS_MERCHANT_KEY_ID], [DEMO_KEY_RESOLVERS_GATEWAY_LABEL, true, DEMO_KEY_RESOLVERS_GATEWAY_KEY_ID]]);
  assert.equal(r.keyResolversUnresolvedVerification[0].ok, true);
  assert.equal(r.keyResolversUnresolvedVerification[1].ok, false);
  assert.equal(r.keyResolversUnresolvedVerification[1].code, DEMO_KEY_RESOLVERS_UNRESOLVED_CODE);
  assert.equal(r.keyResolversUnresolvedVerification[1].reason, DEMO_KEY_RESOLVERS_UNRESOLVED_REASON);
  assert.equal(r.keyResolversUnresolvedVerification[1].keyId, DEMO_KEY_RESOLVERS_GATEWAY_KEY_ID);
  assert.equal(r.keyResolversFallbackVerification.every((x) => x.ok), true);
  assert.equal(r.keyResolversNonFunctionError, DEMO_KEY_RESOLVERS_NON_FUNCTION_ERROR);
  // Independent checks driven directly (the same per-label
  // resolver semantics test/keyResolversPerLabel.test.ts pins):
  // two fresh key pairs, a dual-label fixture, each label
  // resolved through its own keystore passes, an empty
  // gateway keystore rejects only that label, the
  // missing-label fallback passes, and a non-function map
  // value throws the pinned configuration error.
  const merchant = generateEd25519KeyPair();
  const gateway = generateEd25519KeyPair();
  const req = { method: "POST", url: DEMO_KEY_RESOLVERS_URL, headers: { "content-type": "application/json" }, body: "{}" };
  const first = signRequest(req, { keyId: DEMO_KEY_RESOLVERS_MERCHANT_KEY_ID, alg: "ed25519", key: merchant.privateKey, created: DEMO_CREATED, label: DEMO_KEY_RESOLVERS_MERCHANT_LABEL });
  const dual = addSignature(first, { keyId: DEMO_KEY_RESOLVERS_GATEWAY_KEY_ID, alg: "ed25519", key: gateway.privateKey, created: DEMO_CREATED, label: DEMO_KEY_RESOLVERS_GATEWAY_LABEL });
  const merchantStore = new Map([[DEMO_KEY_RESOLVERS_MERCHANT_KEY_ID, merchant.publicKey]]);
  const gatewayStore = new Map([[DEMO_KEY_RESOLVERS_GATEWAY_KEY_ID, gateway.publicKey]]);
  assert.equal(verifyAllLabels(dual, { now: DEMO_CREATED + 60, keyResolvers: { merchant: (id) => merchantStore.get(id), gateway: (id) => gatewayStore.get(id) } }).every((x) => x.ok), true);
  const directUnresolved = verifyAllLabels(dual, { now: DEMO_CREATED + 60, keyResolvers: { merchant: (id) => merchantStore.get(id), gateway: () => undefined } });
  assert.equal(directUnresolved[0].ok, true);
  assert.equal(directUnresolved[1].ok, false);
  assert.equal(directUnresolved[1].code, "KEY_RESOLUTION_FAILED");
  assert.equal(directUnresolved[1].reason, DEMO_KEY_RESOLVERS_UNRESOLVED_REASON);
  assert.equal(verifyAllLabels(dual, { now: DEMO_CREATED + 60, keyResolver: (id) => gatewayStore.get(id), keyResolvers: { merchant: (id) => merchantStore.get(id) } }).every((x) => x.ok), true);
  assert.throws(() => verifyAllLabels(dual, { now: DEMO_CREATED + 60, keyResolvers: { merchant: "not-a-function" as never } }), (e: unknown) => e instanceof Error && e.message === DEMO_KEY_RESOLVERS_NON_FUNCTION_ERROR);
});

test("demo lines contain the per-label key resolver segment (own keystores, unresolved, fallback, non-function value, followed by the signed-response segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Per-label key resolvers: verifyAllLabels' keyResolvers option maps/);
  const headerIdx = lines.findIndex((l) => l.startsWith("Per-label key resolvers:"));
  const pinIdx = lines.findIndex((l) => l.startsWith("Per-label keyid pinning:"));
  assert.ok(pinIdx !== -1 && headerIdx !== -1 && pinIdx < headerIdx);
  const expectedLines = [
    "Per-label key resolvers: verifyAllLabels' keyResolvers option maps each label to its own keyid\u2192key resolver (separate keystores when the merchant and the gateway keep their keys apart) — a label missing from the map falls back to the global keyResolver, and a malformed map value is a caller configuration error thrown before any verification runs",
    `Each label through its own keystore: dual-signed request verified with keyResolvers merchant and gateway backed by separate keystores: merchant OK (label merchant, keyid="${DEMO_KEY_RESOLVERS_MERCHANT_KEY_ID}", alg="ed25519"), gateway OK (label gateway, keyid="${DEMO_KEY_RESOLVERS_GATEWAY_KEY_ID}", alg="ed25519")`,
    `Gateway key rotated out: the same request verified with the gateway resolver's keystore no longer holding "${DEMO_KEY_RESOLVERS_GATEWAY_KEY_ID}": gateway FAILED (code ${DEMO_KEY_RESOLVERS_UNRESOLVED_CODE}: ${DEMO_KEY_RESOLVERS_UNRESOLVED_REASON}), merchant still OK (label merchant, keyid="${DEMO_KEY_RESOLVERS_MERCHANT_KEY_ID}", alg="ed25519")`,
    `Missing label falls back: the same request verified with keyResolvers naming only merchant and a global keyResolver holding the gateway key: merchant OK (label merchant, keyid="${DEMO_KEY_RESOLVERS_MERCHANT_KEY_ID}", alg="ed25519") via its own resolver, gateway OK (label gateway, keyid="${DEMO_KEY_RESOLVERS_GATEWAY_KEY_ID}", alg="ed25519") via the global fallback`,
    `Non-function resolver value: the same request verified with keyResolvers merchant set to a string: rejected with configuration error "${DEMO_KEY_RESOLVERS_NON_FUNCTION_ERROR}"`,
  ];
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), expectedLines);
  // The key-resolvers block is no longer the demo's last segment: the
  // signed-response segment closes the demo.
  const signedIdx = lines.findIndex((l) =>
    l.startsWith("Signed response verification:"),
  );
  assert.ok(signedIdx !== -1 && signedIdx > headerIdx + 5);
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) => l.startsWith("Per-label key resolvers:"));
  assert.deepEqual(again.lines.slice(againIdx, againIdx + 5), lines.slice(headerIdx, headerIdx + 5));
});

test("demo signed-response segment verifies a gateway-signed @status response over loopback and rejects a 200->500 status flip", async () => {
  const {
    lines,
    gatewayResponseRequest,
    gatewayResponseVerification,
    gatewayResponseTamperedVerification,
  } = await runDemo();

  // Structure: the adapted response carries the pinned status/body, the
  // bound request, and the lowercased wire headers.
  assert.equal(gatewayResponseRequest.status, DEMO_GATEWAY_RESPONSE_STATUS);
  assert.equal(gatewayResponseRequest.method, "GET");
  assert.match(
    gatewayResponseRequest.url,
    new RegExp(
      `^http://127\\.0\\.0\\.1:\\d+${DEMO_GATEWAY_RESPONSE_PATH}$`,
    ),
  );
  assert.equal(
    gatewayResponseRequest.body?.toString(),
    DEMO_GATEWAY_RESPONSE_BODY,
  );
  assert.equal(
    gatewayResponseRequest.headers["content-type"],
    "application/json",
  );
  assert.equal(gatewayResponseRequest.trailers, undefined);
  assert.equal(gatewayResponseRequest.request?.method, "GET");
  assert.equal(gatewayResponseRequest.request?.url, gatewayResponseRequest.url);

  // Verification identity is the pinned gateway keyid/alg/nonce.
  assert.equal(gatewayResponseVerification.ok, true);
  assert.equal(gatewayResponseVerification.label, "sig1");
  assert.equal(gatewayResponseVerification.keyId, DEMO_GATEWAY_RESPONSE_KEY_ID);
  assert.equal(gatewayResponseVerification.alg, "ed25519");
  assert.equal(gatewayResponseVerification.nonce, DEMO_GATEWAY_RESPONSE_NONCE);
  // The 200 -> 500 flip is rejected with the pinned code.
  assert.equal(gatewayResponseTamperedVerification.ok, false);
  assert.equal(
    gatewayResponseTamperedVerification.code,
    DEMO_GATEWAY_RESPONSE_TAMPER_CODE,
  );

  // Cross-check with direct library calls: the same adapted message
  // verified under an unrelated key is rejected (the struct is a real
  // verifiable message, not a demo stub), and the pinned body is what
  // the loopback gateway served.
  const { publicKey: otherKey } = generateEd25519KeyPair();
  const crossCheck = verifyRequest(gatewayResponseRequest, {
    key: otherKey,
    now: DEMO_CREATED + 60,
    requiredComponents: ["@status"],
  });
  assert.equal(crossCheck.ok, false);
  assert.equal(crossCheck.code, "SIGNATURE_MISMATCH");

  // Printed lines: header + three pinned lines (status / ok / @status
  // value) + the tamper rejection — byte-exact, followed by the
  // JWKS requireHttps segment.
  const out = lines.join("\n");
  assert.match(
    out,
    /Signed response verification: the demo closes as a gateway client/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Signed response verification:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 5), [
    `Gateway response status: ${DEMO_GATEWAY_RESPONSE_STATUS}`,
    `Gateway response verification: OK (label sig1, keyid="${DEMO_GATEWAY_RESPONSE_KEY_ID}", alg="ed25519", nonce="${DEMO_GATEWAY_RESPONSE_NONCE}")`,
    `Signed @status value: ${DEMO_GATEWAY_RESPONSE_STATUS}`,
    `Gateway response verification after status tampering (200 -> 500): FAILED (code ${DEMO_GATEWAY_RESPONSE_TAMPER_CODE}: ${gatewayResponseTamperedVerification.reason})`,
  ]);
  // The dual-signed response segment follows the signed-response segment.
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(
    lines[headerIdx + 6]!.startsWith("Dual-signed response verification:"),
  );
});

test("demo fetch-adapter segment verifies a gateway-signed settlement response fetched with fetch() and rejects a one-byte body tamper", async () => {
  const {
    lines,
    fetchResponseRequest,
    fetchResponseVerification,
    fetchResponseTamperedVerification,
  } = await runDemo();

  // Structure: the adapted response carries the pinned status/body, the
  // bound request, and the lowercased wire headers — the fetch `Response`
  // shape, not the Node `IncomingMessage` shape.
  assert.equal(fetchResponseRequest.status, DEMO_GATEWAY_RESPONSE_STATUS);
  assert.equal(fetchResponseRequest.method, "GET");
  assert.match(
    fetchResponseRequest.url,
    new RegExp(
      `^http://127\\.0\\.0\\.1:\\d+${DEMO_GATEWAY_RESPONSE_PATH}$`,
    ),
  );
  assert.equal(
    fetchResponseRequest.body?.toString(),
    DEMO_GATEWAY_RESPONSE_BODY,
  );
  assert.equal(
    fetchResponseRequest.headers["content-type"],
    "application/json",
  );
  assert.ok(fetchResponseRequest.headers["content-digest"] !== undefined);
  assert.equal(fetchResponseRequest.trailers, undefined);
  assert.equal(fetchResponseRequest.request?.method, "GET");
  assert.equal(fetchResponseRequest.request?.url, fetchResponseRequest.url);

  // Verification identity is the pinned fetch-segment keyid/alg/nonce,
  // covering @status plus content-digest by default.
  assert.equal(fetchResponseVerification.ok, true);
  assert.equal(fetchResponseVerification.label, "sig1");
  assert.equal(fetchResponseVerification.keyId, DEMO_FETCH_RESPONSE_KEY_ID);
  assert.equal(fetchResponseVerification.alg, "ed25519");
  assert.equal(fetchResponseVerification.nonce, DEMO_FETCH_RESPONSE_NONCE);
  assert.deepEqual(fetchResponseVerification.coveredComponents, [
    "@status",
    "content-digest",
  ]);
  // The one-byte body tamper (amount 10000 -> 10001) is rejected
  // with the pinned code, and the tampered body is exactly one byte
  // off the served body.
  assert.equal(fetchResponseTamperedVerification.ok, false);
  assert.equal(
    fetchResponseTamperedVerification.code,
    DEMO_FETCH_RESPONSE_TAMPER_CODE,
  );
  assert.equal(
    DEMO_FETCH_RESPONSE_TAMPERED_BODY.length,
    DEMO_GATEWAY_RESPONSE_BODY.length,
  );
  assert.notEqual(
    DEMO_FETCH_RESPONSE_TAMPERED_BODY,
    DEMO_GATEWAY_RESPONSE_BODY,
  );

  // Cross-check with direct library calls: the same adapted message
  // verified under an unrelated key is rejected (the struct is a real
  // verifiable message, not a demo stub).
  const { publicKey: otherKey } = generateEd25519KeyPair();
  const crossCheck = verifyRequest(fetchResponseRequest, {
    key: otherKey,
    now: DEMO_CREATED + 60,
    requiredComponents: ["@status", "content-digest"],
  });
  assert.equal(crossCheck.ok, false);
  assert.equal(crossCheck.code, "SIGNATURE_MISMATCH");

  // Printed lines: header + four pinned lines (status / ok / body /
  // tamper rejection) — byte-exact, followed by the allowed-algs
  // segment.
  const out = lines.join("\n");
  assert.match(
    out,
    /Fetch-adapter response verification: the fetch-API twin of the gateway segment/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Fetch-adapter response verification:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 5), [
    `Fetch response status: ${DEMO_GATEWAY_RESPONSE_STATUS}`,
    `Fetch response verification: OK (label sig1, keyid="${DEMO_FETCH_RESPONSE_KEY_ID}", alg="ed25519", nonce="${DEMO_FETCH_RESPONSE_NONCE}")`,
    `Fetch response body: ${DEMO_GATEWAY_RESPONSE_BODY}`,
    `Fetch response verification after body tampering (amount 10000 -> 10001): FAILED (code ${DEMO_FETCH_RESPONSE_TAMPER_CODE}: ${fetchResponseTamperedVerification.reason})`,
  ]);
  // The fetch-request segment follows the fetch-adapter segment.
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(
    lines[headerIdx + 6]!.startsWith("Fetch-adapter request verification:"),
  );
});

test("demo fetch-request segment verifies a signed fetch Request adapted with fromFetchRequest and rejects a one-byte body tamper", async () => {
  const {
    fetchRequestRequest,
    fetchRequestVerification,
    fetchRequestTamperedVerification,
  } = await runDemo();

  // Structure: the adapted request carries the pinned method/URL/body
  // and the lowercased wire headers — the fetch `Request` shape, not
  // the Node `IncomingMessage` shape.
  assert.equal(fetchRequestRequest.method, "POST");
  assert.match(
    fetchRequestRequest.url,
    new RegExp(`^http://127\\.0\\.0\\.1:\\d+${DEMO_FETCH_REQUEST_PATH}$`),
  );
  assert.equal(fetchRequestRequest.body?.toString(), DEMO_BODY);
  assert.equal(fetchRequestRequest.headers["content-type"], "application/json");
  assert.ok(fetchRequestRequest.headers["content-digest"] !== undefined);
  assert.equal(fetchRequestRequest.trailers, undefined);
  assert.equal(fetchRequestRequest.status, undefined);

  // Verification identity is the pinned fetch-segment keyid/alg/nonce,
  // covering the request target plus content-digest and content-type.
  assert.equal(fetchRequestVerification.ok, true);
  assert.equal(fetchRequestVerification.label, "sig1");
  assert.equal(fetchRequestVerification.keyId, DEMO_FETCH_REQUEST_KEY_ID);
  assert.equal(fetchRequestVerification.alg, "ed25519");
  assert.equal(fetchRequestVerification.nonce, DEMO_FETCH_REQUEST_NONCE);
  assert.deepEqual(fetchRequestVerification.coveredComponents, [
    ...DEMO_FETCH_REQUEST_COVERED_COMPONENTS,
  ]);
  // The one-byte body tamper (amount 100 -> 101) is rejected with the
  // pinned code, and the tampered body is exactly one byte off the
  // signed body.
  assert.equal(fetchRequestTamperedVerification.ok, false);
  assert.equal(
    fetchRequestTamperedVerification.code,
    DEMO_FETCH_REQUEST_TAMPER_CODE,
  );
  assert.equal(DEMO_TAMPERED_BODY.length, DEMO_BODY.length);
  assert.notEqual(DEMO_TAMPERED_BODY, DEMO_BODY);

  // Cross-check with direct library calls: the same adapted message
  // verified under an unrelated key is rejected (the struct is a real
  // verifiable message, not a demo stub).
  const { publicKey: otherKey } = generateEd25519KeyPair();
  const crossCheck = verifyRequest(fetchRequestRequest, {
    key: otherKey,
    now: DEMO_CREATED + 60,
    requiredComponents: [...DEMO_FETCH_REQUEST_COVERED_COMPONENTS],
  });
  assert.equal(crossCheck.ok, false);
  assert.equal(crossCheck.code, "SIGNATURE_MISMATCH");
});

test("demo lines contain the fetch-request segment (normalized shape, verified, tamper rejected, followed by the scheme-guard segment)", async () => {
  const { lines, fetchRequestTamperedVerification } = await runDemo();
  const out = lines.join("\n");
  assert.match(
    out,
    /Fetch-adapter request verification: the fetch-API twin of the inbound Node segment/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Fetch-adapter request verification:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 4), [
    `Fetch request normalized: POST ${DEMO_FETCH_REQUEST_PATH} (content-type "application/json", body "${DEMO_BODY}")`,
    `Fetch request verification: OK (label sig1, keyid="${DEMO_FETCH_REQUEST_KEY_ID}", alg="ed25519", nonce="${DEMO_FETCH_REQUEST_NONCE}")`,
    `Fetch request verification after body tampering (amount 100 -> 101): FAILED (code ${DEMO_FETCH_REQUEST_TAMPER_CODE}: ${fetchRequestTamperedVerification.reason})`,
  ]);
  // The scheme-guard segment follows the fetch-request segment.
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(lines[headerIdx + 5]!.startsWith("Fetch-request scheme guard:"));
});

test("demo fetch-request segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Fetch-adapter request verification:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Verified fetch client:"));
  assert.ok(start(first.lines) !== -1 && end(first.lines) !== -1);
  assert.ok(start(second.lines) !== -1 && end(second.lines) !== -1);
  // The loopback port is never printed, so the whole segment —
  // header, normalized line, verification and tamper lines — is
  // identical between runs.
  assert.deepEqual(
    second.lines.slice(start(second.lines), end(second.lines)),
    first.lines.slice(start(first.lines), end(first.lines)),
  );
});

test("demo fetch-request scheme-guard segment refuses ftp:// and verifies the https:// twin", async () => {
  const {
    lines,
    fetchRequestSchemeGuardError,
    fetchRequestSchemeGuardVerification,
  } = await runDemo();
  // DemoResult fields: the pinned rejection and the https twin's
  // verification identity.
  assert.equal(
    fetchRequestSchemeGuardError,
    DEMO_FETCH_REQUEST_SCHEME_GUARD_ERROR,
  );
  assert.equal(fetchRequestSchemeGuardVerification.ok, true);
  assert.equal(fetchRequestSchemeGuardVerification.label, "sig1");
  assert.equal(
    fetchRequestSchemeGuardVerification.keyId,
    DEMO_FETCH_REQUEST_SCHEME_GUARD_KEY_ID,
  );
  assert.equal(fetchRequestSchemeGuardVerification.alg, "ed25519");
  assert.equal(
    fetchRequestSchemeGuardVerification.nonce,
    DEMO_FETCH_REQUEST_SCHEME_GUARD_NONCE,
  );

  // Independent re-derivation outside the demo: the same ftp:// URL
  // is refused by a direct fromFetchRequest call with the pinned
  // message, and the https:// twin re-signed with a fresh key and
  // verified through the same adapter path.
  assert.throws(
    () =>
      fromFetchRequest(
        new Request(DEMO_FETCH_REQUEST_SCHEME_GUARD_FTP_URL, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: DEMO_BODY,
        }),
        DEMO_BODY,
      ),
    (err: unknown) =>
      err instanceof Error &&
      err.message === DEMO_FETCH_REQUEST_SCHEME_GUARD_ERROR,
  );
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const reSigned = signRequest(
    fromFetchRequest(
      new Request(DEMO_FETCH_REQUEST_SCHEME_GUARD_HTTPS_URL, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: DEMO_BODY,
      }),
      DEMO_BODY,
    ),
    {
      keyId: DEMO_FETCH_REQUEST_SCHEME_GUARD_KEY_ID,
      alg: "ed25519",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_FETCH_REQUEST_SCHEME_GUARD_NONCE,
      coveredComponents: [...DEMO_FETCH_REQUEST_COVERED_COMPONENTS],
    },
  );
  const reVerified = verifyRequest(reSigned, {
    key: publicKey,
    now: DEMO_CREATED + 60,
  });
  assert.equal(reVerified.ok, true);
  assert.equal(reVerified.label, "sig1");
  assert.equal(reVerified.keyId, DEMO_FETCH_REQUEST_SCHEME_GUARD_KEY_ID);
  assert.equal(reVerified.alg, "ed25519");
  assert.equal(reVerified.nonce, DEMO_FETCH_REQUEST_SCHEME_GUARD_NONCE);

  // Printed lines, byte-exact: header, ftp rejection, https
  // verification — between the fetch-request segment and the
  // verified-fetch segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Fetch-request scheme guard:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 3), [
    "Fetch-request scheme guard: fromFetchRequest refuses a non-HTTP scheme before any signature is built — an ftp:// URL is rejected with the pinned configuration error, while the same path over https:// adapts, signs and verifies — the adapter-level guard behind the @scheme coverage the signature segments show",
    `Fetch request scheme guard: ${DEMO_FETCH_REQUEST_SCHEME_GUARD_FTP_URL} rejected (${DEMO_FETCH_REQUEST_SCHEME_GUARD_ERROR})`,
    `Fetch request scheme guard: ${DEMO_FETCH_REQUEST_SCHEME_GUARD_HTTPS_URL} verified OK (label sig1, keyid="${DEMO_FETCH_REQUEST_SCHEME_GUARD_KEY_ID}", alg="ed25519", nonce="${DEMO_FETCH_REQUEST_SCHEME_GUARD_NONCE}")`,
  ]);
  assert.equal(lines[headerIdx + 3], "");
  assert.ok(lines[headerIdx + 4]!.startsWith("Verified fetch client:"));
  assert.equal(lines[headerIdx - 1], "");
  assert.ok(
    lines[headerIdx - 5]!.startsWith("Fetch-adapter request verification:"),
  );

  // Deterministic double run: the section's lines are pinned
  // constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Fetch-request scheme guard:"),
  );
  assert.ok(againIdx !== -1);
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 3),
    lines.slice(headerIdx, headerIdx + 3),
  );
});

test("demo fetch-request segment binds the signature to the loopback authority", async () => {
  const { fetchRequestRequest } = await runDemo();
  // The adapted URL carries the loopback host with its (fresh) port,
  // and the host header agrees with it: the signer signed exactly
  // this authority, which the covered `@authority` component binds.
  const host = fetchRequestRequest.headers["host"];
  assert.ok(typeof host === "string");
  assert.match(host, /^127\.0\.0\.1:\d+$/);
  assert.equal(fetchRequestRequest.url, `http://${host}${DEMO_FETCH_REQUEST_PATH}`);
  // The adapted struct is a real verifiable message: re-signing it
  // under a fresh known key verifies, so the adapter output plugs
  // straight back into the signing path.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const resigned = signRequest(
    {
      method: fetchRequestRequest.method,
      url: fetchRequestRequest.url,
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: "demo-fetch-request-resign-1",
      alg: "ed25519",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: "demo-fetch-request-resign-nonce-1",
      coveredComponents: [...DEMO_FETCH_REQUEST_COVERED_COMPONENTS],
    },
  );
  const reVerification = verifyRequest(resigned, {
    key: publicKey,
    now: DEMO_CREATED + 60,
  });
  assert.equal(reVerification.ok, true);
  assert.equal(reVerification.label, "sig1");
  assert.equal(reVerification.alg, "ed25519");
});

test("demo verifiedFetch segment signs, fetches and verifies a GET and a POST round-trip in one call each", async () => {
  const {
    verifiedFetchGetStatus,
    verifiedFetchGetBody,
    verifiedFetchGetVerification,
    verifiedFetchPostStatus,
    verifiedFetchPostBody,
    verifiedFetchPostVerification,
  } = await runDemo();

  // GET with no body: the loopback settlement response, verified
  // in the same call that signed the request.
  assert.equal(verifiedFetchGetStatus, DEMO_GATEWAY_RESPONSE_STATUS);
  assert.equal(verifiedFetchGetBody, DEMO_GATEWAY_RESPONSE_BODY);
  assert.equal(verifiedFetchGetVerification.ok, true);
  assert.equal(verifiedFetchGetVerification.label, "sig1");
  assert.equal(
    verifiedFetchGetVerification.keyId,
    DEMO_VERIFIED_FETCH_KEY_ID,
  );
  assert.equal(verifiedFetchGetVerification.alg, "ed25519");
  assert.equal(
    verifiedFetchGetVerification.nonce,
    DEMO_VERIFIED_FETCH_GET_NONCE,
  );
  assert.deepEqual(verifiedFetchGetVerification.coveredComponents, [
    "@status",
    "content-digest",
  ]);

  // POST with a JSON settlement instruction: the same response
  // shape, verified under its own nonce.
  assert.equal(verifiedFetchPostStatus, DEMO_GATEWAY_RESPONSE_STATUS);
  assert.equal(verifiedFetchPostBody, DEMO_GATEWAY_RESPONSE_BODY);
  assert.equal(verifiedFetchPostVerification.ok, true);
  assert.equal(verifiedFetchPostVerification.label, "sig1");
  assert.equal(
    verifiedFetchPostVerification.keyId,
    DEMO_VERIFIED_FETCH_KEY_ID,
  );
  assert.equal(verifiedFetchPostVerification.alg, "ed25519");
  assert.equal(
    verifiedFetchPostVerification.nonce,
    DEMO_VERIFIED_FETCH_POST_NONCE,
  );
  assert.deepEqual(verifiedFetchPostVerification.coveredComponents, [
    "@status",
    "content-digest",
  ]);
  // The two round-trips are distinct signatures, not one result
  // reused: the nonces differ.
  assert.notEqual(
    DEMO_VERIFIED_FETCH_GET_NONCE,
    DEMO_VERIFIED_FETCH_POST_NONCE,
  );
});

test("demo verifiedFetch segment prints the GET and POST round-trips between the fetch-adapter and allowed-algs segments", async () => {
  const { lines } = await runDemo();

  const out = lines.join("\n");
  assert.match(
    out,
    /Verified fetch client: one verifiedFetch call signs the request/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Verified fetch client:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 7), [
    `Verified fetch GET status: ${DEMO_GATEWAY_RESPONSE_STATUS}`,
    `Verified fetch GET verification: OK (label sig1, keyid="${DEMO_VERIFIED_FETCH_KEY_ID}", alg="ed25519", nonce="${DEMO_VERIFIED_FETCH_GET_NONCE}")`,
    `Verified fetch GET body: ${DEMO_GATEWAY_RESPONSE_BODY}`,
    `Verified fetch POST status: ${DEMO_GATEWAY_RESPONSE_STATUS}`,
    `Verified fetch POST verification: OK (label sig1, keyid="${DEMO_VERIFIED_FETCH_KEY_ID}", alg="ed25519", nonce="${DEMO_VERIFIED_FETCH_POST_NONCE}")`,
    `Verified fetch POST body: ${DEMO_GATEWAY_RESPONSE_BODY}`,
  ]);
  // The segment sits between the scheme-guard and allowed-algs
  // segments: a blank line on each side.
  const fetchHeaderIdx = lines.findIndex((l) =>
    l.startsWith("Fetch-adapter response verification:"),
  );
  assert.ok(fetchHeaderIdx !== -1);
  assert.equal(headerIdx, fetchHeaderIdx + 15);
  assert.equal(lines[headerIdx - 1], "");
  assert.equal(lines[headerIdx + 7], "");
  assert.ok(
    lines[headerIdx + 8]!.startsWith("Verified fetch multi-label client:"),
  );
});

test("demo verifiedFetch segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Verified fetch client:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Allowed-algs whitelist:"));
  const a = start(first.lines);
  const b = start(second.lines);
  const aEnd = end(first.lines);
  const bEnd = end(second.lines);
  assert.ok(a !== -1 && b !== -1 && aEnd !== -1 && bEnd !== -1);
  // Only the port (never printed) and the two key pairs are fresh
  // per run and the signatures themselves are never printed, so
  // the segment's printed lines — header, both statuses, both
  // verifications and both bodies — are byte-identical.
  assert.deepEqual(
    first.lines.slice(a, aEnd),
    second.lines.slice(b, bEnd),
  );
});

test("demo verifiedFetch multi-label segment verifies both labels in one call", async () => {
  const {
    verifiedFetchMultiLabelStatus,
    verifiedFetchMultiLabelBody,
    verifiedFetchMultiLabelVerification,
    verifiedFetchMultiLabelVerifications,
  } = await runDemo();

  // One GET round-trip: the loopback settlement response, dual-signed
  // (merchant ed25519 + gateway hmac), verified in a single call.
  assert.equal(verifiedFetchMultiLabelStatus, DEMO_GATEWAY_RESPONSE_STATUS);
  assert.equal(verifiedFetchMultiLabelBody, DEMO_GATEWAY_RESPONSE_BODY);
  // Aggregate result: no single label owns it — the empty label is
  // the tell that this is the multi-label aggregate, not a
  // single-label result.
  assert.equal(verifiedFetchMultiLabelVerification.ok, true);
  assert.equal(verifiedFetchMultiLabelVerification.label, "");
  assert.deepEqual(
    verifiedFetchMultiLabelVerification.perLabelResults?.map((r) => r.label),
    [
      DEMO_VERIFIED_FETCH_MULTI_MERCHANT_LABEL,
      DEMO_VERIFIED_FETCH_MULTI_GATEWAY_LABEL,
    ],
  );
  // Per-label results, in wire order: merchant first, gateway second.
  assert.equal(verifiedFetchMultiLabelVerifications.length, 2);
  const [merchant, gateway] = verifiedFetchMultiLabelVerifications;
  assert.equal(merchant.ok, true);
  assert.equal(merchant.label, DEMO_VERIFIED_FETCH_MULTI_MERCHANT_LABEL);
  assert.equal(
    merchant.keyId,
    DEMO_VERIFIED_FETCH_MULTI_MERCHANT_KEY_ID,
  );
  assert.equal(merchant.alg, "ed25519");
  assert.equal(
    merchant.nonce,
    DEMO_VERIFIED_FETCH_MULTI_MERCHANT_NONCE,
  );
  assert.deepEqual(merchant.coveredComponents, [
    "@status",
    "content-digest",
  ]);
  assert.equal(gateway.ok, true);
  assert.equal(gateway.label, DEMO_VERIFIED_FETCH_MULTI_GATEWAY_LABEL);
  assert.equal(
    gateway.keyId,
    DEMO_VERIFIED_FETCH_MULTI_GATEWAY_KEY_ID,
  );
  assert.equal(gateway.alg, "hmac-sha256");
  assert.equal(
    gateway.nonce,
    DEMO_VERIFIED_FETCH_MULTI_GATEWAY_NONCE,
  );
  assert.deepEqual(gateway.coveredComponents, [
    "@status",
    "content-digest",
  ]);
  // The aggregate's per-label array is the same array the demo
  // returns on its own field.
  assert.deepEqual(
    verifiedFetchMultiLabelVerification.perLabelResults,
    verifiedFetchMultiLabelVerifications,
  );
  // The two labels are distinct signatures, not one result reused.
  assert.notEqual(
    DEMO_VERIFIED_FETCH_MULTI_MERCHANT_NONCE,
    DEMO_VERIFIED_FETCH_MULTI_GATEWAY_NONCE,
  );
});

test("demo verifiedFetch multi-label segment prints the dual-signed round-trip between the verified-fetch and allowed-algs segments", async () => {
  const { lines } = await runDemo();

  const out = lines.join("\n");
  assert.match(
    out,
    /Verified fetch multi-label client: the same loopback settlement response, now dual-signed/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Verified fetch multi-label client:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 4), [
    `Verified fetch multi-label status: ${DEMO_GATEWAY_RESPONSE_STATUS}`,
    `Verified fetch multi-label verification: OK (aggregate label "", merchant OK (label ${DEMO_VERIFIED_FETCH_MULTI_MERCHANT_LABEL}, keyid="${DEMO_VERIFIED_FETCH_MULTI_MERCHANT_KEY_ID}", alg="ed25519", nonce="${DEMO_VERIFIED_FETCH_MULTI_MERCHANT_NONCE}"), gateway OK (label ${DEMO_VERIFIED_FETCH_MULTI_GATEWAY_LABEL}, keyid="${DEMO_VERIFIED_FETCH_MULTI_GATEWAY_KEY_ID}", alg="hmac-sha256", nonce="${DEMO_VERIFIED_FETCH_MULTI_GATEWAY_NONCE}"))`,
    `Verified fetch multi-label body: ${DEMO_GATEWAY_RESPONSE_BODY}`,
  ]);
  // The segment sits between the single-label verified-fetch and
  // redirect-policy segments: a blank line on each side.
  const fetchHeaderIdx = lines.findIndex((l) =>
    l.startsWith("Verified fetch client:"),
  );
  assert.ok(fetchHeaderIdx !== -1);
  assert.equal(headerIdx, fetchHeaderIdx + 8);
  assert.equal(lines[headerIdx - 1], "");
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(
    lines[headerIdx + 5]!.startsWith("Verified fetch redirect policy:"),
  );
});

test("demo verifiedFetch multi-label segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Verified fetch multi-label client:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Verified fetch redirect policy:"));
  const a = start(first.lines);
  const b = start(second.lines);
  const aEnd = end(first.lines);
  const bEnd = end(second.lines);
  assert.ok(a !== -1 && b !== -1 && aEnd !== -1 && bEnd !== -1);
  // Only the port (never printed) and the key pairs are fresh per
  // run and the signatures themselves are never printed, so the
  // segment's printed lines — header, status, verification and
  // body — are byte-identical.
  assert.deepEqual(
    first.lines.slice(a, aEnd),
    second.lines.slice(b, bEnd),
  );
});

test("demo verifiedFetch redirect segment refuses, follows, and hands back redirects per policy", async () => {
  const {
    verifiedFetchRedirectDefaultRejected,
    verifiedFetchRedirectDefaultTargetHits,
    verifiedFetchRedirectFollowStatus,
    verifiedFetchRedirectFollowBody,
    verifiedFetchRedirectFollowVerification,
    verifiedFetchRedirectFollowFinalUrlIsTarget,
    verifiedFetchRedirectCrossOriginRefused,
    verifiedFetchRedirectCrossOriginTargetHits,
    verifiedFetchRedirectManualStatus,
    verifiedFetchRedirectManualCode,
    verifiedFetchRedirectManualTargetHits,
  } = await runDemo();

  // Default policy: the 302 is refused and the signed request
  // never reaches the settlement endpoint.
  assert.equal(verifiedFetchRedirectDefaultRejected, true);
  assert.equal(verifiedFetchRedirectDefaultTargetHits, 0);

  // `"follow"`, same origin: the landing response verifies and
  // `finalUrl` names the settlement endpoint.
  assert.equal(
    verifiedFetchRedirectFollowStatus,
    DEMO_GATEWAY_RESPONSE_STATUS,
  );
  assert.equal(
    verifiedFetchRedirectFollowBody,
    DEMO_GATEWAY_RESPONSE_BODY,
  );
  assert.equal(verifiedFetchRedirectFollowVerification.ok, true);
  assert.equal(verifiedFetchRedirectFollowVerification.label, "sig1");
  assert.equal(
    verifiedFetchRedirectFollowVerification.keyId,
    DEMO_VERIFIED_FETCH_KEY_ID,
  );
  assert.equal(verifiedFetchRedirectFollowVerification.alg, "ed25519");
  assert.equal(
    verifiedFetchRedirectFollowVerification.nonce,
    DEMO_VERIFIED_FETCH_REDIRECT_NONCE,
  );
  assert.deepEqual(
    verifiedFetchRedirectFollowVerification.coveredComponents,
    ["@status", "content-digest"],
  );
  assert.equal(verifiedFetchRedirectFollowFinalUrlIsTarget, true);

  // `"follow"`, cross origin: refused before verification — but
  // the fetch did follow, so the second server was hit once.
  assert.equal(verifiedFetchRedirectCrossOriginRefused, true);
  assert.equal(verifiedFetchRedirectCrossOriginTargetHits, 1);

  // `"manual"`: the unsigned 302 fails verification, and the
  // target is never fetched again.
  assert.equal(verifiedFetchRedirectManualStatus, 302);
  assert.equal(
    verifiedFetchRedirectManualCode,
    "MISSING_SIGNATURE_INPUT",
  );
  assert.equal(verifiedFetchRedirectManualTargetHits, 1);
});

test("demo JWKS maxStaleSec segment resolves inside the window and at the bound, refuses past it, recovers on refresh, and refuses a restored snapshot past the bound", async () => {
  const {
    jwksMaxStaleFreshVerification,
    jwksMaxStaleBoundaryVerification,
    jwksMaxStalePastVerification,
    jwksMaxStaleStaleResolutions,
    jwksMaxStaleFetchCalls,
    jwksMaxStaleRefreshedVerification,
    jwksMaxStaleRestoredVerification,
    jwksMaxStaleRestoredStaleResolutions,
    lines,
  } = await runDemo();

  // Inside the window (60s into the 300s bound) the key resolves
  // and the request verifies.
  assert.equal(jwksMaxStaleFreshVerification.ok, true);
  assert.equal(
    jwksMaxStaleFreshVerification.label,
    DEMO_JWKS_MAX_STALE_LABEL,
  );
  assert.equal(
    jwksMaxStaleFreshVerification.keyId,
    DEMO_JWKS_MAX_STALE_KEY_ID,
  );
  assert.equal(jwksMaxStaleFreshVerification.alg, "ed25519");
  assert.equal(
    jwksMaxStaleFreshVerification.nonce,
    DEMO_JWKS_MAX_STALE_NONCE,
  );

  // Exactly at the bound still resolves — the cutoff refuses
  // only strictly past it.
  assert.equal(jwksMaxStaleBoundaryVerification.ok, true);
  assert.equal(
    jwksMaxStaleBoundaryVerification.label,
    DEMO_JWKS_MAX_STALE_LABEL,
  );
  assert.equal(
    jwksMaxStaleBoundaryVerification.keyId,
    DEMO_JWKS_MAX_STALE_KEY_ID,
  );
  assert.equal(jwksMaxStaleBoundaryVerification.alg, "ed25519");
  assert.equal(
    jwksMaxStaleBoundaryVerification.nonce,
    DEMO_JWKS_MAX_STALE_NONCE,
  );

  // One second past the bound the snapshot is refused outright:
  // verification fails closed before any signature check, and
  // the refusal is counted.
  assert.equal(jwksMaxStalePastVerification.ok, false);
  assert.equal(
    jwksMaxStalePastVerification.code,
    DEMO_JWKS_MAX_STALE_CODE,
  );
  assert.equal(
    jwksMaxStaleStaleResolutions,
    DEMO_JWKS_MAX_STALE_RESOLUTIONS,
  );

  // A refresh past the cutoff re-fetches exactly once and the
  // same request verifies again.
  assert.equal(
    jwksMaxStaleFetchCalls,
    DEMO_JWKS_MAX_STALE_CALLS_AFTER_REFRESH,
  );
  assert.equal(jwksMaxStaleRefreshedVerification.ok, true);
  assert.equal(
    jwksMaxStaleRefreshedVerification.label,
    DEMO_JWKS_MAX_STALE_LABEL,
  );
  assert.equal(
    jwksMaxStaleRefreshedVerification.keyId,
    DEMO_JWKS_MAX_STALE_KEY_ID,
  );
  assert.equal(jwksMaxStaleRefreshedVerification.alg, "ed25519");
  assert.equal(
    jwksMaxStaleRefreshedVerification.nonce,
    DEMO_JWKS_MAX_STALE_NONCE,
  );

  // A snapshot exported before that refresh and restored into a
  // fresh store is refused the same way once the clock is past
  // the bound — a restart cannot outlive it either.
  assert.equal(jwksMaxStaleRestoredVerification.ok, false);
  assert.equal(
    jwksMaxStaleRestoredVerification.code,
    DEMO_JWKS_MAX_STALE_CODE,
  );
  assert.equal(
    jwksMaxStaleRestoredStaleResolutions,
    DEMO_JWKS_MAX_STALE_RESOLUTIONS,
  );

  // The printed segment sits between the JWKS refresh and
  // header-lookup segments: a blank line on each side.
  const out = lines.join("\n");
  assert.match(out, /JWKS maxStaleSec cutoff:/);
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("JWKS maxStaleSec cutoff:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 6), [
    `JWKS maxStaleSec inside the window (${DEMO_JWKS_MAX_STALE_FRESH_AT_SEC - DEMO_CREATED}s after refresh): verification OK (label ${DEMO_JWKS_MAX_STALE_LABEL}, keyid="${DEMO_JWKS_MAX_STALE_KEY_ID}", alg="ed25519", nonce="${DEMO_JWKS_MAX_STALE_NONCE}")`,
    `JWKS maxStaleSec exactly at the ${DEMO_JWKS_MAX_STALE_SEC}s bound: verification OK (label ${DEMO_JWKS_MAX_STALE_LABEL}, keyid="${DEMO_JWKS_MAX_STALE_KEY_ID}", alg="ed25519", nonce="${DEMO_JWKS_MAX_STALE_NONCE}") — exactly at the bound still resolves`,
    `JWKS maxStaleSec 1s past the bound: verification FAILED (code ${DEMO_JWKS_MAX_STALE_CODE}: ${jwksMaxStalePastVerification.reason}) — stats().staleResolutions stepped to ${DEMO_JWKS_MAX_STALE_RESOLUTIONS}`,
    `JWKS maxStaleSec refresh after the cutoff: refresh() fetched again (fetch count ${DEMO_JWKS_MAX_STALE_CALLS_AFTER_REFRESH}) and verification OK (label ${DEMO_JWKS_MAX_STALE_LABEL}, keyid="${DEMO_JWKS_MAX_STALE_KEY_ID}", alg="ed25519", nonce="${DEMO_JWKS_MAX_STALE_NONCE}")`,
    `JWKS maxStaleSec restored snapshot past the bound: verification FAILED (code ${DEMO_JWKS_MAX_STALE_CODE}: ${jwksMaxStaleRestoredVerification.reason}) — a snapshot carried across a restart cannot outlive the bound (restored stats().staleResolutions ${DEMO_JWKS_MAX_STALE_RESOLUTIONS})`,
  ]);
  assert.equal(lines[headerIdx - 1], "");
  assert.equal(lines[headerIdx + 6], "");
  assert.ok(lines[headerIdx + 7]!.startsWith("Header lookup:"));
});

test("demo verifiedFetch redirect segment prints the four policy outcomes between the multi-label and allowed-algs segments", async () => {
  const { lines } = await runDemo();

  const out = lines.join("\n");
  assert.match(
    out,
    /Verified fetch redirect policy: verifiedFetch never silently follows a redirect/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Verified fetch redirect policy:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 6), [
    `Verified fetch redirect default policy: 302 refused (${DEMO_VERIFIED_FETCH_REDIRECT_DEFAULT_ERROR}) — target hit 0 times, the signed request never reached the settlement endpoint`,
    `Verified fetch redirect follow: same-origin 302 followed — status ${DEMO_GATEWAY_RESPONSE_STATUS}, finalUrl is the settlement endpoint, verification OK (label sig1, keyid="${DEMO_VERIFIED_FETCH_KEY_ID}", alg="ed25519", nonce="${DEMO_VERIFIED_FETCH_REDIRECT_NONCE}")`,
    `Verified fetch redirect follow body: ${DEMO_GATEWAY_RESPONSE_BODY}`,
    "Verified fetch redirect cross-origin: 302 to a different origin refused before verification (allowCrossOriginRedirect not set, cross-origin target hit 1 time)",
    "Verified fetch redirect manual: 302 returned unsigned — verification failed (code MISSING_SIGNATURE_INPUT), target still hit 1 time — manual never follows",
  ]);
  // The segment sits between the multi-label verified-fetch and
  // allowed-algs segments: a blank line on each side.
  const multiLabelIdx = lines.findIndex((l) =>
    l.startsWith("Verified fetch multi-label client:"),
  );
  assert.ok(multiLabelIdx !== -1);
  assert.equal(headerIdx, multiLabelIdx + 5);
  assert.equal(lines[headerIdx - 1], "");
  assert.equal(lines[headerIdx + 6], "");
  assert.ok(
    lines[headerIdx + 7]!.startsWith("Allowed-algs whitelist:"),
  );
});

test("demo verifiedFetch redirect segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Verified fetch redirect policy:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Allowed-algs whitelist:"));
  const a = start(first.lines);
  const b = start(second.lines);
  const aEnd = end(first.lines);
  const bEnd = end(second.lines);
  assert.ok(a !== -1 && b !== -1 && aEnd !== -1 && bEnd !== -1);
  // Only the ports (never printed) and the key pairs are fresh
  // per run and the signatures themselves are never printed, so
  // the segment's printed lines — header, the default refusal,
  // the follow, its body, the cross-origin refusal and the
  // manual 302 — are byte-identical.
  assert.deepEqual(
    first.lines.slice(a, aEnd),
    second.lines.slice(b, bEnd),
  );
});

test("demo dual-signed response segment verifies both labels over loopback and fails only the tampered gateway label", async () => {
  const {
    lines,
    dualSignedResponseRequest,
    dualSignedResponseVerification,
    dualSignedResponseTamperedVerification,
  } = await runDemo();

  // Structure: the same settlement response, adapted with both wire labels.
  assert.equal(dualSignedResponseRequest.status, DEMO_GATEWAY_RESPONSE_STATUS);
  assert.equal(dualSignedResponseRequest.method, "GET");
  assert.match(
    dualSignedResponseRequest.url,
    new RegExp(
      `^http://127\\.0\\.0\\.1:\\d+${DEMO_GATEWAY_RESPONSE_PATH}$`,
    ),
  );
  assert.equal(
    dualSignedResponseRequest.body?.toString(),
    DEMO_GATEWAY_RESPONSE_BODY,
  );
  assert.equal(
    dualSignedResponseRequest.headers["content-type"],
    "application/json",
  );
  assert.equal(dualSignedResponseRequest.request?.method, "GET");
  assert.equal(
    dualSignedResponseRequest.request?.url,
    dualSignedResponseRequest.url,
  );

  // Both labels verify with their own pinned keyids/algs/nonces.
  assert.equal(dualSignedResponseVerification.length, 2);
  assert.deepEqual(
    dualSignedResponseVerification.map((r) => [
      r.label,
      r.ok,
      r.keyId,
      r.alg,
      r.nonce,
    ]),
    [
      [
        DEMO_DUAL_RESPONSE_MERCHANT_LABEL,
        true,
        DEMO_DUAL_RESPONSE_MERCHANT_KEY_ID,
        "ed25519",
        DEMO_DUAL_RESPONSE_MERCHANT_NONCE,
      ],
      [
        DEMO_DUAL_RESPONSE_GATEWAY_LABEL,
        true,
        DEMO_DUAL_RESPONSE_GATEWAY_KEY_ID,
        "ed25519",
        DEMO_DUAL_RESPONSE_GATEWAY_NONCE,
      ],
    ],
  );
  // Tampering the gateway signature bytes fails only that label.
  assert.equal(dualSignedResponseTamperedVerification.length, 2);
  assert.equal(dualSignedResponseTamperedVerification[0].ok, true);
  assert.equal(
    dualSignedResponseTamperedVerification[0].label,
    DEMO_DUAL_RESPONSE_MERCHANT_LABEL,
  );
  assert.equal(dualSignedResponseTamperedVerification[1].ok, false);
  assert.equal(
    dualSignedResponseTamperedVerification[1].label,
    DEMO_DUAL_RESPONSE_GATEWAY_LABEL,
  );
  assert.equal(
    dualSignedResponseTamperedVerification[1].code,
    DEMO_DUAL_RESPONSE_TAMPER_CODE,
  );

  // Printed lines: header + status + dual ok + tamper isolation —
  // byte-exact, between the signed-response segment and the
  // JWKS requireHttps segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Dual-signed response verification:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 4), [
    `Dual-signed response status: ${DEMO_GATEWAY_RESPONSE_STATUS}`,
    `Dual-signed response verification: merchant OK (label ${DEMO_DUAL_RESPONSE_MERCHANT_LABEL}, keyid="${DEMO_DUAL_RESPONSE_MERCHANT_KEY_ID}", alg="ed25519"), gateway OK (label ${DEMO_DUAL_RESPONSE_GATEWAY_LABEL}, keyid="${DEMO_DUAL_RESPONSE_GATEWAY_KEY_ID}", alg="ed25519")`,
    `Dual-signed response after gateway signature tampering: gateway FAILED (code ${DEMO_DUAL_RESPONSE_TAMPER_CODE}: ${dualSignedResponseTamperedVerification[1].reason}), merchant still OK (label ${DEMO_DUAL_RESPONSE_MERCHANT_LABEL}, keyid="${DEMO_DUAL_RESPONSE_MERCHANT_KEY_ID}", alg="ed25519")`,
  ]);
  // The addResponseSignature segment follows the dual-signed segment.
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(
    lines[headerIdx + 5]!.startsWith(
      "addResponseSignature multi-party response:",
    ),
  );
});

test("demo addResponseSignature segment signs the response with signResponse and appends the gateway label with addResponseSignature", async () => {
  const {
    lines,
    addResponseSignatureResponseRequest,
    addResponseSignatureResponseVerification,
    addResponseSignatureResponseTamperedVerification,
  } = await runDemo();

  // Structure: the same settlement response, adapted with both wire
  // labels — and the content-digest header the merchant signature
  // covers by default must ride the wire too.
  assert.equal(
    addResponseSignatureResponseRequest.status,
    DEMO_GATEWAY_RESPONSE_STATUS,
  );
  assert.equal(addResponseSignatureResponseRequest.method, "GET");
  assert.match(
    addResponseSignatureResponseRequest.url,
    new RegExp(
      `^http://127\\.0\\.0\\.1:\\d+${DEMO_GATEWAY_RESPONSE_PATH}$`,
    ),
  );
  assert.equal(
    addResponseSignatureResponseRequest.body?.toString(),
    DEMO_GATEWAY_RESPONSE_BODY,
  );
  assert.equal(
    addResponseSignatureResponseRequest.headers["content-type"],
    "application/json",
  );
  assert.match(
    addResponseSignatureResponseRequest.headers["content-digest"] as string,
    /^sha-512=:/,
  );
  assert.equal(addResponseSignatureResponseRequest.request?.method, "GET");
  assert.equal(
    addResponseSignatureResponseRequest.request?.url,
    addResponseSignatureResponseRequest.url,
  );

  // Both labels verify with their own pinned keyids/algs/nonces —
  // the merchant with ed25519, the gateway with hmac-sha256.
  assert.equal(addResponseSignatureResponseVerification.length, 2);
  assert.deepEqual(
    addResponseSignatureResponseVerification.map((r) => [
      r.label,
      r.ok,
      r.keyId,
      r.alg,
      r.nonce,
    ]),
    [
      [
        DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL,
        true,
        DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID,
        "ed25519",
        DEMO_ADD_RESPONSE_SIG_MERCHANT_NONCE,
      ],
      [
        DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL,
        true,
        DEMO_ADD_RESPONSE_SIG_GATEWAY_KEY_ID,
        "hmac-sha256",
        DEMO_ADD_RESPONSE_SIG_GATEWAY_NONCE,
      ],
    ],
  );
  // Tampering the gateway signature bytes fails only that label.
  assert.equal(addResponseSignatureResponseTamperedVerification.length, 2);
  assert.equal(addResponseSignatureResponseTamperedVerification[0].ok, true);
  assert.equal(
    addResponseSignatureResponseTamperedVerification[0].label,
    DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL,
  );
  assert.equal(addResponseSignatureResponseTamperedVerification[1].ok, false);
  assert.equal(
    addResponseSignatureResponseTamperedVerification[1].label,
    DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL,
  );
  assert.equal(
    addResponseSignatureResponseTamperedVerification[1].code,
    DEMO_ADD_RESPONSE_SIG_TAMPER_CODE,
  );

  // Printed lines: header + status + dual ok + tamper isolation —
  // byte-exact, between the dual-signed segment and the
  // fetch-adapter segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("addResponseSignature multi-party response:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 4), [
    `addResponseSignature response status: ${DEMO_GATEWAY_RESPONSE_STATUS}`,
    `addResponseSignature verification: merchant OK (label ${DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL}, keyid="${DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID}", alg="ed25519"), gateway OK (label ${DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL}, keyid="${DEMO_ADD_RESPONSE_SIG_GATEWAY_KEY_ID}", alg="hmac-sha256")`,
    `addResponseSignature after gateway signature tampering: gateway FAILED (code ${DEMO_ADD_RESPONSE_SIG_TAMPER_CODE}: ${addResponseSignatureResponseTamperedVerification[1].reason}), merchant still OK (label ${DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL}, keyid="${DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID}", alg="ed25519")`,
  ]);
  // The verifyAllResponseLabels segment follows the
  // addResponseSignature segment.
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(
    lines[headerIdx + 5]!.startsWith(
      "verifyAllResponseLabels multi-label response verification:",
    ),
  );
});

test("demo addResponseSignature segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) =>
      l.startsWith("addResponseSignature multi-party response:"),
    );
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Allowed-algs whitelist:"));
  const a = start(first.lines);
  const b = start(second.lines);
  const aEnd = end(first.lines);
  const bEnd = end(second.lines);
  assert.ok(a !== -1 && b !== -1 && aEnd !== -1 && bEnd !== -1);
  // Only the merchant ed25519 key pair is fresh per run and the
  // signatures themselves are never printed, so the segment's
  // printed lines — header, status, both verifications and the
  // tamper isolation — are byte-identical between runs.
  assert.deepEqual(
    first.lines.slice(a, aEnd),
    second.lines.slice(b, bEnd),
  );
});

test("demo verifyAllResponseLabels segment verifies both labels of the dual-signed response in one response entry-point call", async () => {
  const {
    lines,
    verifyAllResponseLabelsVerification,
    verifyAllResponseLabelsTamperedVerification,
    verifyAllResponseLabelsRequiredStrippedVerification,
  } = await runDemo();

  // Both labels verify with their own pinned keyids/algs/nonces —
  // the merchant with ed25519, the gateway with hmac-sha256 — the
  // same dual-signed response the addResponseSignature segment
  // fetched, now checked through the response entry point.
  assert.equal(verifyAllResponseLabelsVerification.length, 2);
  assert.deepEqual(
    verifyAllResponseLabelsVerification.map((r) => [
      r.label,
      r.ok,
      r.keyId,
      r.alg,
      r.nonce,
    ]),
    [
      [
        DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL,
        true,
        DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID,
        "ed25519",
        DEMO_ADD_RESPONSE_SIG_MERCHANT_NONCE,
      ],
      [
        DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL,
        true,
        DEMO_ADD_RESPONSE_SIG_GATEWAY_KEY_ID,
        "hmac-sha256",
        DEMO_ADD_RESPONSE_SIG_GATEWAY_NONCE,
      ],
    ],
  );
  // Tampering one body byte fails *both* labels: the digest check
  // runs for every label whenever a `content-digest` header is
  // present, so a body tamper has no per-label isolation — unlike
  // the signature-byte tamper above, which fails only the gateway
  // label.
  assert.equal(verifyAllResponseLabelsTamperedVerification.length, 2);
  assert.equal(verifyAllResponseLabelsTamperedVerification[0].ok, false);
  assert.equal(
    verifyAllResponseLabelsTamperedVerification[0].label,
    DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL,
  );
  assert.equal(
    verifyAllResponseLabelsTamperedVerification[0].code,
    DEMO_VERIFY_ALL_RESPONSE_LABELS_TAMPER_CODE,
  );
  assert.equal(verifyAllResponseLabelsTamperedVerification[1].ok, false);
  assert.equal(
    verifyAllResponseLabelsTamperedVerification[1].label,
    DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL,
  );
  assert.equal(
    verifyAllResponseLabelsTamperedVerification[1].code,
    DEMO_VERIFY_ALL_RESPONSE_LABELS_TAMPER_CODE,
  );

  // Printed lines: header + status + dual ok + both-fail tamper +
  // required-labels header + required pass + stripped-gateway fail —
  // byte-exact, between the addResponseSignature segment and the
  // fetch-adapter segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("verifyAllResponseLabels multi-label response verification:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx + 1, headerIdx + 7), [
    `verifyAllResponseLabels response status: ${DEMO_GATEWAY_RESPONSE_STATUS}`,
    `verifyAllResponseLabels verification: merchant OK (label ${DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL}, keyid="${DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID}", alg="ed25519"), gateway OK (label ${DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL}, keyid="${DEMO_ADD_RESPONSE_SIG_GATEWAY_KEY_ID}", alg="hmac-sha256")`,
    `verifyAllResponseLabels after body tampering (amount 10000 -> 10001): merchant FAILED (code ${DEMO_VERIFY_ALL_RESPONSE_LABELS_TAMPER_CODE}: ${verifyAllResponseLabelsTamperedVerification[0].reason}), gateway FAILED (code ${DEMO_VERIFY_ALL_RESPONSE_LABELS_TAMPER_CODE}: ${verifyAllResponseLabelsTamperedVerification[1].reason})`,
    `Required co-signatures (response): verifyAllResponseLabels with requiredLabels ["${DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL}", "${DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL}"] demands both labels be on the wire — a response whose present labels merely all pass is not enough`,
    `verifyAllResponseLabels required-label verification: merchant OK (label ${DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL}, keyid="${DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID}", alg="ed25519"), gateway OK (label ${DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL}, keyid="${DEMO_ADD_RESPONSE_SIG_GATEWAY_KEY_ID}", alg="hmac-sha256")`,
    `verifyAllResponseLabels after gateway label stripped: gateway FAILED (code ${DEMO_VERIFY_ALL_RESPONSE_LABELS_REQUIRED_CODE}: ${verifyAllResponseLabelsRequiredStrippedVerification[1].reason}), merchant still OK (label ${DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL}, keyid="${DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID}", alg="ed25519")`,
  ]);
  // The response OrThrow segment follows the verifyAllResponseLabels segment.
  assert.equal(lines[headerIdx + 7], "");
  assert.ok(
    lines[headerIdx + 8]!.startsWith("Response throwing verification:"),
  );
});

test("demo verifyAllResponseLabels segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) =>
      l.startsWith(
        "verifyAllResponseLabels multi-label response verification:",
      ),
    );
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Fetch-adapter response verification:"));
  const a = start(first.lines);
  const b = start(second.lines);
  const aEnd = end(first.lines);
  const bEnd = end(second.lines);
  assert.ok(a !== -1 && b !== -1 && aEnd !== -1 && bEnd !== -1);
  // Only the merchant ed25519 key pair is fresh per run and the
  // signatures themselves are never printed, so the segment's
  // printed lines — header, status, both verifications, the
  // both-fail tamper, the required-labels pass, and the response
  // OrThrow pass — are byte-identical between runs.
  assert.deepEqual(
    first.lines.slice(a, aEnd),
    second.lines.slice(b, bEnd),
  );
});

test("demo verifyAllResponseLabels requiredLabels segment reports a stripped gateway label as a synthetic missing-label failure", async () => {
  const {
    lines,
    verifyAllResponseLabelsRequiredVerification,
    verifyAllResponseLabelsRequiredStrippedVerification,
  } = await runDemo();

  // With requiredLabels set, the dual-signed response verifies label
  // by label — both co-signatures on the wire, both ok, with their
  // own pinned keyids/algs/nonces.
  assert.equal(verifyAllResponseLabelsRequiredVerification.length, 2);
  assert.deepEqual(
    verifyAllResponseLabelsRequiredVerification.map((r) => [
      r.label,
      r.ok,
      r.keyId,
      r.alg,
      r.nonce,
    ]),
    [
      [
        DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL,
        true,
        DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID,
        "ed25519",
        DEMO_ADD_RESPONSE_SIG_MERCHANT_NONCE,
      ],
      [
        DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL,
        true,
        DEMO_ADD_RESPONSE_SIG_GATEWAY_KEY_ID,
        "hmac-sha256",
        DEMO_ADD_RESPONSE_SIG_GATEWAY_NONCE,
      ],
    ],
  );
  // Strip the gateway label from both signature headers and the same
  // call still reports the merchant label ok, while the gateway label
  // comes back as a synthetic MISSING_REQUIRED_LABEL failure appended
  // after the wire-order results — a downgrade that drops a
  // co-signature is a fail-closed policy failure, not a silent
  // absence (without requiredLabels the same stripped response would
  // verify with only the merchant result, and a naive
  // `results.every((r) => r.ok)` check would pass).
  assert.equal(
    verifyAllResponseLabelsRequiredStrippedVerification.length,
    2,
  );
  assert.equal(
    verifyAllResponseLabelsRequiredStrippedVerification[0].label,
    DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL,
  );
  assert.equal(
    verifyAllResponseLabelsRequiredStrippedVerification[0].ok,
    true,
  );
  assert.equal(
    verifyAllResponseLabelsRequiredStrippedVerification[1].label,
    DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL,
  );
  assert.equal(
    verifyAllResponseLabelsRequiredStrippedVerification[1].ok,
    false,
  );
  assert.equal(
    verifyAllResponseLabelsRequiredStrippedVerification[1].code,
    DEMO_VERIFY_ALL_RESPONSE_LABELS_REQUIRED_CODE,
  );

  // Printed lines: the required-labels header + both passes, in
  // order, after the body-tamper line and before the fetch-adapter
  // segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("verifyAllResponseLabels multi-label response verification:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx + 4, headerIdx + 7), [
    `Required co-signatures (response): verifyAllResponseLabels with requiredLabels ["${DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL}", "${DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL}"] demands both labels be on the wire — a response whose present labels merely all pass is not enough`,
    `verifyAllResponseLabels required-label verification: merchant OK (label ${DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL}, keyid="${DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID}", alg="ed25519"), gateway OK (label ${DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL}, keyid="${DEMO_ADD_RESPONSE_SIG_GATEWAY_KEY_ID}", alg="hmac-sha256")`,
    `verifyAllResponseLabels after gateway label stripped: gateway FAILED (code ${DEMO_VERIFY_ALL_RESPONSE_LABELS_REQUIRED_CODE}: ${verifyAllResponseLabelsRequiredStrippedVerification[1].reason}), merchant still OK (label ${DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL}, keyid="${DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID}", alg="ed25519")`,
  ]);
  // The response OrThrow segment follows the verifyAllResponseLabels segment.
  assert.equal(lines[headerIdx + 7], "");
  assert.ok(
    lines[headerIdx + 8]!.startsWith("Response throwing verification:"),
  );

  // Deterministic double run: only the port (never printed) and the
  // merchant key pair are fresh per run, so the segment's lines are
  // byte-identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("verifyAllResponseLabels multi-label response verification:"),
  );
  assert.ok(againIdx !== -1);
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 7),
    lines.slice(headerIdx, headerIdx + 7),
  );
});

test("demo response OrThrow segment returns the verified identity and throws a VerifyError carrying verifyResults on a status tamper", async () => {
  const {
    lines,
    verifyResponseOrThrowVerification,
    verifyAllResponseLabelsOrThrowTamperedError,
    verifyAllResponseLabelsOrThrowTamperedIsVerifyError,
    verifyAllResponseLabelsOrThrowTamperedVerification,
  } = await runDemo();

  // The throwing single-label call returns the merchant identity
  // directly — no result object — with the pinned keyid/alg/nonce
  // and the two covered components.
  assert.equal(
    verifyResponseOrThrowVerification.label,
    DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL,
  );
  assert.equal(
    verifyResponseOrThrowVerification.keyId,
    DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID,
  );
  assert.equal(verifyResponseOrThrowVerification.alg, "ed25519");
  assert.equal(
    verifyResponseOrThrowVerification.nonce,
    DEMO_ADD_RESPONSE_SIG_MERCHANT_NONCE,
  );
  assert.equal(verifyResponseOrThrowVerification.created, DEMO_CREATED);
  assert.equal(verifyResponseOrThrowVerification.tag, undefined);
  assert.deepEqual(verifyResponseOrThrowVerification.coveredComponents, [
    "@status",
    "content-digest",
  ]);

  // The status flip throws the first failing label's VerifyError:
  // merchant, SIGNATURE_MISMATCH, and the error passes the
  // isVerifyError guard.
  assert.equal(verifyAllResponseLabelsOrThrowTamperedIsVerifyError, true);
  assert.equal(
    verifyAllResponseLabelsOrThrowTamperedError.code,
    DEMO_GATEWAY_RESPONSE_TAMPER_CODE,
  );
  assert.equal(
    verifyAllResponseLabelsOrThrowTamperedError.label,
    DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL,
  );

  // The attached verifyResults carry both labels' verdicts: both
  // fail with SIGNATURE_MISMATCH, because both signatures cover
  // @status — the throwing call hides neither.
  assert.deepEqual(
    verifyAllResponseLabelsOrThrowTamperedError.verifyResults?.map((r) => [
      r.label,
      r.ok,
      r.code,
    ]),
    [
      [
        DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL,
        false,
        DEMO_GATEWAY_RESPONSE_TAMPER_CODE,
      ],
      [
        DEMO_ADD_RESPONSE_SIG_GATEWAY_LABEL,
        false,
        DEMO_GATEWAY_RESPONSE_TAMPER_CODE,
      ],
    ],
  );

  // The contrast pass agrees with the attachment, label for label.
  assert.deepEqual(
    verifyAllResponseLabelsOrThrowTamperedVerification.map((r) => [
      r.label,
      r.ok,
      r.code,
    ]),
    verifyAllResponseLabelsOrThrowTamperedError.verifyResults?.map((r) => [
      r.label,
      r.ok,
      r.code,
    ]),
  );

  // Printed lines: header + identity ok + tamper throw with the
  // per-label ok values — byte-exact, between the
  // verifyAllResponseLabels segment and the fetch-adapter segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Response throwing verification:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 3), [
    "Response throwing verification: the same dual-signed loopback settlement response, now verified with the throwing response entry points — verifyResponseOrThrow returns the verified identity instead of a result object, and verifyAllResponseLabelsOrThrow throws the first failing label's VerifyError with the full per-label array attached as verifyResults — the exception-flow shape a settlement-webhook receiver uses to reject a bad gateway signature in one call",
    `verifyResponseOrThrow on the dual-signed response: OK (label ${DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL}, keyid="${DEMO_ADD_RESPONSE_SIG_MERCHANT_KEY_ID}", alg="ed25519", nonce="${DEMO_ADD_RESPONSE_SIG_MERCHANT_NONCE}")`,
    `verifyAllResponseLabelsOrThrow after status tampering (200 -> 500): FAILED (threw VerifyError for label "${DEMO_ADD_RESPONSE_SIG_MERCHANT_LABEL}", code ${DEMO_GATEWAY_RESPONSE_TAMPER_CODE}: ${verifyAllResponseLabelsOrThrowTamperedError.reason}; verifyResults: merchant ok=false, gateway ok=false)`,
  ]);
  // The fetch-adapter segment follows the response OrThrow segment.
  assert.equal(lines[headerIdx + 3], "");
  assert.ok(
    lines[headerIdx + 4]!.startsWith("Fetch-adapter response verification:"),
  );

  // Deterministic double run: only the port (never printed) and the
  // merchant key pair are fresh per run, so the segment's lines are
  // byte-identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Response throwing verification:"),
  );
  assert.ok(againIdx !== -1);
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 3),
    lines.slice(headerIdx, headerIdx + 3),
  );
});

test("demo allowed-algs whitelist segment verifies ed25519 and rejects RSA-PSS before crypto", async () => {
  const {
    lines,
    allowedAlgsEdVerification,
    allowedAlgsRsaVerification,
  } = await runDemo();

  // Pinned segment clock.
  assert.equal(DEMO_ALLOWED_ALGS_NOW, DEMO_CREATED + 60);

  // The whitelisted ed25519 signature verifies with its pinned identity.
  assert.equal(allowedAlgsEdVerification.ok, true);
  assert.equal(allowedAlgsEdVerification.label, DEMO_ALLOWED_ALGS_LABEL);
  assert.equal(allowedAlgsEdVerification.keyId, DEMO_ALLOWED_ALGS_ED_KEY_ID);
  assert.equal(allowedAlgsEdVerification.alg, "ed25519");
  assert.equal(allowedAlgsEdVerification.nonce, DEMO_ALLOWED_ALGS_ED_NONCE);

  // The RSA-PSS signature is rejected by policy, not by crypto:
  // the wire alg is reported and the rejection code is exact, even
  // though the RSA public key handed to the verifier is correct.
  assert.equal(allowedAlgsRsaVerification.ok, false);
  assert.equal(allowedAlgsRsaVerification.label, DEMO_ALLOWED_ALGS_LABEL);
  assert.equal(
    allowedAlgsRsaVerification.keyId,
    DEMO_ALLOWED_ALGS_RSA_KEY_ID,
  );
  assert.equal(allowedAlgsRsaVerification.alg, "rsa-pss-sha512");
  assert.equal(
    allowedAlgsRsaVerification.nonce,
    DEMO_ALLOWED_ALGS_RSA_NONCE,
  );
  assert.equal(allowedAlgsRsaVerification.code, DEMO_ALLOWED_ALGS_REJECT_CODE);
  assert.equal(
    allowedAlgsRsaVerification.reason,
    'signature alg "rsa-pss-sha512" is not in the allowedAlgs whitelist',
  );

  // Printed lines: header + whitelisted ok + policy rejection —
  // byte-exact, between the dual-signed segment and the
  // JWKS requireHttps segment.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Allowed-algs whitelist:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 3), [
    'Allowed-algs whitelist: a gateway that only accepts ed25519 verifies both signatures under allowedAlgs ["ed25519"] — the ed25519 signature verifies, the RSA-PSS signature is rejected with ALG_NOT_ALLOWED before any cryptographic verification, so a foreign algorithm never reaches the crypto path',
    `Whitelisted algorithm verifies: the same request signed with ed25519 verified under allowedAlgs ["ed25519"]: OK (label ${DEMO_ALLOWED_ALGS_LABEL}, keyid="${DEMO_ALLOWED_ALGS_ED_KEY_ID}", alg="ed25519", nonce="${DEMO_ALLOWED_ALGS_ED_NONCE}")`,
    `Non-whitelisted algorithm rejected: the same request signed with RSA-PSS verified under allowedAlgs ["ed25519"]: FAILED (label ${DEMO_ALLOWED_ALGS_LABEL}, keyid="${DEMO_ALLOWED_ALGS_RSA_KEY_ID}", alg="rsa-pss-sha512", code ${DEMO_ALLOWED_ALGS_REJECT_CODE}: ${allowedAlgsRsaVerification.reason})`,
  ]);
  // The JWKS requireHttps segment follows the allowed-algs segment.
  assert.equal(lines[headerIdx + 3], "");
  assert.ok(lines[headerIdx + 4]!.startsWith("JWKS requireHttps:"));
});

test("demo allowed-algs whitelist segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Allowed-algs whitelist:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("JWKS requireHttps:"));
  const a = start(first.lines);
  const b = start(second.lines);
  const aEnd = end(first.lines);
  const bEnd = end(second.lines);
  assert.ok(a !== -1 && b !== -1 && aEnd !== -1 && bEnd !== -1);
  // Only the RSA key pair is cached per process and the signatures
  // themselves are never printed, so the segment's printed lines —
  // including the blank separator before JWKS — are identical even
  // though RSA-PSS signing is randomized.
  assert.deepEqual(
    second.lines.slice(b, bEnd),
    first.lines.slice(a, aEnd),
  );
});

test("demo signed-response segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Signed response verification:"));
  const a = start(first.lines);
  const b = start(second.lines);
  assert.ok(a !== -1 && b !== -1);
  // Only the loopback port (never printed) and the key pair are fresh
  // per run, so the segment's printed tail is identical.
  assert.deepEqual(second.lines.slice(b), first.lines.slice(a));
});

test("demo response-signing segment signs a response with @status and rejects a 200 -> 500 status tamper", async () => {
  const {
    lines,
    responseSigningSigned,
    responseSigningVerification,
    responseSigningTamperedVerification,
  } = await runDemo();

  // Pinned segment constants.
  assert.equal(DEMO_RESPONSE_SIGNING_LABEL, "sig1");
  assert.equal(DEMO_RESPONSE_SIGNING_KEY_ID, "demo-response-signing-1");
  assert.equal(DEMO_RESPONSE_SIGNING_STATUS, 200);
  assert.equal(DEMO_RESPONSE_SIGNING_TAMPERED_STATUS, 500);
  assert.equal(DEMO_RESPONSE_SIGNING_TAMPER_CODE, "SIGNATURE_MISMATCH");
  assert.equal(
    DEMO_RESPONSE_SIGNING_BODY,
    JSON.stringify({ settled: true, amount: 100 }),
  );

  // The signed response carries the default response coverage:
  // `@status` plus `content-digest` for the body, and the input
  // response itself is not mutated into a request shape.
  assert.equal(responseSigningSigned.status, DEMO_RESPONSE_SIGNING_STATUS);
  assert.equal(responseSigningSigned.body, DEMO_RESPONSE_SIGNING_BODY);
  assert.deepEqual(responseSigningSigned.coveredComponents, [
    "@status",
    "content-digest",
  ]);

  // Verification passes with the pinned identity and coverage.
  assert.equal(responseSigningVerification.ok, true);
  assert.equal(responseSigningVerification.label, DEMO_RESPONSE_SIGNING_LABEL);
  assert.equal(
    responseSigningVerification.keyId,
    DEMO_RESPONSE_SIGNING_KEY_ID,
  );
  assert.equal(responseSigningVerification.alg, "ed25519");
  assert.equal(
    responseSigningVerification.nonce,
    DEMO_RESPONSE_SIGNING_NONCE,
  );
  assert.deepEqual(responseSigningVerification.coveredComponents, [
    "@status",
    "content-digest",
  ]);

  // Flipping the status 200 -> 500 fails the cryptographic check:
  // `@status` is part of the signed bytes.
  assert.equal(responseSigningTamperedVerification.ok, false);
  assert.equal(
    responseSigningTamperedVerification.code,
    DEMO_RESPONSE_SIGNING_TAMPER_CODE,
  );

  // Printed lines: header + Signature-Input + ok + tamper isolation
  // — byte-exact, as the closing segment of the demo lines.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Response signing:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "Response signing: signResponse / verifyResponse sign a settlement response directly — the response-side entry points, not a request signed through signRequest and adapted with fromNodeResponse — covering @status plus content-digest by default, so the status code and the body digest are both part of the signed bytes",
    `Response Signature-Input: ${responseSigningSigned.headers["signature-input"]}`,
    `Response signing verification: OK (label ${DEMO_RESPONSE_SIGNING_LABEL}, keyid="${DEMO_RESPONSE_SIGNING_KEY_ID}", alg="ed25519", nonce="${DEMO_RESPONSE_SIGNING_NONCE}", status ${DEMO_RESPONSE_SIGNING_STATUS}, covered "@status" "content-digest")`,
    `Response signing verification after status tampering (200 -> 500): FAILED (code ${DEMO_RESPONSE_SIGNING_TAMPER_CODE}: ${responseSigningTamperedVerification.reason})`,
  ]);
  // The segment is followed by the HMAC oct JWK segment (blank
  // separator, then its header), which is followed by the
  // private-key JWK segment that closes the demo.
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(
    lines[headerIdx + 5]!.startsWith("HMAC oct JWK key distribution:"),
  );
});

test("demo response-signing segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Response signing:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("HMAC oct JWK key distribution:"));
  const a = start(first.lines);
  const b = start(second.lines);
  const aEnd = end(first.lines);
  const bEnd = end(second.lines);
  assert.ok(a !== -1 && b !== -1 && aEnd !== -1 && bEnd !== -1);
  // Only the key pair is fresh per run and signature bytes are
  // never printed, so the response-signing segment's lines are
  // identical.
  assert.deepEqual(
    first.lines.slice(a, aEnd),
    second.lines.slice(b, bEnd),
  );
});

test("demo oct JWK segment exports, imports and verifies an HMAC secret, and rejects short secrets", async () => {
  const {
    lines,
    octJwkKty,
    octJwkKid,
    octJwkAlg,
    octJwkKeyLength,
    octJwkVerification,
    octJwkExportError,
    octJwkImportError,
  } = await runDemo();
  const out = lines.join("\n");

  // The exported JWK's shape: oct, the exported kid and alg, and
  // the 43-char `k` of a 32-byte secret — the secret itself is never
  // in the result.
  assert.equal(octJwkKty, "oct");
  assert.equal(octJwkKid, DEMO_OCT_JWK_KEY_ID);
  assert.equal(octJwkAlg, "HS256");
  assert.equal(octJwkKeyLength, 43);

  // The imported key is the same secret, so the round-trip request
  // verifies under the exported kid.
  assert.equal(octJwkVerification.ok, true);
  assert.equal(octJwkVerification.label, "sig1");
  assert.equal(octJwkVerification.keyId, DEMO_OCT_JWK_KEY_ID);
  assert.equal(octJwkVerification.alg, "hmac-sha256");
  assert.equal(octJwkVerification.nonce, DEMO_OCT_JWK_NONCE);

  // Both floor rejections carry the pinned messages.
  assert.equal(octJwkExportError, DEMO_HMAC_GUARD_ERRORS[0]);
  assert.equal(octJwkImportError, DEMO_OCT_JWK_IMPORT_ERROR);

  // Independent re-derivation: exporting the same fixed secret again
  // yields the same oct shape, and a request signed with the
  // original secret verifies against a key imported from that fresh
  // export — the round-trip is the library's behavior, not a
  // fixture echo.
  const fresh = exportSymmetricKeyJwk(DEMO_OCT_JWK_SECRET, {
    alg: "HS256",
    kid: DEMO_OCT_JWK_KEY_ID,
  });
  assert.equal(fresh.kty, "oct");
  assert.equal(fresh.kid, DEMO_OCT_JWK_KEY_ID);
  assert.equal(fresh.alg, "HS256");
  assert.equal(fresh.k.length, 43);
  const reimported = importSymmetricKeyJwk(
    JSON.parse(JSON.stringify(fresh)) as unknown,
  );
  const crossSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_OCT_JWK_KEY_ID,
      alg: "hmac-sha256",
      key: DEMO_OCT_JWK_SECRET,
      created: DEMO_CREATED,
      nonce: DEMO_OCT_JWK_NONCE,
    },
  );
  assert.equal(
    verifyRequest(crossSigned, { key: reimported, now: DEMO_CREATED + 60 })
      .ok,
    true,
  );

  // Printed lines: header, shape, verification, both rejections.
  assert.match(
    out,
    /HMAC oct JWK key distribution: a fixed 32-byte HMAC secret is exported as an oct JWK \(HS256, kid "hmac-key-1"\)/,
  );
  assert.match(
    out,
    /oct JWK: kty="oct" kid="hmac-key-1" alg="HS256" k length 43 chars/,
  );
  assert.match(
    out,
    /oct JWK round-trip verification: OK \(label sig1, keyid="hmac-key-1", alg="hmac-sha256", nonce="demo-nonce-oct-jwk-001"\)/,
  );
  assert.match(
    out,
    /Short secret rejected at export: assertHmacSecretLength: hmac-sha256 secret must be at least 32 bytes/,
  );
  assert.match(
    out,
    /Short oct JWK rejected at import: importSymmetricKeyJwk: invalid JWK: hmac-sha256 secret must be at least 32 bytes/,
  );

  // Ordering: the segment follows the response-signing segment and
  // is followed by the HMAC secret generation segment (blank
  // separator, then its header) — byte-exact lines.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("HMAC oct JWK key distribution:"),
  );
  assert.ok(headerIdx !== -1);
  const tamperIdx = lines.findIndex((l) =>
    l.startsWith("Response signing verification after status tampering"),
  );
  assert.ok(tamperIdx !== -1 && tamperIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), [
    `HMAC oct JWK key distribution: a fixed 32-byte HMAC secret is exported as an oct JWK (HS256, kid "${DEMO_OCT_JWK_KEY_ID}") and read back through a JSON wire round-trip — the symmetric half of JWK key distribution, for gateway key rotation over JWKS`,
    `oct JWK: kty="oct" kid="${DEMO_OCT_JWK_KEY_ID}" alg="HS256" k length 43 chars (32 bytes base64url, no padding; the secret itself is never printed)`,
    `oct JWK round-trip verification: OK (label sig1, keyid="${DEMO_OCT_JWK_KEY_ID}", alg="hmac-sha256", nonce="${DEMO_OCT_JWK_NONCE}")`,
    `Short secret rejected at export: ${DEMO_HMAC_GUARD_ERRORS[0]}`,
    `Short oct JWK rejected at import: ${DEMO_OCT_JWK_IMPORT_ERROR}`,
  ]);
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(
    lines[headerIdx + 6]!.startsWith("HMAC secret generation and rotation:"),
  );
});

test("demo oct JWK segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("HMAC oct JWK key distribution:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) =>
      l.startsWith("HMAC secret generation and rotation:"),
    );
  const a = start(first.lines);
  const b = start(second.lines);
  const aEnd = end(first.lines);
  const bEnd = end(second.lines);
  assert.ok(a !== -1 && b !== -1 && aEnd !== -1 && bEnd !== -1);
  // Only fixed strings, the JWK shape and the pinned floor
  // rejections are printed — the secret and the signature bytes
  // never appear — so the segment is identical.
  assert.deepEqual(
    first.lines.slice(a, aEnd),
    second.lines.slice(b, bEnd),
  );
});

test("demo HMAC secret generation segment mints, signs, verifies and rotates secrets, and rejects below-floor generation", async () => {
  const {
    lines,
    hmacSecretGenSha256Bytes,
    hmacSecretGenSha512Bytes,
    hmacSecretGenSha256Verification,
    hmacSecretGenSha512Verification,
    hmacSecretGenFloorError,
    hmacSecretRotationVerification,
    hmacSecretRotationOldSecretVerification,
  } = await runDemo();
  const out = lines.join("\n");

  // Only the lengths are recorded — the generated secret bytes
  // themselves never appear in the result.
  assert.equal(hmacSecretGenSha256Bytes, 32);
  assert.equal(hmacSecretGenSha512Bytes, 64);

  // Both freshly minted secrets sign and verify.
  assert.equal(hmacSecretGenSha256Verification.ok, true);
  assert.equal(hmacSecretGenSha256Verification.label, "sig1");
  assert.equal(
    hmacSecretGenSha256Verification.keyId,
    DEMO_HMAC_SECRET_GEN_KEY_ID,
  );
  assert.equal(hmacSecretGenSha256Verification.alg, "hmac-sha256");
  assert.equal(
    hmacSecretGenSha256Verification.nonce,
    DEMO_HMAC_SECRET_GEN_NONCE,
  );
  assert.equal(hmacSecretGenSha512Verification.ok, true);
  assert.equal(hmacSecretGenSha512Verification.label, "sig1");
  assert.equal(
    hmacSecretGenSha512Verification.keyId,
    DEMO_HMAC_SECRET_GEN_512_KEY_ID,
  );
  assert.equal(hmacSecretGenSha512Verification.alg, "hmac-sha512");
  assert.equal(
    hmacSecretGenSha512Verification.nonce,
    DEMO_HMAC_SECRET_GEN_512_NONCE,
  );

  // The below-floor generation carries the pinned wording — the
  // same `assertHmacSecretLength` text the sign/verify side uses
  // for a weak key, cross-checked against the floor the oct-JWK
  // segment pins in `DEMO_HMAC_GUARD_ERRORS[0]` (31 bytes there,
  // 16 here — the wording is identical apart from the byte count).
  assert.equal(hmacSecretGenFloorError, DEMO_HMAC_SECRET_GEN_FLOOR_ERROR);
  assert.equal(
    hmacSecretGenFloorError,
    DEMO_HMAC_GUARD_ERRORS[0].replace("got 31 bytes", "got 16 bytes"),
  );

  // Rotation: the new secret signs and verifies, the superseded
  // secret fails the same signature with SIGNATURE_MISMATCH.
  assert.equal(hmacSecretRotationVerification.ok, true);
  assert.equal(hmacSecretRotationVerification.label, "sig1");
  assert.equal(
    hmacSecretRotationVerification.keyId,
    DEMO_HMAC_SECRET_GEN_ROTATED_KEY_ID,
  );
  assert.equal(hmacSecretRotationVerification.alg, "hmac-sha256");
  assert.equal(
    hmacSecretRotationVerification.nonce,
    DEMO_HMAC_SECRET_GEN_ROTATED_NONCE,
  );
  assert.equal(hmacSecretRotationOldSecretVerification.ok, false);
  assert.equal(
    hmacSecretRotationOldSecretVerification.code,
    DEMO_HMAC_SECRET_GEN_ROTATION_MISMATCH_CODE,
  );

  // Independent re-derivation: a freshly minted secret signs and
  // verifies on its own, two consecutive draws differ, a rotated
  // secret's signature fails under the superseded secret, and an
  // explicit 16-byte generation throws the pinned wording — the
  // loop is the library's behavior, not a fixture echo.
  const fresh = generateHmacSecret();
  assert.equal(fresh.length, 32);
  const fresh512 = generateHmacSecret("hmac-sha512");
  assert.equal(fresh512.length, 64);
  assert.notDeepEqual(fresh, generateHmacSecret());
  const crossSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_HMAC_SECRET_GEN_KEY_ID,
      alg: "hmac-sha256",
      key: secretKey(fresh),
      created: DEMO_CREATED,
      nonce: DEMO_HMAC_SECRET_GEN_NONCE,
    },
  );
  assert.equal(
    verifyRequest(crossSigned, { key: secretKey(fresh), now: DEMO_CREATED + 60 })
      .ok,
    true,
  );
  const rotated = generateHmacSecret();
  const rotatedSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_HMAC_SECRET_GEN_ROTATED_KEY_ID,
      alg: "hmac-sha256",
      key: secretKey(rotated),
      created: DEMO_CREATED,
      nonce: DEMO_HMAC_SECRET_GEN_ROTATED_NONCE,
    },
  );
  assert.equal(
    verifyRequest(rotatedSigned, {
      key: secretKey(fresh),
      now: DEMO_CREATED + 60,
    }).code,
    "SIGNATURE_MISMATCH",
  );
  assert.throws(
    () => generateHmacSecret("hmac-sha256", 16),
    (e: unknown) =>
      (e as Error).message === DEMO_HMAC_SECRET_GEN_FLOOR_ERROR,
  );

  // Printed lines: header, lengths, both verifications, the floor
  // rejection, rotation ok and old-secret failure.
  assert.match(
    out,
    /HMAC secret generation and rotation: generateHmacSecret\(\) mints a fresh hmac-sha256 secret/,
  );
  assert.match(
    out,
    /Generated hmac-sha256 secret: 32 bytes; generated hmac-sha512 secret: 64 bytes/,
  );
  assert.match(
    out,
    /Generated hmac-sha256 secret verification: OK \(label sig1, keyid="hmac-gen-key-1", alg="hmac-sha256", nonce="demo-nonce-hmac-secret-gen-001"\)/,
  );
  assert.match(
    out,
    /Generated hmac-sha512 secret verification: OK \(label sig1, keyid="hmac-gen-key-512-1", alg="hmac-sha512", nonce="demo-nonce-hmac-secret-gen-512-001"\)/,
  );
  assert.match(
    out,
    /Below-floor generation rejected: assertHmacSecretLength: hmac-sha256 secret must be at least 32 bytes/,
  );
  assert.match(
    out,
    /Rotated secret verification: OK \(label sig1, keyid="hmac-gen-rotated-key-1", alg="hmac-sha256", nonce="demo-nonce-hmac-secret-gen-rotated-001"\)/,
  );
  assert.match(
    out,
    /Old secret verifying the rotated signature: FAILED \(code SIGNATURE_MISMATCH/,
  );

  // Ordering: the segment follows the HMAC oct JWK segment and is
  // followed by the key-introspection segment (blank separator,
  // then its header) — byte-exact lines.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("HMAC secret generation and rotation:"),
  );
  assert.ok(headerIdx !== -1);
  const octIdx = lines.findIndex((l) =>
    l.startsWith("HMAC oct JWK key distribution:"),
  );
  assert.ok(octIdx !== -1 && octIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 7), [
    `HMAC secret generation and rotation: generateHmacSecret() mints a fresh hmac-sha256 secret (32 bytes) and generateHmacSecret("hmac-sha512") a 64-byte one — the key-management closed loop the demo's fixed gateway secret skips: mint, sign, verify, then rotate; only lengths and algorithms are printed, never the secret bytes`,
    `Generated hmac-sha256 secret: 32 bytes; generated hmac-sha512 secret: 64 bytes (fresh CSPRNG draws — lengths and algs only, the secrets themselves are never printed)`,
    `Generated hmac-sha256 secret verification: OK (label sig1, keyid="${DEMO_HMAC_SECRET_GEN_KEY_ID}", alg="hmac-sha256", nonce="${DEMO_HMAC_SECRET_GEN_NONCE}")`,
    `Generated hmac-sha512 secret verification: OK (label sig1, keyid="${DEMO_HMAC_SECRET_GEN_512_KEY_ID}", alg="hmac-sha512", nonce="${DEMO_HMAC_SECRET_GEN_512_NONCE}")`,
    `Below-floor generation rejected: ${DEMO_HMAC_SECRET_GEN_FLOOR_ERROR}`,
    `Rotated secret verification: OK (label sig1, keyid="${DEMO_HMAC_SECRET_GEN_ROTATED_KEY_ID}", alg="hmac-sha256", nonce="${DEMO_HMAC_SECRET_GEN_ROTATED_NONCE}") — the new secret signs and verifies`,
    `Old secret verifying the rotated signature: FAILED (code ${hmacSecretRotationOldSecretVerification.code}: ${hmacSecretRotationOldSecretVerification.reason}) — the old secret no longer verifies a signature made after rotation`,
  ]);
  assert.equal(lines[headerIdx + 7], "");
  assert.ok(lines[headerIdx + 8]!.startsWith("Key introspection:"));

  // Double-run determinism: only lengths, algs and verdicts are
  // printed — the secret bytes never appear — so the segment is
  // identical across runs.
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("HMAC secret generation and rotation:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Private-key JWK import:"));
  assert.ok(start(lines) !== -1 && end(lines) !== -1);
  assert.ok(start(second.lines) !== -1 && end(second.lines) !== -1);
  assert.deepEqual(
    lines.slice(start(lines), end(lines)),
    second.lines.slice(start(second.lines), end(second.lines)),
  );
});

test("demo key-introspection segment describes each signing key's shape, infers its alg, and refuses a mismatched pairing", async () => {
  const {
    lines,
    keyIntrospectionEd25519Description,
    keyIntrospectionEd25519Alg,
    keyIntrospectionP256Description,
    keyIntrospectionP256Alg,
    keyIntrospectionHmacDescription,
    keyIntrospectionHmacAlg,
    keyIntrospectionHmacAsEd25519,
  } = await runDemo();
  const out = lines.join("\n");

  // DemoResult fields: the pinned shape wording and inferred alg
  // per key, and the mismatched pairing refused.
  assert.equal(
    keyIntrospectionEd25519Description,
    DEMO_KEY_INTROSPECTION_ED25519_DESCRIPTION,
  );
  assert.equal(
    keyIntrospectionEd25519Alg,
    DEMO_KEY_INTROSPECTION_ED25519_ALG,
  );
  assert.equal(
    keyIntrospectionP256Description,
    DEMO_KEY_INTROSPECTION_P256_DESCRIPTION,
  );
  assert.equal(keyIntrospectionP256Alg, DEMO_KEY_INTROSPECTION_P256_ALG);
  assert.equal(
    keyIntrospectionHmacDescription,
    DEMO_KEY_INTROSPECTION_HMAC_DESCRIPTION,
  );
  assert.equal(keyIntrospectionHmacAlg, DEMO_KEY_INTROSPECTION_HMAC_ALG);
  assert.equal(keyIntrospectionHmacAsEd25519, false);

  // Independent re-derivation: fresh keys of each shape describe
  // and infer identically outside the demo, and the mismatched
  // pairing is false there too — the segment reports the
  // library's behavior, not a fixture echo.
  const { privateKey: freshEd } = generateEd25519KeyPair();
  const freshP256 = generateP256KeyPair();
  const freshHmac = secretKey(generateHmacSecret());
  assert.equal(
    describeKey(freshEd),
    DEMO_KEY_INTROSPECTION_ED25519_DESCRIPTION,
  );
  assert.equal(
    inferAlgFromKeyShape(freshEd),
    DEMO_KEY_INTROSPECTION_ED25519_ALG,
  );
  assert.equal(
    describeKey(freshP256.privateKey),
    DEMO_KEY_INTROSPECTION_P256_DESCRIPTION,
  );
  assert.equal(
    inferAlgFromKeyShape(freshP256.privateKey),
    DEMO_KEY_INTROSPECTION_P256_ALG,
  );
  assert.equal(
    describeKey(freshHmac),
    DEMO_KEY_INTROSPECTION_HMAC_DESCRIPTION,
  );
  assert.equal(
    inferAlgFromKeyShape(freshHmac),
    DEMO_KEY_INTROSPECTION_HMAC_ALG,
  );
  assert.equal(algMatchesKeyShape("ed25519", freshHmac), false);
  assert.equal(algMatchesKeyShape("ed25519", freshEd), true);
  assert.equal(
    algMatchesKeyShape("ecdsa-p256-sha256", freshP256.privateKey),
    true,
  );
  assert.equal(algMatchesKeyShape("hmac-sha256", freshHmac), true);

  // Printed lines: header, one line per key, the mismatch line.
  assert.match(
    out,
    /Key introspection: describeKey names each signing key by shape/,
  );
  assert.match(out, /ed25519 key: an asymmetric ed25519 key -> alg "ed25519"/);
  assert.match(
    out,
    /P-256 key: an asymmetric ec key \(prime256v1\) -> alg "ecdsa-p256-sha256"/,
  );
  assert.match(
    out,
    /HMAC secret: a secret \(symmetric\) key -> alg "hmac-sha256"/,
  );
  assert.match(
    out,
    /Mismatched pairing: algMatchesKeyShape\("ed25519", HMAC secret\) is false/,
  );

  // Ordering: the segment follows the HMAC secret generation
  // segment and is followed by the private-key JWK segment
  // (blank separator, then its header) — byte-exact lines.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Key introspection:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), [
    `Key introspection: describeKey names each signing key by shape and inferAlgFromKeyShape maps the shape to its algorithm — the pairing check a caller runs before signing, so a wrong alg is caught before any crypto runs; only shapes are printed, never key bytes`,
    `ed25519 key: ${DEMO_KEY_INTROSPECTION_ED25519_DESCRIPTION} -> alg "${DEMO_KEY_INTROSPECTION_ED25519_ALG}"`,
    `P-256 key: ${DEMO_KEY_INTROSPECTION_P256_DESCRIPTION} -> alg "${DEMO_KEY_INTROSPECTION_P256_ALG}"`,
    `HMAC secret: ${DEMO_KEY_INTROSPECTION_HMAC_DESCRIPTION} -> alg "${DEMO_KEY_INTROSPECTION_HMAC_ALG}"`,
    `Mismatched pairing: algMatchesKeyShape("ed25519", HMAC secret) is false — an HMAC secret is not an ed25519 key, so the pairing is refused before signing`,
  ]);
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(lines[headerIdx + 6]!.startsWith("Private-key JWK import:"));
  assert.equal(lines[headerIdx - 1], "");
  assert.ok(
    lines[headerIdx - 8]!.startsWith("HMAC secret generation and rotation:"),
  );

  // Double-run determinism: only shapes, algs and the verdict are
  // printed — no key bytes — so the segment is identical across runs.
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Key introspection:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Private-key JWK import:"));
  assert.ok(start(lines) !== -1 && end(lines) !== -1);
  assert.ok(start(second.lines) !== -1 && end(second.lines) !== -1);
  assert.deepEqual(
    lines.slice(start(lines), end(lines)),
    second.lines.slice(start(second.lines), end(second.lines)),
  );
});

test("demo private-key JWK segment imports a fixed ed25519 private JWK, signs with it, and rejects a JWK without \"d\"", async () => {
  const {
    lines,
    privateJwkKty,
    privateJwkCrv,
    privateJwkKid,
    privateJwkVerification,
    privateJwkImportError,
  } = await runDemo();
  const out = lines.join("\n");

  // The imported JWK's shape: OKP / Ed25519 under the pinned kid —
  // the `d` and `x` bytes themselves never appear in the result.
  assert.equal(privateJwkKty, "OKP");
  assert.equal(privateJwkCrv, "Ed25519");
  assert.equal(privateJwkKid, DEMO_PRIVATE_JWK_KEY_ID);

  // The imported key is the KMS-exported signing key, so the
  // round-trip request verifies under the exported kid.
  assert.equal(privateJwkVerification.ok, true);
  assert.equal(privateJwkVerification.label, "sig1");
  assert.equal(privateJwkVerification.keyId, DEMO_PRIVATE_JWK_KEY_ID);
  assert.equal(privateJwkVerification.alg, "ed25519");
  assert.equal(privateJwkVerification.nonce, DEMO_PRIVATE_JWK_NONCE);

  // The stripped JWK is rejected with the pinned missing-member
  // message.
  assert.equal(privateJwkImportError, DEMO_PRIVATE_JWK_IMPORT_ERROR);

  // Independent re-derivation: importing the same fixed JWK again
  // yields a private ed25519 key whose public half matches the
  // fixture's `x`, and a request signed with it verifies against
  // that public half — the round-trip is the library's behavior,
  // not a fixture echo.
  const reimported = importPrivateKeyJwk(
    JSON.parse(JSON.stringify(DEMO_PRIVATE_JWK)) as unknown,
  );
  assert.equal(reimported.type, "private");
  assert.equal(reimported.asymmetricKeyType, "ed25519");
  const reimportedPublic = createPublicKey(reimported);
  const reimportedPublicJwk = reimportedPublic.export({
    format: "jwk",
  }) as unknown as { x: string };
  assert.equal(reimportedPublicJwk.x, DEMO_PRIVATE_JWK.x);
  const crossSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_PRIVATE_JWK_KEY_ID,
      alg: "ed25519",
      key: reimported,
      created: DEMO_CREATED,
      nonce: DEMO_PRIVATE_JWK_NONCE,
    },
  );
  assert.equal(
    verifyRequest(crossSigned, { key: reimportedPublic, now: DEMO_CREATED + 60 })
      .ok,
    true,
  );

  // Printed lines: header, shape, verification, the rejection.
  assert.match(
    out,
    /Private-key JWK import: a fixed ed25519 private JWK is read back through a JSON wire round-trip with importPrivateKeyJwk/,
  );
  assert.match(
    out,
    /Private JWK: kty="OKP" crv="Ed25519" kid="private-jwk-key-1"/,
  );
  assert.match(
    out,
    /Private JWK round-trip verification: OK \(label sig1, keyid="private-jwk-key-1", alg="ed25519", nonce="demo-nonce-private-jwk-001"\)/,
  );
  assert.match(
    out,
    /Private JWK without "d" rejected at import: importPrivateKeyJwk: invalid JWK: missing or empty "d"/,
  );

  // Ordering: the segment follows the HMAC oct JWK segment and is
  // followed by the private-key JWK export round-trip segment
  // (backlog #1245) — a blank separator, then its header.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Private-key JWK import:"),
  );
  assert.ok(headerIdx !== -1);
  const octIdx = lines.findIndex((l) =>
    l.startsWith("HMAC oct JWK key distribution:"),
  );
  assert.ok(octIdx !== -1 && octIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    `Private-key JWK import: a fixed ed25519 private JWK is read back through a JSON wire round-trip with importPrivateKeyJwk — the asymmetric half of JWK key distribution, for KMS-exported signing keys; the private key material itself is never printed`,
    `Private JWK: kty="OKP" crv="Ed25519" kid="${DEMO_PRIVATE_JWK_KEY_ID}" (d and x are never printed)`,
    `Private JWK round-trip verification: OK (label sig1, keyid="${DEMO_PRIVATE_JWK_KEY_ID}", alg="ed25519", nonce="${DEMO_PRIVATE_JWK_NONCE}")`,
    `Private JWK without "d" rejected at import: ${DEMO_PRIVATE_JWK_IMPORT_ERROR}`,
  ]);
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(
    lines[headerIdx + 5]!.startsWith(
      "Private-key JWK export round-trip:",
    ),
  );
});

test("demo private-key JWK export round-trip segment exports a fresh key, re-imports it, signs with it, and rejects a public key at export", async () => {
  const {
    lines,
    privateJwkExportKty,
    privateJwkExportCrv,
    privateJwkExportVerification,
    privateJwkExportPublicKeyError,
  } = await runDemo();
  const out = lines.join("\n");

  // The exported JWK's shape: OKP / Ed25519 — the `d` and `x`
  // bytes themselves never appear in the result.
  assert.equal(privateJwkExportKty, "OKP");
  assert.equal(privateJwkExportCrv, "Ed25519");

  // The re-imported exported key is the signing key, so the
  // round-trip request verifies under the exported kid.
  assert.equal(privateJwkExportVerification.ok, true);
  assert.equal(privateJwkExportVerification.label, "sig1");
  assert.equal(
    privateJwkExportVerification.keyId,
    DEMO_PRIVATE_JWK_EXPORT_KEY_ID,
  );
  assert.equal(privateJwkExportVerification.alg, "ed25519");
  assert.equal(
    privateJwkExportVerification.nonce,
    DEMO_PRIVATE_JWK_EXPORT_NONCE,
  );

  // The public half is rejected at the private exporter with the
  // pinned caller-configuration message.
  assert.equal(
    privateJwkExportPublicKeyError,
    DEMO_PRIVATE_JWK_EXPORT_PUBLIC_KEY_ERROR,
  );

  // Independent re-derivation: a fresh key pair exported, carried
  // through a JSON wire round-trip and re-imported, re-exports to
  // byte-identical `x` and `d` — the loop preserves the key — and
  // a request signed with the re-imported key verifies against
  // the generated public half; the public half is rejected at
  // export with the same pinned message. The round-trip is the
  // library's behavior, not a fixture echo.
  const pair = generateEd25519KeyPair();
  const exported = exportPrivateKeyJwk(pair.privateKey);
  const reimported = importPrivateKeyJwk(
    JSON.parse(JSON.stringify(exported)) as unknown,
  );
  assert.equal(reimported.type, "private");
  assert.equal(reimported.asymmetricKeyType, "ed25519");
  const reexported = exportPrivateKeyJwk(reimported);
  assert.equal(reexported.kty, "OKP");
  assert.equal(reexported.crv, "Ed25519");
  assert.equal(reexported.x, exported.x);
  assert.equal(reexported.d, exported.d);
  const crossSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_PRIVATE_JWK_EXPORT_KEY_ID,
      alg: "ed25519",
      key: reimported,
      created: DEMO_CREATED,
      nonce: DEMO_PRIVATE_JWK_EXPORT_NONCE,
    },
  );
  assert.equal(
    verifyRequest(crossSigned, {
      key: pair.publicKey,
      now: DEMO_CREATED + 60,
    }).ok,
    true,
  );
  assert.throws(
    () => exportPrivateKeyJwk(pair.publicKey),
    (e: unknown) =>
      e instanceof Error &&
      e.message === DEMO_PRIVATE_JWK_EXPORT_PUBLIC_KEY_ERROR,
  );

  // Printed lines: header, shape, verification, the rejection —
  // and the `d` bytes never appear anywhere in the output.
  assert.match(
    out,
    /Private-key JWK export round-trip: generateEd25519KeyPair\(\) is exported with exportPrivateKeyJwk/,
  );
  assert.match(
    out,
    /Exported private JWK: kty="OKP" crv="Ed25519" \(d and x are never printed\)/,
  );
  assert.match(
    out,
    /Private JWK export round-trip verification: OK \(label sig1, keyid="private-jwk-export-key-1", alg="ed25519", nonce="demo-nonce-private-jwk-export-001"\)/,
  );
  assert.match(
    out,
    /Public key rejected at private export: exportPrivateKeyJwk: expected an ed25519 private KeyObject, got type=public/,
  );

  // Ordering: the segment follows the private-key JWK import
  // segment and is followed by the per-curve private-key JWK
  // export segment (backlog #1300) — byte-exact lines.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Private-key JWK export round-trip:"),
  );
  assert.ok(headerIdx !== -1);
  const importIdx = lines.findIndex((l) =>
    l.startsWith("Private-key JWK import:"),
  );
  assert.ok(importIdx !== -1 && importIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    `Private-key JWK export round-trip: generateEd25519KeyPair() is exported with exportPrivateKeyJwk, carried through a JSON wire round-trip and read back with importPrivateKeyJwk — the generate -> export -> wire -> import -> sign loop a KMS backup/restore closes without a PEM detour; the private key material itself is never printed`,
    `Exported private JWK: kty="OKP" crv="Ed25519" (d and x are never printed)`,
    `Private JWK export round-trip verification: OK (label sig1, keyid="${DEMO_PRIVATE_JWK_EXPORT_KEY_ID}", alg="ed25519", nonce="${DEMO_PRIVATE_JWK_EXPORT_NONCE}")`,
    `Public key rejected at private export: ${DEMO_PRIVATE_JWK_EXPORT_PUBLIC_KEY_ERROR}`,
  ]);
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(
    lines[headerIdx + 5]!.startsWith(
      "Per-curve private-key JWK export:",
    ),
  );

  // Double-run determinism: only the JWK shape, verdicts and the
  // pinned rejection are printed — the key bytes and the
  // signature bytes never appear — so the segment is identical
  // across runs.
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Private-key JWK export round-trip:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Verified handler:"));
  assert.ok(start(lines) !== -1 && end(lines) !== -1);
  assert.ok(start(second.lines) !== -1 && end(second.lines) !== -1);
  assert.deepEqual(
    lines.slice(start(lines), end(lines)),
    second.lines.slice(start(second.lines), end(second.lines)),
  );
});

test("demo per-curve private-key JWK export segment exports P-256/P-384/P-521/RSA keys, re-imports them with the shared importer, and re-exports byte-identical", async () => {
  const {
    lines,
    perCurvePrivateJwkKty,
    perCurvePrivateJwkCrv,
    perCurvePrivateJwkRsaNLength,
    perCurvePrivateJwkRoundTripsOk,
  } = await runDemo();
  const out = lines.join("\n");

  // The exported JWKs' shapes: EC per curve, RSA with no crv —
  // the key material itself never appears in the result.
  assert.deepEqual(perCurvePrivateJwkKty, ["EC", "EC", "EC", "RSA"]);
  assert.deepEqual(perCurvePrivateJwkCrv, [
    "P-256",
    "P-384",
    "P-521",
    "RSA",
  ]);
  assert.equal(perCurvePrivateJwkRsaNLength, 342);
  assert.equal(perCurvePrivateJwkRoundTripsOk, true);

  // Independent re-derivation: one fresh key pair per curve,
  // exported with its per-curve exporter, carried through a JSON
  // wire round-trip and read back with the shared
  // importPrivateKeyJwk, re-exports byte-identical member for
  // member — the loop preserves the key — and the re-imported key
  // is a private key of the right family. The round-trip is the
  // library's behavior, not a fixture echo. (There are no
  // per-curve importers: the one importer dispatches on kty/crv.)
  const p256Pair = generateP256KeyPair();
  const p256Exported = exportPrivateKeyJwkP256(p256Pair.privateKey);
  const p256Reimported = importPrivateKeyJwk(
    JSON.parse(JSON.stringify(p256Exported)) as unknown,
  );
  assert.equal(p256Reimported.type, "private");
  assert.equal(p256Reimported.asymmetricKeyType, "ec");
  const p256Reexported = exportPrivateKeyJwkP256(p256Reimported);
  assert.equal(p256Reexported.kty, "EC");
  assert.equal(p256Reexported.crv, "P-256");
  assert.equal(p256Reexported.x, p256Exported.x);
  assert.equal(p256Reexported.y, p256Exported.y);
  assert.equal(p256Reexported.d, p256Exported.d);
  const p384Pair = generateP384KeyPair();
  const p384Exported = exportPrivateKeyJwkP384(p384Pair.privateKey);
  const p384Reimported = importPrivateKeyJwk(
    JSON.parse(JSON.stringify(p384Exported)) as unknown,
  );
  assert.equal(p384Reimported.type, "private");
  assert.equal(p384Reimported.asymmetricKeyType, "ec");
  const p384Reexported = exportPrivateKeyJwkP384(p384Reimported);
  assert.equal(p384Reexported.kty, "EC");
  assert.equal(p384Reexported.crv, "P-384");
  assert.equal(p384Reexported.x, p384Exported.x);
  assert.equal(p384Reexported.y, p384Exported.y);
  assert.equal(p384Reexported.d, p384Exported.d);
  const p521Pair = generateP521KeyPair();
  const p521Exported = exportPrivateKeyJwkP521(p521Pair.privateKey);
  const p521Reimported = importPrivateKeyJwk(
    JSON.parse(JSON.stringify(p521Exported)) as unknown,
  );
  assert.equal(p521Reimported.type, "private");
  assert.equal(p521Reimported.asymmetricKeyType, "ec");
  const p521Reexported = exportPrivateKeyJwkP521(p521Reimported);
  assert.equal(p521Reexported.kty, "EC");
  assert.equal(p521Reexported.crv, "P-521");
  assert.equal(p521Reexported.x, p521Exported.x);
  assert.equal(p521Reexported.y, p521Exported.y);
  assert.equal(p521Reexported.d, p521Exported.d);
  const rsaPair = generateRsaPssKeyPair();
  const rsaExported = exportPrivateKeyJwkRsa(rsaPair.privateKey);
  const rsaReimported = importPrivateKeyJwk(
    JSON.parse(JSON.stringify(rsaExported)) as unknown,
  );
  assert.equal(rsaReimported.type, "private");
  assert.equal(rsaReimported.asymmetricKeyType, "rsa");
  const rsaReexported = exportPrivateKeyJwkRsa(rsaReimported);
  assert.equal(rsaReexported.kty, "RSA");
  assert.equal(rsaReexported.n, rsaExported.n);
  assert.equal(rsaReexported.e, rsaExported.e);
  assert.equal(rsaReexported.d, rsaExported.d);
  assert.equal(rsaReexported.p, rsaExported.p);
  assert.equal(rsaReexported.q, rsaExported.q);
  assert.equal(rsaReexported.dp, rsaExported.dp);
  assert.equal(rsaReexported.dq, rsaExported.dq);
  assert.equal(rsaReexported.qi, rsaExported.qi);
  assert.equal(rsaExported.n.length, 342);

  // Printed lines: header, one shape line per curve, the 4/4
  // verdict — and no key material anywhere in the output.
  assert.match(
    out,
    /Per-curve private-key JWK export: P-256, P-384, P-521 and RSA keys are exported with exportPrivateKeyJwkP256\/P384\/P521\/Rsa/,
  );
  assert.match(
    out,
    /P-256 private JWK: kty="EC" crv="P-256" \(x, y and d are never printed\)/,
  );
  assert.match(
    out,
    /P-384 private JWK: kty="EC" crv="P-384" \(x, y and d are never printed\)/,
  );
  assert.match(
    out,
    /P-521 private JWK: kty="EC" crv="P-521" \(x, y and d are never printed\)/,
  );
  assert.match(
    out,
    /RSA private JWK: kty="RSA" n length 342 chars \(2048-bit modulus; d, p, q, dp, dq and qi are never printed\)/,
  );
  assert.match(
    out,
    /Per-curve private JWK round-trips: 4\/4 re-exports byte-identical \(P-256, P-384, P-521, RSA\)/,
  );

  // Ordering: the segment follows the ed25519 private-key JWK
  // export round-trip segment and is followed by the
  // verified-handler segment (blank separator, then its header) —
  // byte-exact lines.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-curve private-key JWK export:"),
  );
  assert.ok(headerIdx !== -1);
  const exportIdx = lines.findIndex((l) =>
    l.startsWith("Private-key JWK export round-trip:"),
  );
  assert.ok(exportIdx !== -1 && exportIdx < headerIdx);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 6), [
    `Per-curve private-key JWK export: P-256, P-384, P-521 and RSA keys are exported with exportPrivateKeyJwkP256/P384/P521/Rsa, carried through a JSON wire round-trip and read back with the shared importPrivateKeyJwk — the same generate -> export -> wire -> import loop as the ed25519 segment, per curve; only the JWK shapes are printed, never the key material`,
    `P-256 private JWK: kty="EC" crv="P-256" (x, y and d are never printed)`,
    `P-384 private JWK: kty="EC" crv="P-384" (x, y and d are never printed)`,
    `P-521 private JWK: kty="EC" crv="P-521" (x, y and d are never printed)`,
    `RSA private JWK: kty="RSA" n length 342 chars (2048-bit modulus; d, p, q, dp, dq and qi are never printed)`,
    `Per-curve private JWK round-trips: 4/4 re-exports byte-identical (P-256, P-384, P-521, RSA)`,
  ]);
  assert.equal(lines[headerIdx + 6], "");
  assert.ok(lines[headerIdx + 7]!.startsWith("Verified handler:"));

  // Double-run determinism: only the JWK shapes and the verdict
  // are printed — the key bytes never appear — so the segment is
  // identical across runs.
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Per-curve private-key JWK export:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Verified handler:"));
  assert.ok(start(lines) !== -1 && end(lines) !== -1);
  assert.ok(start(second.lines) !== -1 && end(second.lines) !== -1);
  assert.deepEqual(
    lines.slice(start(lines), end(lines)),
    second.lines.slice(start(second.lines), end(second.lines)),
  );
});

test("demo private-key JWK segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Private-key JWK import:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Verified handler:"));
  const a = start(first.lines);
  const b = start(second.lines);
  const aEnd = end(first.lines);
  const bEnd = end(second.lines);
  assert.ok(a !== -1 && b !== -1 && aEnd !== -1 && bEnd !== -1);
  // Only fixed strings, the JWK shape and the pinned rejection are
  // printed — the key bytes and the signature bytes never appear —
  // so the segment is identical.
  assert.deepEqual(
    first.lines.slice(a, aEnd),
    second.lines.slice(b, bEnd),
  );
});

test("demo verified-handler segment runs a signed, a tampered-signature, and an unsigned request through createVerifiedHandler", async () => {
  const {
    lines,
    verifiedHandlerSignedStatus,
    verifiedHandlerTamperedStatus,
    verifiedHandlerTamperedCode,
    verifiedHandlerUnsignedStatus,
    verifiedHandlerUnsignedCode,
  } = await runDemo();

  // Pinned segment constants.
  assert.equal(DEMO_VERIFIED_HANDLER_PATH, "/webhook");
  assert.equal(DEMO_VERIFIED_HANDLER_KEY_ID, "demo-verified-handler-1");
  assert.equal(
    DEMO_VERIFIED_HANDLER_NONCE,
    "demo-nonce-verified-handler-001",
  );
  assert.equal(
    DEMO_VERIFIED_HANDLER_BODY,
    JSON.stringify({ settled: true, amount: 100 }),
  );
  assert.equal(DEMO_VERIFIED_HANDLER_TAMPER_CODE, "SIGNATURE_MISMATCH");
  assert.equal(
    DEMO_VERIFIED_HANDLER_UNSIGNED_CODE,
    "MISSING_SIGNATURE_INPUT",
  );

  // The wire verdicts: signed reaches the business handler (200),
  // the flipped signature and the missing signature are both
  // answered 401 with the pinned codes before the handler runs.
  assert.equal(verifiedHandlerSignedStatus, 200);
  assert.equal(verifiedHandlerTamperedStatus, 401);
  assert.equal(
    verifiedHandlerTamperedCode,
    DEMO_VERIFIED_HANDLER_TAMPER_CODE,
  );
  assert.equal(verifiedHandlerUnsignedStatus, 401);
  assert.equal(
    verifiedHandlerUnsignedCode,
    DEMO_VERIFIED_HANDLER_UNSIGNED_CODE,
  );

  // Independent re-derivation: a fresh server with a fresh key pair
  // gives the same three verdicts — the demo's numbers come from
  // the handler, not from a fixture echo.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const server = createServer(
    createVerifiedHandler(
      { key: publicKey, now: DEMO_CREATED + 60 },
      (_req, res) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      },
    ),
  );
  try {
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    const port = (server.address() as AddressInfo).port;
    const url = `http://127.0.0.1:${port}${DEMO_VERIFIED_HANDLER_PATH}`;
    const signed = signRequest(
      {
        method: "POST",
        url,
        headers: { "content-type": "application/json" },
        body: DEMO_VERIFIED_HANDLER_BODY,
      },
      {
        keyId: DEMO_VERIFIED_HANDLER_KEY_ID,
        alg: "ed25519",
        key: privateKey,
        created: DEMO_CREATED,
        nonce: DEMO_VERIFIED_HANDLER_NONCE,
      },
    );
    const tamperedSignature = (
      signed.headers["signature"] as string
    ).replace(/=:([A-Za-z0-9+/])/, (_match, c: string) =>
      `=:${c === "A" ? "B" : "A"}`,
    );
    const post = (
      headers: Record<string, string | undefined>,
    ): Promise<{ status: number; body: string }> =>
      new Promise((resolvePromise, rejectPromise) => {
        const req = request(
          {
            host: "127.0.0.1",
            port,
            path: DEMO_VERIFIED_HANDLER_PATH,
            method: "POST",
            headers,
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on("data", (c: Buffer) => chunks.push(c));
            res.on("end", () =>
              resolvePromise({
                status: res.statusCode ?? 0,
                body: Buffer.concat(chunks).toString("utf8"),
              }),
            );
            res.on("error", rejectPromise);
          },
        );
        req.on("error", rejectPromise);
        req.end(DEMO_VERIFIED_HANDLER_BODY);
      });
    const wireHeaders = {
      "Content-Type": "application/json",
      "Signature-Input": signed.headers["signature-input"] as string,
      Signature: signed.headers["signature"] as string,
      "Content-Digest": signed.headers["content-digest"] as string,
    };
    const reSigned = await post(wireHeaders);
    assert.equal(reSigned.status, 200);
    assert.equal(JSON.parse(reSigned.body).ok, true);
    const reTampered = await post({
      ...wireHeaders,
      Signature: tamperedSignature,
    });
    assert.equal(reTampered.status, 401);
    assert.equal(
      (JSON.parse(reTampered.body) as { code: string }).code,
      DEMO_VERIFIED_HANDLER_TAMPER_CODE,
    );
    const reUnsigned = await post({ "Content-Type": "application/json" });
    assert.equal(reUnsigned.status, 401);
    assert.equal(
      (JSON.parse(reUnsigned.body) as { code: string }).code,
      DEMO_VERIFIED_HANDLER_UNSIGNED_CODE,
    );
  } finally {
    server.closeAllConnections();
    server.close();
  }

  // Printed lines: header + three verdicts, byte-exact.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Verified handler:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "Verified handler: a real loopback server runs createVerifiedHandler — it verifies each request before the business handler runs, so a signed request reaches the handler while a bad or missing signature never does",
    "Signed request to the verified handler: 200 (verified, business handler ran)",
    "Tampered signature to the verified handler: 401 (code SIGNATURE_MISMATCH)",
    "Unsigned request to the verified handler: 401 (code MISSING_SIGNATURE_INPUT)",
  ]);

  // Ordering: the segment follows the private-key JWK segment and
  // is followed by the verified-fetch-handler segment (backlog
  // #1144) — a blank separator, then the fetch-handler header; the
  // signing-side guard segment still closes the demo after it.
  const jwkIdx = lines.findIndex((l) =>
    l.startsWith("Private-key JWK import:"),
  );
  assert.ok(jwkIdx !== -1 && jwkIdx < headerIdx);
  assert.equal(lines[headerIdx - 1], "");
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(
    lines[headerIdx + 5]!.startsWith("Verified fetch handler:"),
  );
});

test("demo verified-handler segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Verified handler:"));
  const a = start(first.lines);
  const b = start(second.lines);
  assert.ok(a !== -1 && b !== -1);
  // Only statuses and failure codes are printed — the key pair,
  // the signature bytes and the port never appear — so the tail
  // of the demo (verified-handler segment plus the deterministic
  // signing-side guard segment after it) is identical.
  assert.deepEqual(second.lines.slice(b), first.lines.slice(a));
});

test("demo verified-fetch-handler segment runs a signed, a tampered-signature, and an oversized request through createVerifiedFetchHandler", async () => {
  const {
    lines,
    verifiedFetchHandlerSignedStatus,
    verifiedFetchHandlerResponseSigned,
    verifiedFetchHandlerCalls,
    verifiedFetchHandlerTamperedStatus,
    verifiedFetchHandlerTamperedCode,
    verifiedFetchHandlerOversizedStatus,
    verifiedFetchHandlerOversizedCode,
  } = await runDemo();

  // Pinned segment constants.
  assert.equal(
    DEMO_VERIFIED_FETCH_HANDLER_URL,
    "http://127.0.0.1/webhook",
  );
  assert.equal(
    DEMO_VERIFIED_FETCH_HANDLER_KEY_ID,
    "demo-verified-fetch-handler-1",
  );
  assert.equal(
    DEMO_VERIFIED_FETCH_HANDLER_NONCE,
    "demo-nonce-verified-fetch-handler-001",
  );
  assert.equal(
    DEMO_VERIFIED_FETCH_HANDLER_BODY,
    JSON.stringify({ settled: true, amount: 100 }),
  );
  assert.equal(DEMO_VERIFIED_FETCH_HANDLER_MAX_BODY_BYTES, 64);
  assert.equal(
    Buffer.byteLength(DEMO_VERIFIED_FETCH_HANDLER_BODY),
    29,
  );
  assert.equal(
    Buffer.byteLength(DEMO_VERIFIED_FETCH_HANDLER_OVERSIZED_BODY),
    108,
  );
  assert.equal(
    DEMO_VERIFIED_FETCH_HANDLER_TAMPER_CODE,
    "SIGNATURE_MISMATCH",
  );
  assert.equal(
    DEMO_VERIFIED_FETCH_HANDLER_OVERSIZED_CODE,
    "BODY_TOO_LARGE",
  );

  // The verdicts: signed reaches the business handler (200) and the
  // response comes back signed, the flipped signature is answered
  // 401 before the handler runs, and the oversized body is refused
  // 413 before any verification runs.
  assert.equal(verifiedFetchHandlerSignedStatus, 200);
  assert.equal(verifiedFetchHandlerResponseSigned, true);
  assert.equal(verifiedFetchHandlerCalls, 1);
  assert.equal(verifiedFetchHandlerTamperedStatus, 401);
  assert.equal(
    verifiedFetchHandlerTamperedCode,
    DEMO_VERIFIED_FETCH_HANDLER_TAMPER_CODE,
  );
  assert.equal(verifiedFetchHandlerOversizedStatus, 413);
  assert.equal(
    verifiedFetchHandlerOversizedCode,
    DEMO_VERIFIED_FETCH_HANDLER_OVERSIZED_CODE,
  );

  // Independent re-derivation: a fresh key pair and a fresh handler
  // give the same verdicts — the demo's numbers come from the
  // handler, not from a fixture echo.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  let calls = 0;
  const fetchHandler = createVerifiedFetchHandler(
    { key: publicKey, now: DEMO_CREATED + 60 },
    () => {
      calls += 1;
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
    {
      maxBodyBytes: DEMO_VERIFIED_FETCH_HANDLER_MAX_BODY_BYTES,
      signResponses: [
        {
          key: privateKey,
          alg: "ed25519",
          keyId: DEMO_VERIFIED_FETCH_HANDLER_KEY_ID,
          created: DEMO_CREATED,
        },
      ],
    },
  );
  const signed = signRequest(
    {
      method: "POST",
      url: DEMO_VERIFIED_FETCH_HANDLER_URL,
      headers: { "content-type": "application/json" },
      body: DEMO_VERIFIED_FETCH_HANDLER_BODY,
    },
    {
      keyId: DEMO_VERIFIED_FETCH_HANDLER_KEY_ID,
      alg: "ed25519",
      key: privateKey,
      created: DEMO_CREATED,
      nonce: DEMO_VERIFIED_FETCH_HANDLER_NONCE,
    },
  );
  const tamperedSignature = (
    signed.headers["signature"] as string
  ).replace(/=:([A-Za-z0-9+/])/, (_match, c: string) =>
    `=:${c === "A" ? "B" : "A"}`,
  );
  const toFetchRequest = (
    headers: Record<string, string>,
    body: string,
  ): Request =>
    new Request(DEMO_VERIFIED_FETCH_HANDLER_URL, {
      method: "POST",
      headers,
      body,
    });
  const wireHeaders = {
    "Content-Type": "application/json",
    "Signature-Input": signed.headers["signature-input"] as string,
    Signature: signed.headers["signature"] as string,
    "Content-Digest": signed.headers["content-digest"] as string,
  };
  const reSigned = await fetchHandler(
    toFetchRequest(wireHeaders, DEMO_VERIFIED_FETCH_HANDLER_BODY),
  );
  assert.equal(reSigned.status, 200);
  assert.equal(calls, 1);
  const reSignedBody = await reSigned.text();
  const reSignedHeaders: Record<string, string> = {};
  reSigned.headers.forEach((value, name) => {
    reSignedHeaders[name] = value;
  });
  const reVerified = verifyResponse(
    {
      status: reSigned.status,
      headers: reSignedHeaders,
      body: reSignedBody,
    },
    { key: publicKey, now: DEMO_CREATED + 60 },
  );
  assert.equal(reVerified.ok, true);
  assert.deepEqual(JSON.parse(reSignedBody), { ok: true });
  const reTampered = await fetchHandler(
    toFetchRequest(
      { ...wireHeaders, Signature: tamperedSignature },
      DEMO_VERIFIED_FETCH_HANDLER_BODY,
    ),
  );
  assert.equal(reTampered.status, 401);
  assert.equal(
    (JSON.parse(await reTampered.text()) as { code: string }).code,
    DEMO_VERIFIED_FETCH_HANDLER_TAMPER_CODE,
  );
  assert.equal(calls, 1);
  const reOversized = await fetchHandler(
    toFetchRequest(
      { "Content-Type": "application/json" },
      DEMO_VERIFIED_FETCH_HANDLER_OVERSIZED_BODY,
    ),
  );
  assert.equal(reOversized.status, 413);
  assert.equal(
    (JSON.parse(await reOversized.text()) as { code: string }).code,
    DEMO_VERIFIED_FETCH_HANDLER_OVERSIZED_CODE,
  );
  assert.equal(calls, 1);

  // Printed lines: header + three verdicts, byte-exact.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Verified fetch handler:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "Verified fetch handler: createVerifiedFetchHandler is the fetch twin of createVerifiedHandler — the same verify-before-handler loop over a standard Request/Response pair, with no server and no network; a signed request reaches the business handler and the response comes back signed, a bad signature never reaches it, and an over-large body is refused before any verification",
    "Signed request to the verified fetch handler: 200 (verified, business handler ran, response signature verifies)",
    "Tampered signature to the verified fetch handler: 401 (code SIGNATURE_MISMATCH, business handler did not run)",
    "Oversized request to the verified fetch handler: 413 (code BODY_TOO_LARGE, refused before verification)",
  ]);

  // Ordering: the segment follows the verified-handler segment and
  // is followed by the signing-side guard segment that closes the
  // demo — a blank separator on each side.
  const handlerIdx = lines.findIndex((l) =>
    l.startsWith("Verified handler:"),
  );
  assert.ok(handlerIdx !== -1 && handlerIdx < headerIdx);
  assert.equal(lines[headerIdx - 1], "");
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(
    lines[headerIdx + 5]!.startsWith("Signing-side guard rejections:"),
  );
});

test("demo verified-fetch-handler segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Verified fetch handler:"));
  const a = start(first.lines);
  const b = start(second.lines);
  assert.ok(a !== -1 && b !== -1);
  // Only statuses and failure codes are printed — the key pair and
  // the signature bytes never appear — so the tail of the demo
  // (verified-fetch-handler segment plus the deterministic
  // signing-side guard segment after it) is identical.
  assert.deepEqual(second.lines.slice(b), first.lines.slice(a));
});

test("demo JWKS requireHttps segment rejects a plaintext endpoint at construction and fetches it with the option off", async () => {
  const {
    jwksRequireHttpsError,
    jwksRequireHttpsRejectedFetchCalls,
    jwksRequireHttpsHttpsConstruction,
    jwksRequireHttpsResolved,
    jwksRequireHttpsSize,
    jwksRequireHttpsDefaultFetchCalls,
  } = await runDemo();
  assert.equal(DEMO_JWKS_REQUIRE_HTTPS_KEY_ID, "demo-jwks-require-https-1");
  assert.equal(
    DEMO_JWKS_REQUIRE_HTTPS_ERROR,
    "JwksKeyStore: `requireHttps` requires https: for the JWKS endpoint, got \"http:\"",
  );
  assert.equal(DEMO_JWKS_REQUIRE_HTTPS_REJECTED_FETCH_CALLS, 0);
  assert.equal(DEMO_JWKS_REQUIRE_HTTPS_SIZE, 1);
  assert.equal(DEMO_JWKS_REQUIRE_HTTPS_DEFAULT_FETCH_CALLS, 1);
  assert.equal(jwksRequireHttpsError, DEMO_JWKS_REQUIRE_HTTPS_ERROR);
  assert.equal(
    jwksRequireHttpsRejectedFetchCalls,
    DEMO_JWKS_REQUIRE_HTTPS_REJECTED_FETCH_CALLS,
  );
  assert.equal(jwksRequireHttpsHttpsConstruction, true);
  assert.equal(jwksRequireHttpsResolved, true);
  assert.equal(jwksRequireHttpsSize, DEMO_JWKS_REQUIRE_HTTPS_SIZE);
  assert.equal(
    jwksRequireHttpsDefaultFetchCalls,
    DEMO_JWKS_REQUIRE_HTTPS_DEFAULT_FETCH_CALLS,
  );
  // Independent reproduction of the same three steps, outside runDemo(),
  // over a real loopback server (zero external network).
  const { publicKey } = generateEd25519KeyPair();
  let directHits = 0;
  const directSockets = new Set<Socket>();
  const directServer = createServer((req, res) => {
    directHits++;
    res.setHeader("content-type", "application/json");
    res.end(
      JSON.stringify({
        keys: [
          {
            ...exportPublicKeyJwk(publicKey),
            kid: DEMO_JWKS_REQUIRE_HTTPS_KEY_ID,
          },
        ],
      }),
    );
  });
  directServer.on("connection", (socket) => {
    directSockets.add(socket);
    socket.on("close", () => {
      directSockets.delete(socket);
    });
  });
  try {
    const directPort = await new Promise<AddressInfo>((resolve, reject) => {
      directServer.on("error", reject);
      directServer.listen(0, "127.0.0.1", () => {
        resolve(directServer.address() as AddressInfo);
      });
    }).then((info) => info.port);
    const directUrl = `http://127.0.0.1:${directPort}/.well-known/jwks.json`;
    assert.throws(
      () => new JwksKeyStore(directUrl, { requireHttps: true }),
      (err: unknown) =>
        err instanceof Error &&
        err.message === DEMO_JWKS_REQUIRE_HTTPS_ERROR,
    );
    assert.equal(directHits, jwksRequireHttpsRejectedFetchCalls);
    assert.doesNotThrow(
      () => new JwksKeyStore(DEMO_JWKS_URL, { requireHttps: true }),
    );
    assert.equal(directHits, jwksRequireHttpsRejectedFetchCalls);
    const directStore = new JwksKeyStore(directUrl);
    await directStore.refresh();
    assert.equal(
      directStore.resolve(DEMO_JWKS_REQUIRE_HTTPS_KEY_ID) !== undefined,
      jwksRequireHttpsResolved,
    );
    assert.equal(directStore.size, jwksRequireHttpsSize);
    assert.equal(directHits, jwksRequireHttpsDefaultFetchCalls);
  } finally {
    for (const socket of directSockets) socket.destroy();
    await new Promise<void>((resolve) => {
      directServer.close(() => resolve());
    });
  }
});

test("demo lines contain the JWKS requireHttps segment (rejection, https construction, loopback fetch, followed by the per-label nonce requirement segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /JWKS requireHttps: JwksKeyStore requireHttps is an opt-in transport rule/);
  const headerIdx = lines.findIndex((l) => l.startsWith("JWKS requireHttps:"));
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "JWKS requireHttps: JwksKeyStore requireHttps is an opt-in transport rule — a plaintext JWKS endpoint is rejected at construction, before any fetch, so a path attacker cannot substitute the key set",
    `JWKS requireHttps over a loopback http: endpoint (requireHttps true): construction FAILED (${DEMO_JWKS_REQUIRE_HTTPS_ERROR}) after ${DEMO_JWKS_REQUIRE_HTTPS_REJECTED_FETCH_CALLS} fetches — the check runs before any network`,
    "JWKS requireHttps over an https: endpoint (requireHttps true): construction passed with no fetch attempted — the rule also intercepts a later https-to-http redirect when the response reports its final URL",
    `JWKS requireHttps over the same loopback http: endpoint (default off): refresh() succeeded after ${DEMO_JWKS_REQUIRE_HTTPS_DEFAULT_FETCH_CALLS} fetch, the snapshot holds ${DEMO_JWKS_REQUIRE_HTTPS_SIZE} key and resolve("${DEMO_JWKS_REQUIRE_HTTPS_KEY_ID}") returned a key — plaintext is allowed only for loopback development and tests`,
  ]);
  // The JWKS maxBodyBytes segment follows the requireHttps segment.
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(lines[headerIdx + 5]!.startsWith("JWKS maxBodyBytes:"));
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("JWKS requireHttps:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo JWKS maxBodyBytes segment rejects an oversized body and a lying Content-Length while the old snapshot keeps verifying", async () => {
  const {
    jwksMaxBodyError,
    jwksMaxBodyContentLengthError,
    jwksMaxBodyFetchCalls,
    jwksMaxBodyTextCalls,
    jwksMaxBodySize,
    jwksMaxBodyResolved,
    jwksMaxBodyLastRefreshedAt,
    jwksMaxBodyVerification,
  } = await runDemo();
  assert.equal(DEMO_JWKS_MAX_BODY_KEY_ID, "demo-jwks-max-body-1");
  assert.equal(DEMO_JWKS_MAX_BODY_SECOND_KEY_ID, "demo-jwks-max-body-2");
  assert.equal(DEMO_JWKS_MAX_BODY_BYTES, 128);
  assert.equal(DEMO_JWKS_MAX_BODY_HEALTHY_BYTES, 119);
  assert.equal(DEMO_JWKS_MAX_BODY_RECEIVED_BYTES, 228);
  assert.equal(
    DEMO_JWKS_MAX_BODY_ERROR,
    `JwksKeyStore: JWKS response from ${DEMO_JWKS_URL} exceeds the 128 byte body limit (received 228 bytes)`,
  );
  assert.equal(DEMO_JWKS_MAX_BODY_CONTENT_LENGTH, 999999);
  assert.equal(
    DEMO_JWKS_MAX_BODY_CONTENT_LENGTH_ERROR,
    `JwksKeyStore: JWKS response from ${DEMO_JWKS_URL} exceeds the 128 byte body limit (Content-Length: 999999 bytes)`,
  );
  assert.equal(DEMO_JWKS_MAX_BODY_FETCH_CALLS, 3);
  assert.equal(DEMO_JWKS_MAX_BODY_TEXT_CALLS, 2);
  assert.equal(DEMO_JWKS_MAX_BODY_SIZE, 1);
  assert.equal(DEMO_JWKS_MAX_BODY_LAST_REFRESHED_AT, DEMO_CREATED);
  assert.equal(jwksMaxBodyError, DEMO_JWKS_MAX_BODY_ERROR);
  assert.equal(
    jwksMaxBodyContentLengthError,
    DEMO_JWKS_MAX_BODY_CONTENT_LENGTH_ERROR,
  );
  assert.equal(jwksMaxBodyFetchCalls, DEMO_JWKS_MAX_BODY_FETCH_CALLS);
  assert.equal(jwksMaxBodyTextCalls, DEMO_JWKS_MAX_BODY_TEXT_CALLS);
  assert.equal(jwksMaxBodySize, DEMO_JWKS_MAX_BODY_SIZE);
  assert.equal(jwksMaxBodyResolved, true);
  assert.equal(
    jwksMaxBodyLastRefreshedAt,
    DEMO_JWKS_MAX_BODY_LAST_REFRESHED_AT,
  );
  assert.equal(jwksMaxBodyVerification.ok, true);
  assert.equal(jwksMaxBodyVerification.keyId, DEMO_JWKS_MAX_BODY_KEY_ID);
  assert.equal(jwksMaxBodyVerification.alg, "ed25519");
  // Independent reproduction of the same three refreshes, outside
  // runDemo(), over an injected fetch (zero network; the same
  // two-layer rules test/jwksMaxBody.test.ts pins).
  const pair = generateEd25519KeyPair();
  const secondPair = generateEd25519KeyPair();
  const healthyBody = JSON.stringify({
    keys: [
      {
        ...exportPublicKeyJwk(pair.publicKey),
        kid: DEMO_JWKS_MAX_BODY_KEY_ID,
      },
    ],
  });
  const oversizedBody = JSON.stringify({
    keys: [
      {
        ...exportPublicKeyJwk(pair.publicKey),
        kid: DEMO_JWKS_MAX_BODY_KEY_ID,
      },
      {
        ...exportPublicKeyJwk(secondPair.publicKey),
        kid: DEMO_JWKS_MAX_BODY_SECOND_KEY_ID,
      },
    ],
  });
  assert.equal(
    Buffer.byteLength(healthyBody, "utf8"),
    DEMO_JWKS_MAX_BODY_HEALTHY_BYTES,
  );
  assert.equal(
    Buffer.byteLength(oversizedBody, "utf8"),
    DEMO_JWKS_MAX_BODY_RECEIVED_BYTES,
  );
  let directFetches = 0;
  let directTextCalls = 0;
  const directStore = new JwksKeyStore(DEMO_JWKS_URL, {
    fetchImpl: async () => {
      directFetches++;
      if (directFetches === 1) {
        return {
          ok: true,
          status: 200,
          json: async () => {
            throw new Error("json() must not be called on the text() path");
          },
          text: async () => {
            directTextCalls++;
            return healthyBody;
          },
          headers: {
            get: (name: string) =>
              name.toLowerCase() === "content-length"
                ? String(DEMO_JWKS_MAX_BODY_HEALTHY_BYTES)
                : null,
          },
        };
      }
      if (directFetches === 2) {
        return {
          ok: true,
          status: 200,
          json: async () => {
            throw new Error("json() must not be called on the text() path");
          },
          text: async () => {
            directTextCalls++;
            return oversizedBody;
          },
          headers: { get: () => null },
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => {
          throw new Error("json() must not be called on the text() path");
        },
        text: async () => {
          directTextCalls++;
          return healthyBody;
        },
        headers: {
          get: (name: string) =>
            name.toLowerCase() === "content-length"
              ? String(DEMO_JWKS_MAX_BODY_CONTENT_LENGTH)
              : null,
        },
      };
    },
    maxBodyBytes: DEMO_JWKS_MAX_BODY_BYTES,
    now: () => DEMO_CREATED,
  });
  await directStore.refresh();
  assert.equal(directStore.size, DEMO_JWKS_MAX_BODY_SIZE);
  assert.equal(directStore.lastRefreshedAt, DEMO_CREATED);
  await assert.rejects(
    () => directStore.refresh(),
    (err: unknown) =>
      err instanceof Error && err.message === DEMO_JWKS_MAX_BODY_ERROR,
  );
  await assert.rejects(
    () => directStore.refresh(),
    (err: unknown) =>
      err instanceof Error &&
      err.message === DEMO_JWKS_MAX_BODY_CONTENT_LENGTH_ERROR,
  );
  assert.equal(directFetches, DEMO_JWKS_MAX_BODY_FETCH_CALLS);
  assert.equal(directTextCalls, DEMO_JWKS_MAX_BODY_TEXT_CALLS);
  assert.equal(directStore.size, jwksMaxBodySize);
  assert.equal(
    directStore.resolve(DEMO_JWKS_MAX_BODY_KEY_ID) !== undefined,
    jwksMaxBodyResolved,
  );
  assert.equal(directStore.lastRefreshedAt, jwksMaxBodyLastRefreshedAt);
  const directSigned = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    },
    {
      keyId: DEMO_JWKS_MAX_BODY_KEY_ID,
      alg: "ed25519",
      key: pair.privateKey,
      created: DEMO_CREATED,
    },
  );
  const directVerification = verifyRequest(directSigned, {
    keyResolver: directStore.resolve,
    now: DEMO_CREATED,
  });
  assert.equal(directVerification.ok, jwksMaxBodyVerification.ok);
  assert.equal(directVerification.keyId, jwksMaxBodyVerification.keyId);
  assert.equal(directVerification.alg, jwksMaxBodyVerification.alg);
});

test("demo lines contain the JWKS maxBodyBytes segment (healthy refresh, oversized rejection, precheck rejection, old snapshot keeps verifying, followed by the per-label nonce requirement segment)", async () => {
  const { lines, jwksMaxBodyVerification } = await runDemo();
  const out = lines.join("\n");
  assert.match(
    out,
    /JWKS maxBodyBytes: JwksKeyStore maxBodyBytes is a fail-closed body cap/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("JWKS maxBodyBytes:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), [
    "JWKS maxBodyBytes: JwksKeyStore maxBodyBytes is a fail-closed body cap — an oversized JWKS document is rejected before it is parsed, so a hostile endpoint cannot flood the key set or the process memory",
    `JWKS maxBodyBytes over a counting fake endpoint (cap ${DEMO_JWKS_MAX_BODY_BYTES} bytes): the healthy one-key document (${DEMO_JWKS_MAX_BODY_HEALTHY_BYTES} bytes) refreshed and resolve("${DEMO_JWKS_MAX_BODY_KEY_ID}") returned a key`,
    `JWKS maxBodyBytes oversized body (${DEMO_JWKS_MAX_BODY_RECEIVED_BYTES} bytes, no Content-Length): refresh() FAILED (${DEMO_JWKS_MAX_BODY_ERROR}) — the post-read byte check rejects before parsing`,
    `JWKS maxBodyBytes Content-Length precheck (claims ${DEMO_JWKS_MAX_BODY_CONTENT_LENGTH} bytes): refresh() FAILED (${DEMO_JWKS_MAX_BODY_CONTENT_LENGTH_ERROR}) after ${DEMO_JWKS_MAX_BODY_TEXT_CALLS} body reads — the precheck rejects without reading the body at all`,
    `JWKS maxBodyBytes after both failures: the snapshot still holds ${DEMO_JWKS_MAX_BODY_SIZE} key, lastRefreshedAt is still ${DEMO_JWKS_MAX_BODY_LAST_REFRESHED_AT}, and a request signed with the scripted key still verifies through the store's resolver: OK (label ${jwksMaxBodyVerification.label}, keyid="${jwksMaxBodyVerification.keyId}", alg="${jwksMaxBodyVerification.alg}") — the old snapshot keeps serving keys`,
  ]);
  // The per-label nonce requirement segment follows the maxBodyBytes segment.
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(lines[headerIdx + 6]!.startsWith("Per-label nonce requirement:"));
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("JWKS maxBodyBytes:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 5),
    lines.slice(headerIdx, headerIdx + 5),
  );
});

test("demo JWKS maxBodyBytes segment prints byte-identical lines across runs", async () => {
  const first = await runDemo();
  const second = await runDemo();
  const start = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("JWKS maxBodyBytes:"));
  const end = (ls: string[]) =>
    ls.findIndex((l) => l.startsWith("Per-label nonce requirement:"));
  const a = start(first.lines);
  const b = start(second.lines);
  const aEnd = end(first.lines);
  const bEnd = end(second.lines);
  assert.ok(a !== -1 && b !== -1 && aEnd !== -1 && bEnd !== -1);
  // Only the key pairs are fresh per run and no key bytes are printed,
  // so the segment's printed lines — including the blank separator
  // before the per-label nonce requirement segment — are identical.
  assert.deepEqual(
    second.lines.slice(b, bEnd),
    first.lines.slice(a, aEnd),
  );
});

test("demo per-label nonce requirement segment pins requireNonceByLabel (merchant rejected, gateway fallback, nonce passes)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_REQUIRE_NONCE_BY_LABEL_MERCHANT_LABEL, "merchant");
  assert.equal(DEMO_REQUIRE_NONCE_BY_LABEL_GATEWAY_LABEL, "gateway");
  assert.equal(
    DEMO_REQUIRE_NONCE_BY_LABEL_MERCHANT_KEY_ID,
    "demo-require-nonce-by-label-merchant-1",
  );
  assert.equal(
    DEMO_REQUIRE_NONCE_BY_LABEL_GATEWAY_KEY_ID,
    "demo-require-nonce-by-label-gateway-1",
  );
  assert.equal(
    DEMO_REQUIRE_NONCE_BY_LABEL_NONCE,
    "demo-nonce-require-nonce-by-label-001",
  );
  assert.equal(
    DEMO_REQUIRE_NONCE_BY_LABEL_URL,
    "https://api.example.com/v1/payments",
  );
  assert.equal(
    DEMO_REQUIRE_NONCE_BY_LABEL_MISSING_REASON,
    "signature carries no `nonce` but requireNonce is set",
  );
  assert.ok(!/;nonce=/.test(r.requireNonceByLabelSigned.headers["signature-input"]));
  assert.match(
    r.requireNonceByLabelWithNonceSigned.headers["signature-input"],
    /;nonce="demo-nonce-require-nonce-by-label-001"/,
  );
  const byLabel = (results: VerifyResult[]) =>
    Object.fromEntries(results.map((x) => [x.label, x]));
  const missing = byLabel(r.requireNonceByLabelMissingVerification);
  assert.equal(r.requireNonceByLabelMissingVerification.length, 2);
  assert.equal(missing.merchant.ok, false);
  assert.equal(missing.merchant.code, "MISSING_NONCE");
  assert.equal(missing.merchant.reason, DEMO_REQUIRE_NONCE_BY_LABEL_MISSING_REASON);
  assert.equal(missing.merchant.nonce, undefined);
  assert.equal(missing.gateway.ok, true);
  assert.equal(missing.gateway.nonce, undefined);
  const withNonce = byLabel(r.requireNonceByLabelWithNonceVerification);
  assert.equal(r.requireNonceByLabelWithNonceVerification.length, 2);
  assert.equal(withNonce.merchant.ok, true);
  assert.equal(withNonce.merchant.nonce, DEMO_REQUIRE_NONCE_BY_LABEL_NONCE);
  assert.equal(withNonce.gateway.ok, true);
  // Independent reproduction of the same three verdicts, outside
  // runDemo() (the same per-label semantics
  // test/requireNonceByLabel.test.ts pins): a fresh dual-label
  // fixture, merchant without a nonce rejected under the map,
  // gateway unmapped and verifying, merchant with a nonce
  // verifying alongside it.
  const merchant = generateEd25519KeyPair();
  const gateway = generateEd25519KeyPair();
  const req = {
    method: "POST",
    url: DEMO_REQUIRE_NONCE_BY_LABEL_URL,
    headers: { "content-type": "application/json" },
    body: DEMO_BODY,
  };
  const keys = { merchant: merchant.publicKey, gateway: gateway.publicKey };
  const options = {
    keys,
    now: DEMO_CREATED + 60,
    requireNonceByLabel: { merchant: true },
  };
  const merchantSigned = signRequest(req, {
    keyId: DEMO_REQUIRE_NONCE_BY_LABEL_MERCHANT_KEY_ID,
    alg: "ed25519",
    key: merchant.privateKey,
    created: DEMO_CREATED,
    label: DEMO_REQUIRE_NONCE_BY_LABEL_MERCHANT_LABEL,
  });
  const dual = addSignature(merchantSigned, {
    keyId: DEMO_REQUIRE_NONCE_BY_LABEL_GATEWAY_KEY_ID,
    alg: "ed25519",
    key: gateway.privateKey,
    created: DEMO_CREATED,
    label: DEMO_REQUIRE_NONCE_BY_LABEL_GATEWAY_LABEL,
  });
  const direct = byLabel(verifyAllLabels(dual, options));
  assert.equal(direct.merchant.ok, false);
  assert.equal(direct.merchant.code, "MISSING_NONCE");
  assert.equal(direct.merchant.reason, DEMO_REQUIRE_NONCE_BY_LABEL_MISSING_REASON);
  assert.equal(direct.gateway.ok, true);
  const merchantWithNonce = signRequest(req, {
    keyId: DEMO_REQUIRE_NONCE_BY_LABEL_MERCHANT_KEY_ID,
    alg: "ed25519",
    key: merchant.privateKey,
    created: DEMO_CREATED,
    nonce: DEMO_REQUIRE_NONCE_BY_LABEL_NONCE,
    label: DEMO_REQUIRE_NONCE_BY_LABEL_MERCHANT_LABEL,
  });
  const dualWithNonce = addSignature(merchantWithNonce, {
    keyId: DEMO_REQUIRE_NONCE_BY_LABEL_GATEWAY_KEY_ID,
    alg: "ed25519",
    key: gateway.privateKey,
    created: DEMO_CREATED,
    label: DEMO_REQUIRE_NONCE_BY_LABEL_GATEWAY_LABEL,
  });
  const directWithNonce = verifyAllLabels(dualWithNonce, options);
  assert.equal(directWithNonce.length, 2);
  assert.equal(directWithNonce.every((x) => x.ok), true);
  assert.equal(
    byLabel(directWithNonce).merchant.nonce,
    DEMO_REQUIRE_NONCE_BY_LABEL_NONCE,
  );
});

test("demo lines contain the per-label nonce requirement segment (merchant rejected, gateway fallback, nonce passes, followed by the candidate keys segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Per-label nonce requirement: verifyAllLabels' requireNonceByLabel map demands/);
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-label nonce requirement:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "Per-label nonce requirement: verifyAllLabels' requireNonceByLabel map demands a nonce only from the merchant signature — the gateway signature historically carries none, so it falls back to the unset global requireNonce — the per-label form of the required-nonce segment's global check, checked after the cryptographic check like the global one, so a forged nonce-less merchant signature still reports a signature failure rather than a policy violation",
    `Merchant without nonce: dual-label request verified with requireNonceByLabel { merchant: true }: FAILED (label merchant, code MISSING_NONCE: ${DEMO_REQUIRE_NONCE_BY_LABEL_MISSING_REASON})`,
    `Gateway without nonce: the same call: OK (label gateway, keyid="${DEMO_REQUIRE_NONCE_BY_LABEL_GATEWAY_KEY_ID}", alg="ed25519") (unmapped label falls back to the unset global requireNonce — no check is made)`,
    `Merchant with nonce: merchant re-signed with nonce "${DEMO_REQUIRE_NONCE_BY_LABEL_NONCE}" verified with the same map: OK (label merchant, nonce="${DEMO_REQUIRE_NONCE_BY_LABEL_NONCE}"; label gateway still verifies without one)`,
  ]);
  assert.ok(lines[headerIdx + 4] === "");
  assert.ok(
    lines[headerIdx + 5].startsWith("Per-label candidate keys:"),
  );
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Per-label nonce requirement:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo per-label candidate keys segment pins candidateKeysByLabel (new secret, old secret, isolation)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_LABEL, "merchant");
  assert.equal(DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_LABEL, "gateway");
  assert.equal(
    DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_KEY_ID,
    "demo-candidate-keys-by-label-merchant-1",
  );
  assert.equal(
    DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_KEY_ID,
    "demo-candidate-keys-by-label-gateway-9",
  );
  assert.equal(
    DEMO_CANDIDATE_KEYS_BY_LABEL_URL,
    "https://api.example.com/v1/payments",
  );
  assert.equal(
    DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_OLD_SECRET,
    "demo-candidate-keys-gateway-old-secret-0123456789",
  );
  assert.equal(
    DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_NEW_SECRET,
    "demo-candidate-keys-gateway-new-secret-0123456789",
  );
  const byLabel = (results: VerifyResult[]) =>
    Object.fromEntries(results.map((x) => [x.label, x]));
  assert.equal(r.candidateKeysByLabelVerification.length, 2);
  const rotation = byLabel(r.candidateKeysByLabelVerification);
  assert.equal(rotation.merchant.ok, true);
  assert.equal(
    rotation.merchant.keyId,
    DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(rotation.merchant.alg, "ed25519");
  assert.equal(rotation.gateway.ok, true);
  assert.equal(
    rotation.gateway.keyId,
    DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_KEY_ID,
  );
  assert.equal(rotation.gateway.alg, "hmac-sha256");
  assert.equal(r.candidateKeysByLabelOldVerification.length, 2);
  const old = byLabel(r.candidateKeysByLabelOldVerification);
  assert.equal(old.merchant.ok, true);
  assert.equal(old.gateway.ok, true);
  assert.equal(old.gateway.alg, "hmac-sha256");
  assert.equal(r.candidateKeysByLabelIsolationVerification.length, 2);
  const isolation = byLabel(r.candidateKeysByLabelIsolationVerification);
  assert.equal(isolation.merchant.ok, false);
  assert.equal(isolation.merchant.code, "SIGNATURE_MISMATCH");
  assert.equal(isolation.merchant.reason, "signature mismatch");
  assert.equal(isolation.gateway.ok, true);
  // Independent reproduction of the same three verdicts, outside
  // runDemo() (the same per-label semantics
  // test/candidateKeysByLabel.test.ts pins): a fresh dual-label
  // fixture, gateway signed with the new secret verifying via its
  // second candidate, gateway signed with the old secret verifying
  // via its first candidate, and a wrong merchant list failing only
  // the merchant label.
  const merchant = generateEd25519KeyPair();
  const wrong = generateEd25519KeyPair();
  const oldSecret = secretKey(DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_OLD_SECRET);
  const newSecret = secretKey(DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_NEW_SECRET);
  const req = {
    method: "POST",
    url: DEMO_CANDIDATE_KEYS_BY_LABEL_URL,
    headers: { "content-type": "application/json" },
    body: DEMO_BODY,
  };
  const options = {
    now: DEMO_CREATED + 60,
    candidateKeysByLabel: {
      merchant: [merchant.publicKey],
      gateway: [oldSecret, newSecret],
    },
  };
  const merchantSigned = signRequest(req, {
    keyId: DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_KEY_ID,
    alg: "ed25519",
    key: merchant.privateKey,
    created: DEMO_CREATED,
    label: DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_LABEL,
  });
  const dualNew = addSignature(merchantSigned, {
    keyId: DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_KEY_ID,
    alg: "hmac-sha256",
    key: newSecret,
    created: DEMO_CREATED,
    label: DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_LABEL,
  });
  const directNew = byLabel(verifyAllLabels(dualNew, options));
  assert.equal(directNew.merchant.ok, true);
  assert.equal(directNew.gateway.ok, true);
  const merchantSignedOld = signRequest(req, {
    keyId: DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_KEY_ID,
    alg: "ed25519",
    key: merchant.privateKey,
    created: DEMO_CREATED,
    label: DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_LABEL,
  });
  const dualOld = addSignature(merchantSignedOld, {
    keyId: DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_KEY_ID,
    alg: "hmac-sha256",
    key: oldSecret,
    created: DEMO_CREATED,
    label: DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_LABEL,
  });
  const directOld = byLabel(verifyAllLabels(dualOld, options));
  assert.equal(directOld.merchant.ok, true);
  assert.equal(directOld.gateway.ok, true);
  const directIsolation = byLabel(
    verifyAllLabels(dualNew, {
      now: DEMO_CREATED + 60,
      candidateKeysByLabel: {
        merchant: [wrong.publicKey],
        gateway: [oldSecret, newSecret],
      },
    }),
  );
  assert.equal(directIsolation.merchant.ok, false);
  assert.equal(directIsolation.merchant.code, "SIGNATURE_MISMATCH");
  assert.equal(directIsolation.gateway.ok, true);
});

test("demo lines contain the per-label candidate keys segment (rotation window, old secret, isolation, followed by the required-freshness segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Per-label candidate keys: verifyAllLabels' candidateKeysByLabel map gives/);
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-label candidate keys:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "Per-label candidate keys: verifyAllLabels' candidateKeysByLabel map gives each label its own rotation-candidate list — the merchant keeps a single fixed ed25519 key while the gateway rotates HMAC secrets independently (Stripe-style rollover), a label missing from the map falls back to the global candidateKeys, and a label's list is never tried against another label",
    `Rotation window: dual-label request (merchant ed25519, gateway signed with the new HMAC secret) verified with candidateKeysByLabel merchant=[merchant key], gateway=[old secret, new secret]: merchant OK (label ${DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_LABEL}, keyid="${DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_KEY_ID}", alg="ed25519"), gateway OK (label ${DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_LABEL}, keyid="${DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_KEY_ID}", alg="hmac-sha256") — the new secret is the second candidate, tried after the old one`,
    `Old secret still accepted: the same request re-signed with the gateway old secret verified with the same map: merchant OK (label ${DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_LABEL}, keyid="${DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_KEY_ID}", alg="ed25519"), gateway OK (label ${DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_LABEL}, keyid="${DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_KEY_ID}", alg="hmac-sha256") — the old secret is the first candidate, still live during rotation`,
    `Isolation: the same new-secret request verified with the merchant list replaced by an unrelated ed25519 key: merchant FAILED (label ${DEMO_CANDIDATE_KEYS_BY_LABEL_MERCHANT_LABEL}, code SIGNATURE_MISMATCH: signature mismatch), gateway still OK (label ${DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_LABEL}, keyid="${DEMO_CANDIDATE_KEYS_BY_LABEL_GATEWAY_KEY_ID}", alg="hmac-sha256") — each label tries only its own list, so the merchant's key is never tried against the gateway label`,
  ]);
  // The header plus its three lines are followed by a blank
  // line and the required-freshness segment, which is in
  // turn followed by the per-label required-freshness
  // segment that now closes the demo.
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(lines[headerIdx + 5].startsWith("Required freshness:"));
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Per-label candidate keys:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo required-freshness segment pins requireCreated/requireExpires (missing rejected, unset unchanged)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_REQUIRE_FRESHNESS_KEY_ID, "demo-require-freshness-key-1");
  assert.equal(DEMO_REQUIRE_FRESHNESS_URL, "https://api.example.com/v1/payments");
  assert.deepEqual(DEMO_REQUIRE_FRESHNESS_COVERED_COMPONENTS, [
    "@method",
    "@authority",
    "@path",
  ]);
  assert.equal(DEMO_REQUIRE_FRESHNESS_EXPIRES, DEMO_CREATED + 600);
  assert.equal(DEMO_REQUIRE_FRESHNESS_MISSING_CREATED_CODE, "MISSING_CREATED");
  assert.equal(
    DEMO_REQUIRE_FRESHNESS_MISSING_CREATED_REASON,
    "signature carries no `created` timestamp but requireCreated is set",
  );
  assert.equal(DEMO_REQUIRE_FRESHNESS_MISSING_EXPIRES_CODE, "MISSING_EXPIRES");
  assert.equal(
    DEMO_REQUIRE_FRESHNESS_MISSING_EXPIRES_REASON,
    "signature carries no `expires` timestamp but requireExpires is set",
  );
  // Wire shapes: signRequest always emits created, so both demo
  // signatures are hand-built — the no-created one carries
  // expires but no created, the no-expires one the reverse.
  assert.ok(
    !/;created=/.test(r.requireFreshnessNoCreatedSigned.headers["signature-input"]!),
  );
  assert.match(
    r.requireFreshnessNoCreatedSigned.headers["signature-input"]!,
    /;expires=1700000600/,
  );
  assert.ok(
    !/;expires=/.test(r.requireFreshnessNoExpiresSigned.headers["signature-input"]!),
  );
  assert.match(
    r.requireFreshnessNoExpiresSigned.headers["signature-input"]!,
    /;created=1700000000/,
  );
  assert.equal(r.requireFreshnessNoCreatedRequiredVerification.ok, false);
  assert.equal(
    r.requireFreshnessNoCreatedRequiredVerification.code,
    "MISSING_CREATED",
  );
  assert.equal(
    r.requireFreshnessNoCreatedRequiredVerification.reason,
    DEMO_REQUIRE_FRESHNESS_MISSING_CREATED_REASON,
  );
  assert.equal(r.requireFreshnessNoCreatedUnsetVerification.ok, true);
  assert.equal(r.requireFreshnessNoExpiresRequiredVerification.ok, false);
  assert.equal(
    r.requireFreshnessNoExpiresRequiredVerification.code,
    "MISSING_EXPIRES",
  );
  assert.equal(
    r.requireFreshnessNoExpiresRequiredVerification.reason,
    DEMO_REQUIRE_FRESHNESS_MISSING_EXPIRES_REASON,
  );
  assert.equal(r.requireFreshnessNoExpiresUnsetVerification.ok, true);
  // Independent checks driven directly (the same hand-built
  // technique test/requireFreshness.test.ts pins): a fresh
  // key pair, both undated shapes, required rejections and
  // unset passes reproduced outside runDemo().
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const req = {
    method: "POST",
    url: DEMO_REQUIRE_FRESHNESS_URL,
    headers: {},
  };
  const build = (params: {
    keyid: string;
    alg: "ed25519";
    created?: number;
    expires?: number;
  }) => {
    const base = buildSignatureBase(
      [...DEMO_REQUIRE_FRESHNESS_COVERED_COMPONENTS],
      req,
      params,
    );
    const sig = edSign(null, Buffer.from(base, "utf8"), privateKey);
    return {
      method: req.method,
      url: req.url,
      headers: {
        "signature-input": signatureInputValue(
          "sig1",
          [...DEMO_REQUIRE_FRESHNESS_COVERED_COMPONENTS],
          params,
        ),
        signature: `sig1=:${sig.toString("base64")}:`,
      },
    };
  };
  const directNoCreated = build({
    keyid: DEMO_REQUIRE_FRESHNESS_KEY_ID,
    alg: "ed25519",
    expires: DEMO_REQUIRE_FRESHNESS_EXPIRES,
  });
  const directNoCreatedRequired = verifyRequest(directNoCreated, {
    key: publicKey,
    now: DEMO_CREATED + 60,
    requireCreated: true,
  });
  assert.equal(directNoCreatedRequired.ok, false);
  assert.equal(directNoCreatedRequired.code, "MISSING_CREATED");
  assert.equal(
    directNoCreatedRequired.reason,
    DEMO_REQUIRE_FRESHNESS_MISSING_CREATED_REASON,
  );
  assert.equal(
    verifyRequest(directNoCreated, { key: publicKey, now: DEMO_CREATED + 60 })
      .ok,
    true,
  );
  const directNoExpires = build({
    keyid: DEMO_REQUIRE_FRESHNESS_KEY_ID,
    alg: "ed25519",
    created: DEMO_CREATED,
  });
  const directNoExpiresRequired = verifyRequest(directNoExpires, {
    key: publicKey,
    now: DEMO_CREATED + 60,
    requireExpires: true,
  });
  assert.equal(directNoExpiresRequired.ok, false);
  assert.equal(directNoExpiresRequired.code, "MISSING_EXPIRES");
  assert.equal(
    directNoExpiresRequired.reason,
    DEMO_REQUIRE_FRESHNESS_MISSING_EXPIRES_REASON,
  );
  assert.equal(
    verifyRequest(directNoExpires, { key: publicKey, now: DEMO_CREATED + 60 })
      .ok,
    true,
  );
});

test("demo lines contain the required-freshness segment (missing rejected, unset unchanged, followed by the per-label segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Required freshness: verifyRequest's requireCreated \/ requireExpires option/);
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Required freshness:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), [
    "Required freshness: verifyRequest's requireCreated / requireExpires options demand that a signature carry a created / expires timestamp at all — the presence counterpart to the freshness window checks, which only apply when the signer sent the timestamp, with requireCreatedByLabel / requireExpiresByLabel as the per-label forms — the checks run after the cryptographic check passes, so a forged undated signature is still reported as a signature failure rather than a policy violation",
    `Created missing: hand-built signature with expires=${DEMO_REQUIRE_FRESHNESS_EXPIRES} but no created verified with requireCreated: FAILED (code MISSING_CREATED: ${DEMO_REQUIRE_FRESHNESS_MISSING_CREATED_REASON})`,
    `No requireCreated set: the same no-created signature verified without the option: OK (label sig1, keyid="${DEMO_REQUIRE_FRESHNESS_KEY_ID}", alg="ed25519") (no check is made — backwards compatible)`,
    `Expires missing: hand-built signature with created=${DEMO_CREATED} but no expires verified with requireExpires: FAILED (code MISSING_EXPIRES: ${DEMO_REQUIRE_FRESHNESS_MISSING_EXPIRES_REASON})`,
    `No requireExpires set: the same no-expires signature verified without the option: OK (label sig1, keyid="${DEMO_REQUIRE_FRESHNESS_KEY_ID}", alg="ed25519") (no check is made — backwards compatible)`,
  ]);
  // The header plus its four lines are followed by a blank
  // line and the per-label required-freshness segment, which
  // now closes the demo.
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(lines[headerIdx + 6].startsWith("Per-label required freshness:"));
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Required freshness:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 5),
    lines.slice(headerIdx, headerIdx + 5),
  );
});

test("demo per-label required-freshness segment pins requireCreatedByLabel/requireExpiresByLabel (mapped label rejected, sibling verifies, mapped true overrides global false)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL, "merchant");
  assert.equal(DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL, "gateway");
  assert.equal(
    DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_KEY_ID,
    "demo-require-freshness-by-label-merchant-1",
  );
  assert.equal(
    DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_KEY_ID,
    "demo-require-freshness-by-label-gateway-1",
  );
  assert.equal(
    DEMO_REQUIRE_FRESHNESS_BY_LABEL_URL,
    "https://api.example.com/v1/payments",
  );
  // Wire shapes: signRequest always emits both timestamps, so the
  // demo's dual-label fixtures are hand-built — split the merged
  // Signature-Input on its label separator and pin each label's
  // own parameters, not the merged string's.
  const createdParts = (
    r.requireFreshnessByLabelMissingCreatedSigned.headers["signature-input"]!
  ).split(", ");
  const createdMerchant = createdParts.find((p) =>
    p.startsWith(`${DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL}=`),
  )!;
  const createdGateway = createdParts.find((p) =>
    p.startsWith(`${DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL}=`),
  )!;
  assert.ok(!/;created=/.test(createdMerchant));
  assert.match(createdMerchant, /;expires=1700000600/);
  assert.match(createdGateway, /;created=1700000000/);
  assert.match(createdGateway, /;expires=1700000600/);
  const expiresParts = (
    r.requireFreshnessByLabelMissingExpiresSigned.headers["signature-input"]!
  ).split(", ");
  const expiresMerchant = expiresParts.find((p) =>
    p.startsWith(`${DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL}=`),
  )!;
  const expiresGateway = expiresParts.find((p) =>
    p.startsWith(`${DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL}=`),
  )!;
  assert.match(expiresMerchant, /;created=1700000000/);
  assert.match(expiresMerchant, /;expires=1700000600/);
  assert.match(expiresGateway, /;created=1700000000/);
  assert.ok(!/;expires=/.test(expiresGateway));
  const byLabel = (results: VerifyResult[]) =>
    Object.fromEntries(results.map((x) => [x.label, x]));
  const missingCreated = byLabel(
    r.requireFreshnessByLabelMissingCreatedVerification,
  );
  assert.equal(
    r.requireFreshnessByLabelMissingCreatedVerification.length,
    2,
  );
  assert.equal(
    missingCreated[DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL].ok,
    false,
  );
  assert.equal(
    missingCreated[DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL].code,
    "MISSING_CREATED",
  );
  assert.equal(
    missingCreated[DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL].reason,
    DEMO_REQUIRE_FRESHNESS_MISSING_CREATED_REASON,
  );
  assert.equal(
    missingCreated[DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL].ok,
    true,
  );
  const missingExpires = byLabel(
    r.requireFreshnessByLabelMissingExpiresVerification,
  );
  assert.equal(
    r.requireFreshnessByLabelMissingExpiresVerification.length,
    2,
  );
  assert.equal(
    missingExpires[DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL].ok,
    false,
  );
  assert.equal(
    missingExpires[DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL].code,
    "MISSING_EXPIRES",
  );
  assert.equal(
    missingExpires[DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL].reason,
    DEMO_REQUIRE_FRESHNESS_MISSING_EXPIRES_REASON,
  );
  assert.equal(
    missingExpires[DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL].ok,
    true,
  );
  const overrideCreated = byLabel(
    r.requireFreshnessByLabelOverrideCreatedVerification,
  );
  assert.equal(
    overrideCreated[DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL].code,
    "MISSING_CREATED",
  );
  assert.equal(
    overrideCreated[DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL].ok,
    true,
  );
  const overrideExpires = byLabel(
    r.requireFreshnessByLabelOverrideExpiresVerification,
  );
  assert.equal(
    overrideExpires[DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL].code,
    "MISSING_EXPIRES",
  );
  assert.equal(
    overrideExpires[DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL].ok,
    true,
  );
  // Independent checks driven directly (the same hand-built
  // technique test/requireFreshnessByLabel.test.ts pins): a fresh
  // key pair per label, both undated shapes, mapped rejections
  // with the sibling verifying, and mapped-true-over-global-false
  // reproduced outside runDemo().
  const merchant = generateEd25519KeyPair();
  const gateway = generateEd25519KeyPair();
  const req = {
    method: "POST",
    url: DEMO_REQUIRE_FRESHNESS_BY_LABEL_URL,
    headers: {},
  };
  const build = (
    params: {
      keyid: string;
      alg: "ed25519";
      created?: number;
      expires?: number;
    },
    label: string,
    pair: { privateKey: object },
  ) => {
    const base = buildSignatureBase(
      [...DEMO_REQUIRE_FRESHNESS_COVERED_COMPONENTS],
      req,
      params,
    );
    const sig = edSign(
      null,
      Buffer.from(base, "utf8"),
      pair.privateKey as never,
    );
    return {
      method: req.method,
      url: req.url,
      headers: {
        "signature-input": signatureInputValue(
          label,
          [...DEMO_REQUIRE_FRESHNESS_COVERED_COMPONENTS],
          params,
        ),
        signature: `${label}=:${sig.toString("base64")}:`,
      },
    };
  };
  const merge = (a: ReturnType<typeof build>, b: ReturnType<typeof build>) => ({
    ...a,
    headers: {
      ...a.headers,
      "signature-input": `${a.headers["signature-input"]}, ${b.headers["signature-input"]}`,
      signature: `${a.headers["signature"]}, ${b.headers["signature"]}`,
    },
  });
  const directMissingCreated = merge(
    build(
      {
        keyid: DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_KEY_ID,
        alg: "ed25519",
        expires: DEMO_REQUIRE_FRESHNESS_EXPIRES,
      },
      DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL,
      merchant,
    ),
    build(
      {
        keyid: DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_KEY_ID,
        alg: "ed25519",
        created: DEMO_CREATED,
        expires: DEMO_REQUIRE_FRESHNESS_EXPIRES,
      },
      DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL,
      gateway,
    ),
  );
  const directCreated = byLabel(
    verifyAllLabels(directMissingCreated, {
      keys: {
        [DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL]:
          merchant.publicKey,
        [DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL]: gateway.publicKey,
      },
      now: DEMO_CREATED + 60,
      requireCreatedByLabel: {
        [DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL]: true,
      },
    }),
  );
  assert.equal(
    directCreated[DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL].code,
    "MISSING_CREATED",
  );
  assert.equal(
    directCreated[DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL].ok,
    true,
  );
  const directOverrideCreated = byLabel(
    verifyAllLabels(directMissingCreated, {
      keys: {
        [DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL]:
          merchant.publicKey,
        [DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL]: gateway.publicKey,
      },
      now: DEMO_CREATED + 60,
      requireCreated: false,
      requireCreatedByLabel: {
        [DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL]: true,
      },
    }),
  );
  assert.equal(
    directOverrideCreated[DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL]
      .code,
    "MISSING_CREATED",
  );
  const directMissingExpires = merge(
    build(
      {
        keyid: DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_KEY_ID,
        alg: "ed25519",
        created: DEMO_CREATED,
        expires: DEMO_REQUIRE_FRESHNESS_EXPIRES,
      },
      DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL,
      merchant,
    ),
    build(
      {
        keyid: DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_KEY_ID,
        alg: "ed25519",
        created: DEMO_CREATED,
      },
      DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL,
      gateway,
    ),
  );
  const directExpires = byLabel(
    verifyAllLabels(directMissingExpires, {
      keys: {
        [DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL]:
          merchant.publicKey,
        [DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL]: gateway.publicKey,
      },
      now: DEMO_CREATED + 60,
      requireExpiresByLabel: {
        [DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL]: true,
      },
    }),
  );
  assert.equal(
    directExpires[DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL].code,
    "MISSING_EXPIRES",
  );
  assert.equal(
    directExpires[DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL].ok,
    true,
  );
});

test("demo lines contain the per-label required-freshness segment (mapped label rejected, sibling verifies, override, followed by the per-label clock-skew segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Per-label required freshness: verifyAllLabels' requireCreatedByLabel/);
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-label required freshness:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), [
    "Per-label required freshness: verifyAllLabels' requireCreatedByLabel / requireExpiresByLabel maps demand a created / expires timestamp only from the labels they name — the merchant signature must carry created, the gateway signature must carry expires, and the globals are left unset, so an unmapped label falls back to no check — the per-label form of the required-freshness segment's global check, checked after the cryptographic check like the global one, so a forged undated label still reports a signature failure rather than a policy violation",
    `Merchant without created: dual-label request verified with requireCreatedByLabel { ${DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL}: true }: FAILED (label ${DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL}, code MISSING_CREATED: ${DEMO_REQUIRE_FRESHNESS_MISSING_CREATED_REASON}), gateway still OK (label ${DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL}, keyid="${DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_KEY_ID}", alg="ed25519") — only the mapped label is checked`,
    `Gateway without expires: dual-label request verified with requireExpiresByLabel { ${DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL}: true }: FAILED (label ${DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL}, code MISSING_EXPIRES: ${DEMO_REQUIRE_FRESHNESS_MISSING_EXPIRES_REASON}), merchant still OK (label ${DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL}, keyid="${DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_KEY_ID}", alg="ed25519") — only the mapped label is checked`,
    `Mapped true overrides global false (created): the merchant-without-created request verified with requireCreated: false plus requireCreatedByLabel { ${DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL}: true }: merchant still FAILED (label ${DEMO_REQUIRE_FRESHNESS_BY_LABEL_MERCHANT_LABEL}, code MISSING_CREATED: ${DEMO_REQUIRE_FRESHNESS_MISSING_CREATED_REASON}), gateway still OK — the map wins over the global, it does not fall back to it`,
    `Mapped true overrides global false (expires): the gateway-without-expires request verified with requireExpires: false plus requireExpiresByLabel { ${DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL}: true }: gateway still FAILED (label ${DEMO_REQUIRE_FRESHNESS_BY_LABEL_GATEWAY_LABEL}, code MISSING_EXPIRES: ${DEMO_REQUIRE_FRESHNESS_MISSING_EXPIRES_REASON}), merchant still OK — the map wins over the global, it does not fall back to it`,
  ]);
  // The header plus its four lines are followed by the per-label
  // clock-skew tolerance segment (blank separator, then its header).
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(
    lines[headerIdx + 6].startsWith("Per-label clock-skew tolerance:"),
  );
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Per-label required freshness:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 5),
    lines.slice(headerIdx, headerIdx + 5),
  );
});

test("demo per-label clock-skew tolerance segment pins clockSkewToleranceSecByLabel (tight merchant rejected, loose gateway verifies)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_LABEL, "merchant");
  assert.equal(DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_LABEL, "gateway");
  assert.equal(
    DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_KEY_ID,
    "demo-clock-skew-by-label-merchant-1",
  );
  assert.equal(
    DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_KEY_ID,
    "demo-clock-skew-by-label-gateway-1",
  );
  assert.equal(
    DEMO_CLOCK_SKEW_BY_LABEL_URL,
    "https://api.example.com/v1/payments",
  );
  assert.equal(DEMO_CLOCK_SKEW_BY_LABEL_NOW, DEMO_CREATED);
  assert.equal(DEMO_CLOCK_SKEW_BY_LABEL_SKEW_SEC, 120);
  assert.equal(DEMO_CLOCK_SKEW_BY_LABEL_FUTURE_CREATED, DEMO_CREATED + 120);
  assert.equal(DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_TOLERANCE_SEC, 5);
  assert.equal(DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_TOLERANCE_SEC, 300);
  assert.equal(DEMO_CLOCK_SKEW_BY_LABEL_REJECT_CODE, "CREATED_IN_FUTURE");
  assert.equal(
    DEMO_CLOCK_SKEW_BY_LABEL_REJECT_REASON,
    "signature created in the future (clock skew)",
  );
  // Wire shapes: both labels carry the same future created instant.
  const parts = (
    r.clockSkewByLabelSigned.headers["signature-input"]!
  ).split(", ");
  const merchantPart = parts.find((p) =>
    p.startsWith(`${DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_LABEL}=`),
  )!;
  const gatewayPart = parts.find((p) =>
    p.startsWith(`${DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_LABEL}=`),
  )!;
  assert.match(merchantPart, /;created=1700000120/);
  assert.match(gatewayPart, /;created=1700000120/);
  assert.match(
    merchantPart,
    /;keyid="demo-clock-skew-by-label-merchant-1"/,
  );
  assert.match(
    gatewayPart,
    /;keyid="demo-clock-skew-by-label-gateway-1"/,
  );
  assert.equal(r.clockSkewByLabelVerification.length, 2);
  assert.deepEqual(
    r.clockSkewByLabelVerification.map((x) => [x.label, x.ok]),
    [
      [DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_LABEL, false],
      [DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_LABEL, true],
    ],
  );
  assert.equal(
    r.clockSkewByLabelVerification[0].code,
    DEMO_CLOCK_SKEW_BY_LABEL_REJECT_CODE,
  );
  assert.equal(
    r.clockSkewByLabelVerification[0].reason,
    DEMO_CLOCK_SKEW_BY_LABEL_REJECT_REASON,
  );
  assert.equal(
    r.clockSkewByLabelVerification[0].keyId,
    DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(
    r.clockSkewByLabelVerification[1].keyId,
    DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_KEY_ID,
  );
  // Independent checks driven directly (the same per-label
  // tolerance semantics test/clockSkewToleranceSecByLabel.test.ts
  // pins): two fresh key pairs, a dual-label fixture created 120s
  // ahead of the verifier clock, the 5s/300s map splitting it.
  const merchant = generateEd25519KeyPair();
  const gateway = generateEd25519KeyPair();
  const req = {
    method: "POST",
    url: DEMO_CLOCK_SKEW_BY_LABEL_URL,
    headers: { "content-type": "application/json" },
    body: "{}",
  };
  const first = signRequest(req, {
    keyId: DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_KEY_ID,
    alg: "ed25519",
    key: merchant.privateKey,
    created: DEMO_CLOCK_SKEW_BY_LABEL_FUTURE_CREATED,
    label: DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_LABEL,
  });
  const dual = addSignature(first, {
    keyId: DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_KEY_ID,
    alg: "ed25519",
    key: gateway.privateKey,
    created: DEMO_CLOCK_SKEW_BY_LABEL_FUTURE_CREATED,
    label: DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_LABEL,
  });
  const keys = {
    merchant: merchant.publicKey,
    gateway: gateway.publicKey,
  };
  const direct = verifyAllLabels(dual, {
    keys,
    now: DEMO_CLOCK_SKEW_BY_LABEL_NOW,
    clockSkewToleranceSecByLabel: {
      merchant: DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_TOLERANCE_SEC,
      gateway: DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_TOLERANCE_SEC,
    },
  });
  assert.deepEqual(
    direct.map((x) => [x.label, x.ok, x.code]),
    [
      [
        DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_LABEL,
        false,
        DEMO_CLOCK_SKEW_BY_LABEL_REJECT_CODE,
      ],
      [DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_LABEL, true, undefined],
    ],
  );
});

test("demo lines contain the per-label clock-skew tolerance segment (tight merchant rejected, loose gateway verifies, followed by the expired-tolerance segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(
    out,
    /Per-label clock-skew tolerance: verifyAllLabels' clockSkewToleranceSecByLabel/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-label clock-skew tolerance:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 2), [
    "Per-label clock-skew tolerance: verifyAllLabels' clockSkewToleranceSecByLabel map gives each label its own clock-skew tolerance — the merchant signer runs tight, the gateway signer drifts more, and a single global tolerance cannot split a future-created dual signature — a tolerance only widens the verifier-side created/freshness window, it never changes the signature itself",
    `Future-created dual: both signatures created ${DEMO_CLOCK_SKEW_BY_LABEL_SKEW_SEC}s ahead of the verifier clock, verified with clockSkewToleranceSecByLabel { merchant: ${DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_TOLERANCE_SEC}, gateway: ${DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_TOLERANCE_SEC} }: merchant FAILED (label ${DEMO_CLOCK_SKEW_BY_LABEL_MERCHANT_LABEL}, code ${DEMO_CLOCK_SKEW_BY_LABEL_REJECT_CODE}: ${DEMO_CLOCK_SKEW_BY_LABEL_REJECT_REASON}), gateway still OK (label ${DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_LABEL}, keyid="${DEMO_CLOCK_SKEW_BY_LABEL_GATEWAY_KEY_ID}", alg="ed25519") — only the tight label is rejected`,
  ]);
  // The header plus its one line are followed by a blank line
  // and the per-label expired tolerance segment's header (the
  // demo's new closing segment), not by the end of the demo.
  assert.equal(lines[headerIdx + 2], "");
  assert.ok(
    lines[headerIdx + 3]!.startsWith("Per-label expired tolerance:"),
  );
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Per-label clock-skew tolerance:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 2),
    lines.slice(headerIdx, headerIdx + 2),
  );
});

test("demo per-label expired tolerance segment pins expiredToleranceSecByLabel (strict merchant rejected, loose gateway verifies)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_LABEL, "merchant");
  assert.equal(DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_LABEL, "gateway");
  assert.equal(
    DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_KEY_ID,
    "demo-expired-tolerance-by-label-merchant-1",
  );
  assert.equal(
    DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_KEY_ID,
    "demo-expired-tolerance-by-label-gateway-1",
  );
  assert.equal(
    DEMO_EXPIRED_TOLERANCE_BY_LABEL_URL,
    "https://api.example.com/v1/payments",
  );
  assert.equal(DEMO_EXPIRED_TOLERANCE_BY_LABEL_NOW, DEMO_CREATED);
  assert.equal(DEMO_EXPIRED_TOLERANCE_BY_LABEL_CREATED, DEMO_CREATED - 3600);
  assert.equal(DEMO_EXPIRED_TOLERANCE_BY_LABEL_EXPIRES, DEMO_CREATED - 60);
  assert.equal(DEMO_EXPIRED_TOLERANCE_BY_LABEL_EXPIRED_AGO_SEC, 60);
  assert.equal(DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_TOLERANCE_SEC, 0);
  assert.equal(DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_TOLERANCE_SEC, 120);
  assert.equal(DEMO_EXPIRED_TOLERANCE_BY_LABEL_REJECT_CODE, "EXPIRED");
  assert.equal(
    DEMO_EXPIRED_TOLERANCE_BY_LABEL_REJECT_REASON,
    "signature expired",
  );
  // Wire shapes: both labels carry the same created/expires instants.
  const parts = (
    r.expiredToleranceByLabelSigned.headers["signature-input"]!
  ).split(", ");
  const merchantPart = parts.find((p) =>
    p.startsWith(`${DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_LABEL}=`),
  )!;
  const gatewayPart = parts.find((p) =>
    p.startsWith(`${DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_LABEL}=`),
  )!;
  assert.match(merchantPart, /;created=1699996400;expires=1699999940/);
  assert.match(gatewayPart, /;created=1699996400;expires=1699999940/);
  assert.match(
    merchantPart,
    /;keyid="demo-expired-tolerance-by-label-merchant-1"/,
  );
  assert.match(
    gatewayPart,
    /;keyid="demo-expired-tolerance-by-label-gateway-1"/,
  );
  assert.equal(r.expiredToleranceByLabelVerification.length, 2);
  assert.deepEqual(
    r.expiredToleranceByLabelVerification.map((x) => [x.label, x.ok]),
    [
      [DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_LABEL, false],
      [DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_LABEL, true],
    ],
  );
  assert.equal(
    r.expiredToleranceByLabelVerification[0].code,
    DEMO_EXPIRED_TOLERANCE_BY_LABEL_REJECT_CODE,
  );
  assert.equal(
    r.expiredToleranceByLabelVerification[0].reason,
    DEMO_EXPIRED_TOLERANCE_BY_LABEL_REJECT_REASON,
  );
  assert.equal(
    r.expiredToleranceByLabelVerification[0].keyId,
    DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(
    r.expiredToleranceByLabelVerification[1].keyId,
    DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_KEY_ID,
  );
  // Independent checks driven directly (the same per-label
  // tolerance semantics test/expiredToleranceSecByLabel.test.ts
  // pins): two fresh key pairs, a dual-label fixture expired 60s
  // before the verifier clock, the 0s/120s map splitting it.
  const merchant = generateEd25519KeyPair();
  const gateway = generateEd25519KeyPair();
  const req = {
    method: "POST",
    url: DEMO_EXPIRED_TOLERANCE_BY_LABEL_URL,
    headers: { "content-type": "application/json" },
    body: "{}",
  };
  const first = signRequest(req, {
    keyId: DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_KEY_ID,
    alg: "ed25519",
    key: merchant.privateKey,
    created: DEMO_EXPIRED_TOLERANCE_BY_LABEL_CREATED,
    expires: DEMO_EXPIRED_TOLERANCE_BY_LABEL_EXPIRES,
    label: DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_LABEL,
  });
  const dual = addSignature(first, {
    keyId: DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_KEY_ID,
    alg: "ed25519",
    key: gateway.privateKey,
    created: DEMO_EXPIRED_TOLERANCE_BY_LABEL_CREATED,
    expires: DEMO_EXPIRED_TOLERANCE_BY_LABEL_EXPIRES,
    label: DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_LABEL,
  });
  const keys = {
    merchant: merchant.publicKey,
    gateway: gateway.publicKey,
  };
  const direct = verifyAllLabels(dual, {
    keys,
    now: DEMO_EXPIRED_TOLERANCE_BY_LABEL_NOW,
    expiredToleranceSecByLabel: {
      merchant: DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_TOLERANCE_SEC,
      gateway: DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_TOLERANCE_SEC,
    },
  });
  assert.deepEqual(
    direct.map((x) => [x.label, x.ok, x.code]),
    [
      [
        DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_LABEL,
        false,
        DEMO_EXPIRED_TOLERANCE_BY_LABEL_REJECT_CODE,
      ],
      [DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_LABEL, true, undefined],
    ],
  );
});

test("demo lines contain the per-label expired tolerance segment (strict merchant rejected, loose gateway verifies, followed by the required-components segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(
    out,
    /Per-label expired tolerance: verifyAllLabels' expiredToleranceSecByLabel/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-label expired tolerance:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 2), [
    "Per-label expired tolerance: verifyAllLabels' expiredToleranceSecByLabel map gives each label its own expiry grace period — the merchant signer runs strict, the gateway signer tolerates clock lag, and a single global tolerance cannot split an already-expired dual signature — a grace period only widens the verifier-side past-expires window, it never changes the signature itself — and expired tolerance and clock-skew tolerance are two independent windows on the same verify chain (one widens the past-expires side, the other the future-created side)",
    `Expired dual: both signatures expired ${DEMO_EXPIRED_TOLERANCE_BY_LABEL_EXPIRED_AGO_SEC}s ago, verified with expiredToleranceSecByLabel { merchant: ${DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_TOLERANCE_SEC}, gateway: ${DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_TOLERANCE_SEC} }: merchant FAILED (label ${DEMO_EXPIRED_TOLERANCE_BY_LABEL_MERCHANT_LABEL}, code ${DEMO_EXPIRED_TOLERANCE_BY_LABEL_REJECT_CODE}: ${DEMO_EXPIRED_TOLERANCE_BY_LABEL_REJECT_REASON}), gateway still OK (label ${DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_LABEL}, keyid="${DEMO_EXPIRED_TOLERANCE_BY_LABEL_GATEWAY_KEY_ID}", alg="ed25519") — only the strict label is rejected`,
  ]);
  // The header plus its one line are followed by a blank line
  // and the per-label required components segment's header (the
  // demo's new closing segment), not by the end of the demo.
  assert.equal(lines[headerIdx + 2], "");
  assert.ok(
    lines[headerIdx + 3]!.startsWith("Per-label required components:"),
  );
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Per-label expired tolerance:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 2),
    lines.slice(headerIdx, headerIdx + 2),
  );
});

test("demo per-label required components segment pins requiredComponentsByLabel (merchant verifies, gateway rejected for the missing digest, map replaces global)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_LABEL, "merchant");
  assert.equal(DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_LABEL, "gateway");
  assert.equal(
    DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_KEY_ID,
    "demo-required-components-by-label-merchant-1",
  );
  assert.equal(
    DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_KEY_ID,
    "demo-required-components-by-label-gateway-1",
  );
  assert.equal(
    DEMO_REQUIRED_COMPONENTS_BY_LABEL_URL,
    "https://api.example.com/v1/payments",
  );
  assert.equal(DEMO_REQUIRED_COMPONENTS_BY_LABEL_NOW, DEMO_CREATED);
  assert.equal(DEMO_REQUIRED_COMPONENTS_BY_LABEL_CREATED, DEMO_CREATED);
  assert.deepEqual(DEMO_REQUIRED_COMPONENTS_BY_LABEL_COVERED, [
    "@method",
    "@path",
  ]);
  assert.deepEqual(DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_REQUIRED, [
    "@method",
    "@path",
  ]);
  assert.deepEqual(DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_REQUIRED, [
    "@method",
    "content-digest",
  ]);
  assert.deepEqual(DEMO_REQUIRED_COMPONENTS_BY_LABEL_GLOBAL_REQUIRED, [
    "content-digest",
  ]);
  assert.equal(
    DEMO_REQUIRED_COMPONENTS_BY_LABEL_REJECT_CODE,
    "MISSING_REQUIRED_COMPONENT",
  );
  assert.equal(
    DEMO_REQUIRED_COMPONENTS_BY_LABEL_REJECT_REASON,
    'signature does not cover required component: "content-digest"',
  );
  // Wire shapes: both labels cover "@method" and "@path" only, at
  // the pinned created instant.
  const parts = (
    r.requiredComponentsByLabelSigned.headers["signature-input"]!
  ).split(", ");
  const merchantPart = parts.find((p) =>
    p.startsWith(`${DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_LABEL}=`),
  )!;
  const gatewayPart = parts.find((p) =>
    p.startsWith(`${DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_LABEL}=`),
  )!;
  assert.match(merchantPart, /=\("@method" "@path"\);created=1700000000/);
  assert.match(gatewayPart, /=\("@method" "@path"\);created=1700000000/);
  assert.match(
    merchantPart,
    /;keyid="demo-required-components-by-label-merchant-1"/,
  );
  assert.match(
    gatewayPart,
    /;keyid="demo-required-components-by-label-gateway-1"/,
  );
  assert.equal(r.requiredComponentsByLabelVerification.length, 2);
  assert.deepEqual(
    r.requiredComponentsByLabelVerification.map((x) => [x.label, x.ok]),
    [
      [DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_LABEL, true],
      [DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_LABEL, false],
    ],
  );
  assert.equal(
    r.requiredComponentsByLabelVerification[1].code,
    DEMO_REQUIRED_COMPONENTS_BY_LABEL_REJECT_CODE,
  );
  assert.equal(
    r.requiredComponentsByLabelVerification[1].reason,
    DEMO_REQUIRED_COMPONENTS_BY_LABEL_REJECT_REASON,
  );
  assert.equal(
    r.requiredComponentsByLabelVerification[0].keyId,
    DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(
    r.requiredComponentsByLabelVerification[1].keyId,
    DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_KEY_ID,
  );
  // The override re-verification: the global content-digest
  // requirement is replaced per label, so both labels verify.
  assert.equal(r.requiredComponentsByLabelOverrideVerification.length, 2);
  assert.deepEqual(
    r.requiredComponentsByLabelOverrideVerification.map((x) => [
      x.label,
      x.ok,
    ]),
    [
      [DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_LABEL, true],
      [DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_LABEL, true],
    ],
  );
  assert.equal(
    r.requiredComponentsByLabelOverrideVerification[0].keyId,
    DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(
    r.requiredComponentsByLabelOverrideVerification[1].keyId,
    DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_KEY_ID,
  );
  // Independent checks driven directly (the same per-label
  // coverage semantics test/requiredComponentsByLabel.test.ts
  // pins): two fresh key pairs, a dual-label fixture covering
  // "@method" and "@path" only, the per-label map splitting it,
  // then the global-plus-map override verifying both labels.
  const merchant = generateEd25519KeyPair();
  const gateway = generateEd25519KeyPair();
  const req = {
    method: "POST",
    url: DEMO_REQUIRED_COMPONENTS_BY_LABEL_URL,
    headers: { "content-type": "application/json" },
    body: "{}",
  };
  const first = signRequest(req, {
    keyId: DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_KEY_ID,
    alg: "ed25519",
    key: merchant.privateKey,
    created: DEMO_REQUIRED_COMPONENTS_BY_LABEL_CREATED,
    label: DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_LABEL,
    coveredComponents: [...DEMO_REQUIRED_COMPONENTS_BY_LABEL_COVERED],
  });
  const dual = addSignature(first, {
    keyId: DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_KEY_ID,
    alg: "ed25519",
    key: gateway.privateKey,
    created: DEMO_REQUIRED_COMPONENTS_BY_LABEL_CREATED,
    label: DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_LABEL,
    coveredComponents: [...DEMO_REQUIRED_COMPONENTS_BY_LABEL_COVERED],
  });
  const keys = {
    merchant: merchant.publicKey,
    gateway: gateway.publicKey,
  };
  const direct = verifyAllLabels(dual, {
    keys,
    now: DEMO_REQUIRED_COMPONENTS_BY_LABEL_NOW,
    requiredComponentsByLabel: {
      merchant: [...DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_REQUIRED],
      gateway: [...DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_REQUIRED],
    },
  });
  assert.deepEqual(
    direct.map((x) => [x.label, x.ok, x.code]),
    [
      [DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_LABEL, true, undefined],
      [
        DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_LABEL,
        false,
        DEMO_REQUIRED_COMPONENTS_BY_LABEL_REJECT_CODE,
      ],
    ],
  );
  const directOverride = verifyAllLabels(dual, {
    keys,
    now: DEMO_REQUIRED_COMPONENTS_BY_LABEL_NOW,
    requiredComponents: [...DEMO_REQUIRED_COMPONENTS_BY_LABEL_GLOBAL_REQUIRED],
    requiredComponentsByLabel: {
      merchant: [...DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_REQUIRED],
      gateway: [],
    },
  });
  assert.deepEqual(
    directOverride.map((x) => [x.label, x.ok]),
    [
      [DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_LABEL, true],
      [DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_LABEL, true],
    ],
  );
});

test("demo lines contain the per-label required components segment (merchant verifies, gateway rejected, map replaces global, followed by the alg-fallback segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(
    out,
    /Per-label required components: verifyAllLabels' requiredComponentsByLabel/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-label required components:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 3), [
    "Per-label required components: verifyAllLabels' requiredComponentsByLabel map gives each label its own coverage policy — the merchant signer must bind @method and @path, the gateway signer must bind @method and content-digest, and a single global list cannot split a dual signature whose labels cover different components — a coverage check runs before any crypto work, so a missing component is a policy rejection, not an authenticity verdict",
    `Coverage split: both signatures cover "@method" and "@path" only, verified with requiredComponentsByLabel { merchant: ["@method", "@path"], gateway: ["@method", "content-digest"] }: merchant OK (label ${DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_LABEL}, keyid="${DEMO_REQUIRED_COMPONENTS_BY_LABEL_MERCHANT_KEY_ID}", alg="ed25519"), gateway FAILED (label ${DEMO_REQUIRED_COMPONENTS_BY_LABEL_GATEWAY_LABEL}, code ${DEMO_REQUIRED_COMPONENTS_BY_LABEL_REJECT_CODE}: ${DEMO_REQUIRED_COMPONENTS_BY_LABEL_REJECT_REASON}) — only the gateway label is rejected`,
    `Map replaces global: the same fixture re-verified with requiredComponents ["content-digest"] plus requiredComponentsByLabel { merchant: ["@method", "@path"], gateway: [] }: merchant OK, gateway OK — each mapped list replaces the global list rather than unioning with it, and [] switches the check off for that label outright`,
  ]);
  // The header plus its two lines are followed by a blank line
  // and the per-label algorithm-fallback segment's header (the
  // demo's new closing segment), not by the end of the demo.
  assert.equal(lines[headerIdx + 3], "");
  assert.ok(
    lines[headerIdx + 4]!.startsWith("Per-label algorithm fallback:"),
  );
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Per-label required components:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 3),
    lines.slice(headerIdx, headerIdx + 3),
  );
});

test("demo per-label algorithm fallback segment pins algFallbackByLabel (merchant inferred, gateway strict under a global infer, map overrides global)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_LABEL, "merchant");
  assert.equal(DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_LABEL, "gateway");
  assert.equal(
    DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_KEY_ID,
    "demo-alg-fallback-by-label-merchant-1",
  );
  assert.equal(
    DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_KEY_ID,
    "demo-alg-fallback-by-label-gateway-1",
  );
  assert.equal(
    DEMO_ALG_FALLBACK_BY_LABEL_URL,
    "https://api.example.com/v1/payments",
  );
  assert.equal(DEMO_ALG_FALLBACK_BY_LABEL_NOW, DEMO_CREATED);
  assert.equal(DEMO_ALG_FALLBACK_BY_LABEL_CREATED, DEMO_CREATED);
  assert.deepEqual(DEMO_ALG_FALLBACK_BY_LABEL_COVERED, [
    "@method",
    "@authority",
    "@path",
    "content-digest",
  ]);
  assert.equal(DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_ALG, "ecdsa-p256-sha256");
  assert.equal(DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_ALG, "hmac-sha256");
  assert.equal(
    DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_REJECT_CODE,
    "VERIFICATION_ERROR",
  );
  assert.equal(
    DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_REJECT_REASON,
    "verification error: Invalid key object type secret, expected private or public.",
  );
  // Wire shapes: neither label carries an `alg` parameter, at the
  // pinned created instant, covering method, authority, path and
  // the body digest.
  const parts = (
    r.algFallbackByLabelSigned.headers["signature-input"]!
  ).split(", ");
  const merchantPart = parts.find((p) =>
    p.startsWith(`${DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_LABEL}=`),
  )!;
  const gatewayPart = parts.find((p) =>
    p.startsWith(`${DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_LABEL}=`),
  )!;
  assert.match(
    merchantPart,
    /=\("@method" "@authority" "@path" "content-digest"\);created=1700000000/,
  );
  assert.match(
    gatewayPart,
    /=\("@method" "@authority" "@path" "content-digest"\);created=1700000000/,
  );
  assert.match(
    merchantPart,
    /;keyid="demo-alg-fallback-by-label-merchant-1"/,
  );
  assert.match(
    gatewayPart,
    /;keyid="demo-alg-fallback-by-label-gateway-1"/,
  );
  assert.ok(!merchantPart.includes("alg="));
  assert.ok(!gatewayPart.includes("alg="));
  assert.equal(r.algFallbackByLabelVerification.length, 2);
  assert.deepEqual(
    r.algFallbackByLabelVerification.map((x) => [x.label, x.ok]),
    [
      [DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_LABEL, true],
      [DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_LABEL, false],
    ],
  );
  assert.equal(
    r.algFallbackByLabelVerification[0].alg,
    DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_ALG,
  );
  assert.equal(
    r.algFallbackByLabelVerification[1].code,
    DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_REJECT_CODE,
  );
  assert.equal(
    r.algFallbackByLabelVerification[1].reason,
    DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_REJECT_REASON,
  );
  assert.equal(
    r.algFallbackByLabelVerification[0].keyId,
    DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_KEY_ID,
  );
  // The failed gateway result carries no keyid (unlike a
  // coverage failure), so no keyid is asserted for it; the
  // global-only re-verification below pins the gateway keyid.
  // The global-only re-verification: without the map, the global
  // "infer" verifies both labels, so the map's `false` — not the
  // global strategy — is what rejects the gateway label.
  assert.equal(r.algFallbackByLabelGlobalVerification.length, 2);
  assert.deepEqual(
    r.algFallbackByLabelGlobalVerification.map((x) => [x.label, x.ok]),
    [
      [DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_LABEL, true],
      [DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_LABEL, true],
    ],
  );
  assert.equal(
    r.algFallbackByLabelGlobalVerification[0].alg,
    DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_ALG,
  );
  assert.equal(
    r.algFallbackByLabelGlobalVerification[1].alg,
    DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_ALG,
  );
  assert.equal(
    r.algFallbackByLabelGlobalVerification[0].keyId,
    DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(
    r.algFallbackByLabelGlobalVerification[1].keyId,
    DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_KEY_ID,
  );
  // Independent checks driven directly (the same per-label
  // inference semantics test/algFallbackByLabel.test.ts pins):
  // a fresh P-256 pair plus a fixed 32-byte secret, both wires
  // hand-built without `alg`, the per-label map splitting them
  // under a global "infer", and the global alone verifying both.
  const merchant = generateP256KeyPair();
  const gateway = secretKey(Buffer.alloc(32, 0x47));
  const signWithoutAlg = (
    keyId: string,
    label: string,
    key: KeyObject,
  ) => {
    const req = {
      method: "POST",
      url: DEMO_ALG_FALLBACK_BY_LABEL_URL,
      headers: { "content-type": "application/json" },
      body: DEMO_BODY,
    };
    const headers: Record<string, string> = {
      ...req.headers,
      "content-digest": contentDigest(DEMO_BODY),
    };
    const params = {
      created: DEMO_ALG_FALLBACK_BY_LABEL_CREATED,
      keyid: keyId,
    }; // no alg, ever
    const base = buildSignatureBase(
      [...DEMO_ALG_FALLBACK_BY_LABEL_COVERED],
      { ...req, headers },
      params,
    );
    const sig =
      key.type === "secret"
        ? createHmac("sha256", key).update(base, "utf8").digest()
        : createSign("sha256")
            .update(base, "utf8")
            .sign({ key, dsaEncoding: "ieee-p1363" });
    headers["signature-input"] = signatureInputValue(
      label,
      [...DEMO_ALG_FALLBACK_BY_LABEL_COVERED],
      params,
    );
    headers["signature"] = `${label}=:${sig.toString("base64")}:`;
    assert.ok(
      !headers["signature-input"].includes("alg="),
      "precondition: foreign wire must not carry alg",
    );
    return { method: req.method, url: req.url, headers, body: req.body };
  };
  const first = signWithoutAlg(
    DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_KEY_ID,
    DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_LABEL,
    merchant.privateKey,
  );
  const second = signWithoutAlg(
    DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_KEY_ID,
    DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_LABEL,
    gateway,
  );
  const dual = {
    ...first,
    headers: {
      ...first.headers,
      "signature-input": `${first.headers["signature-input"]}, ${second.headers["signature-input"]}`,
      signature: `${first.headers["signature"]}, ${second.headers["signature"]}`,
    },
  };
  const keys = {
    merchant: merchant.publicKey,
    gateway,
  };
  const direct = verifyAllLabels(dual, {
    keys,
    now: DEMO_ALG_FALLBACK_BY_LABEL_NOW,
    algFallback: "infer",
    algFallbackByLabel: {
      merchant: "infer",
      gateway: false,
    },
  });
  assert.deepEqual(
    direct.map((x) => [x.label, x.ok, x.code, x.alg]),
    [
      [
        DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_LABEL,
        true,
        undefined,
        DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_ALG,
      ],
      [
        DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_LABEL,
        false,
        DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_REJECT_CODE,
        undefined,
      ],
    ],
  );
  const directGlobal = verifyAllLabels(dual, {
    keys,
    now: DEMO_ALG_FALLBACK_BY_LABEL_NOW,
    algFallback: "infer",
  });
  assert.deepEqual(
    directGlobal.map((x) => [x.label, x.ok, x.alg]),
    [
      [
        DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_LABEL,
        true,
        DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_ALG,
      ],
      [
        DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_LABEL,
        true,
        DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_ALG,
      ],
    ],
  );
});

test("demo lines contain the per-label algorithm fallback segment (merchant inferred, gateway strict, map overrides global, followed by the replay-cache segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(
    out,
    /Per-label algorithm fallback: verifyAllLabels' algFallbackByLabel/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-label algorithm fallback:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 3), [
    "Per-label algorithm fallback: verifyAllLabels' algFallbackByLabel map gives each label its own alg-fallback strategy — the merchant label infers its algorithm from its key shape, the gateway label stays strict even under a global \"infer\", and a single global strategy cannot split a dual signature whose labels omit alg differently — inference is key-shape inference only: an RSA key infers rsa-pss-sha512 and never rsa-v1_5-sha256, since the key shape cannot distinguish the two RSA variants, and the legacy default for a missing alg is ed25519",
    `Algorithm split: neither signature carries an alg parameter, verified with algFallback "infer" plus algFallbackByLabel { merchant: "infer", gateway: false }: merchant OK (label ${DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_LABEL}, keyid="${DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_KEY_ID}", alg="${DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_ALG}"), gateway FAILED (label ${DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_LABEL}, code ${DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_REJECT_CODE}: ${DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_REJECT_REASON}) — only the strict label is rejected`,
    `Map overrides global: the same fixture re-verified with algFallback "infer" alone: merchant OK (alg="${DEMO_ALG_FALLBACK_BY_LABEL_MERCHANT_ALG}"), gateway OK (alg="${DEMO_ALG_FALLBACK_BY_LABEL_GATEWAY_ALG}") — the mapped false, not the global infer, is what rejects the gateway label`,
  ]);
  // The header plus its two lines are followed by a blank line
  // and the per-label replay-cache segment's header (the
  // demo's new closing segment), not by the end of the demo.
  assert.equal(lines[headerIdx + 3], "");
  assert.ok(
    lines[headerIdx + 4]!.startsWith("Per-label replay cache:"),
  );
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Per-label algorithm fallback:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 3),
    lines.slice(headerIdx, headerIdx + 3),
  );
});

test("demo per-label replay cache segment pins replayCacheByLabel (pre-seeded merchant replays, gateway first-passes, shared cache passes both first and replays both second)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL, "merchant");
  assert.equal(DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL, "gateway");
  assert.equal(
    DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_KEY_ID,
    "demo-replay-cache-by-label-merchant-1",
  );
  assert.equal(
    DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_KEY_ID,
    "demo-replay-cache-by-label-gateway-1",
  );
  assert.equal(
    DEMO_REPLAY_CACHE_BY_LABEL_URL,
    "https://api.example.com/v1/payments",
  );
  assert.equal(
    DEMO_REPLAY_CACHE_BY_LABEL_NONCE,
    "demo-replay-cache-by-label-nonce-1",
  );
  assert.equal(DEMO_REPLAY_CACHE_BY_LABEL_NOW, DEMO_CREATED);
  assert.equal(DEMO_REPLAY_CACHE_BY_LABEL_CREATED, DEMO_CREATED);
  assert.equal(DEMO_REPLAY_CACHE_BY_LABEL_REJECT_CODE, "NONCE_REPLAY");
  assert.equal(
    DEMO_REPLAY_CACHE_BY_LABEL_REJECT_REASON,
    `nonce replay detected: "${DEMO_REPLAY_CACHE_BY_LABEL_NONCE}" was already seen`,
  );
  // Wire shapes: both labels carry the same bare nonce, at the
  // pinned created instant, under their own keyids.
  const parts = (
    r.replayCacheByLabelSigned.headers["signature-input"]!
  ).split(", ");
  const merchantPart = parts.find((p) =>
    p.startsWith(`${DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL}=`),
  )!;
  const gatewayPart = parts.find((p) =>
    p.startsWith(`${DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL}=`),
  )!;
  assert.match(merchantPart, /;created=1700000000/);
  assert.match(gatewayPart, /;created=1700000000/);
  assert.match(
    merchantPart,
    /;keyid="demo-replay-cache-by-label-merchant-1"/,
  );
  assert.match(
    gatewayPart,
    /;keyid="demo-replay-cache-by-label-gateway-1"/,
  );
  assert.ok(
    merchantPart.includes(
      `nonce="${DEMO_REPLAY_CACHE_BY_LABEL_NONCE}"`,
    ),
  );
  assert.ok(
    gatewayPart.includes(
      `nonce="${DEMO_REPLAY_CACHE_BY_LABEL_NONCE}"`,
    ),
  );
  assert.equal(r.replayCacheByLabelVerification.length, 2);
  assert.deepEqual(
    r.replayCacheByLabelVerification.map((x) => [x.label, x.ok]),
    [
      [DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL, false],
      [DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL, true],
    ],
  );
  assert.equal(
    r.replayCacheByLabelVerification[0].code,
    DEMO_REPLAY_CACHE_BY_LABEL_REJECT_CODE,
  );
  assert.equal(
    r.replayCacheByLabelVerification[0].reason,
    DEMO_REPLAY_CACHE_BY_LABEL_REJECT_REASON,
  );
  assert.equal(
    r.replayCacheByLabelVerification[0].keyId,
    DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(
    r.replayCacheByLabelVerification[0].nonce,
    DEMO_REPLAY_CACHE_BY_LABEL_NONCE,
  );
  assert.equal(
    r.replayCacheByLabelVerification[1].keyId,
    DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_KEY_ID,
  );
  assert.equal(
    r.replayCacheByLabelVerification[1].nonce,
    DEMO_REPLAY_CACHE_BY_LABEL_NONCE,
  );
  // The shared-cache re-verification: entries are scoped by keyid
  // (backlog #1412), so the two signers' same nonce string records
  // two separate entries and the first presentation passes both
  // labels; presenting the same fixture a second time against that
  // same store replays both.
  assert.equal(r.replayCacheByLabelGlobalVerification.length, 2);
  assert.deepEqual(
    r.replayCacheByLabelGlobalVerification.map((x) => [x.label, x.ok]),
    [
      [DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL, true],
      [DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL, true],
    ],
  );
  assert.equal(
    r.replayCacheByLabelGlobalVerification[0].keyId,
    DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(
    r.replayCacheByLabelGlobalVerification[1].keyId,
    DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_KEY_ID,
  );
  assert.equal(r.replayCacheByLabelGlobalSecondVerification.length, 2);
  assert.deepEqual(
    r.replayCacheByLabelGlobalSecondVerification.map((x) => [x.label, x.ok]),
    [
      [DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL, false],
      [DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL, false],
    ],
  );
  assert.equal(
    r.replayCacheByLabelGlobalSecondVerification[0].code,
    DEMO_REPLAY_CACHE_BY_LABEL_REJECT_CODE,
  );
  assert.equal(
    r.replayCacheByLabelGlobalSecondVerification[0].reason,
    DEMO_REPLAY_CACHE_BY_LABEL_REJECT_REASON,
  );
  assert.equal(
    r.replayCacheByLabelGlobalSecondVerification[0].keyId,
    DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(
    r.replayCacheByLabelGlobalSecondVerification[1].code,
    DEMO_REPLAY_CACHE_BY_LABEL_REJECT_CODE,
  );
  assert.equal(
    r.replayCacheByLabelGlobalSecondVerification[1].reason,
    DEMO_REPLAY_CACHE_BY_LABEL_REJECT_REASON,
  );
  assert.equal(
    r.replayCacheByLabelGlobalSecondVerification[1].keyId,
    DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_KEY_ID,
  );
  // Independent checks driven directly (the same per-label
  // replay semantics test/replayCacheByLabel.test.ts pins):
  // fresh ed25519 pairs, both labels signed with the same nonce,
  // the merchant store pre-seeded by a single-label verification,
  // then the dual call under the map and under a shared cache.
  const merchant = generateEd25519KeyPair();
  const gateway = generateEd25519KeyPair();
  const signLabel = (label: string, keyId: string, pair: KeyObject) =>
    signRequest(
      {
        method: "POST",
        url: DEMO_REPLAY_CACHE_BY_LABEL_URL,
        headers: { "content-type": "application/json" },
        body: DEMO_BODY,
      },
      {
        label,
        keyId,
        alg: "ed25519",
        key: pair,
        created: DEMO_REPLAY_CACHE_BY_LABEL_CREATED,
        nonce: DEMO_REPLAY_CACHE_BY_LABEL_NONCE,
      },
    );
  const first = signLabel(
    DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL,
    DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_KEY_ID,
    merchant.privateKey,
  );
  const second = signLabel(
    DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL,
    DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_KEY_ID,
    gateway.privateKey,
  );
  const dual = {
    ...first,
    headers: {
      ...first.headers,
      "signature-input": `${first.headers["signature-input"]}, ${second.headers["signature-input"]}`,
      signature: `${first.headers["signature"]}, ${second.headers["signature"]}`,
    },
  };
  const keys = {
    merchant: merchant.publicKey,
    gateway: gateway.publicKey,
  };
  const merchantCache = new ReplayCache({
    now: () => DEMO_REPLAY_CACHE_BY_LABEL_NOW,
  });
  const gatewayCache = new ReplayCache({
    now: () => DEMO_REPLAY_CACHE_BY_LABEL_NOW,
  });
  assert.equal(
    verifyRequest(first, {
      label: DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL,
      key: merchant.publicKey,
      now: DEMO_REPLAY_CACHE_BY_LABEL_NOW,
      replayCache: merchantCache,
      maxSignatureAgeSec: DEMO_MAX_AGE_SEC,
    }).ok,
    true,
  );
  const direct = verifyAllLabels(dual, {
    keys,
    now: DEMO_REPLAY_CACHE_BY_LABEL_NOW,
    replayCacheByLabel: {
      merchant: merchantCache,
      gateway: gatewayCache,
    },
    maxSignatureAgeSec: DEMO_MAX_AGE_SEC,
  });
  assert.deepEqual(
    direct.map((x) => [x.label, x.ok, x.code]),
    [
      [
        DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL,
        false,
        DEMO_REPLAY_CACHE_BY_LABEL_REJECT_CODE,
      ],
      [DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL, true, undefined],
    ],
  );
  const sharedCache = new ReplayCache({
    now: () => DEMO_REPLAY_CACHE_BY_LABEL_NOW,
  });
  const directGlobal = verifyAllLabels(dual, {
    keys,
    now: DEMO_REPLAY_CACHE_BY_LABEL_NOW,
    replayCache: sharedCache,
    maxSignatureAgeSec: DEMO_MAX_AGE_SEC,
  });
  assert.deepEqual(
    directGlobal.map((x) => [x.label, x.ok, x.code]),
    [
      [DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL, true, undefined],
      [DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL, true, undefined],
    ],
  );
  // Second presentation against the same shared store: both scoped
  // entries are recorded, so both labels replay together.
  const directGlobalSecond = verifyAllLabels(dual, {
    keys,
    now: DEMO_REPLAY_CACHE_BY_LABEL_NOW,
    replayCache: sharedCache,
    maxSignatureAgeSec: DEMO_MAX_AGE_SEC,
  });
  assert.deepEqual(
    directGlobalSecond.map((x) => [x.label, x.ok, x.code]),
    [
      [
        DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL,
        false,
        DEMO_REPLAY_CACHE_BY_LABEL_REJECT_CODE,
      ],
      [
        DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL,
        false,
        DEMO_REPLAY_CACHE_BY_LABEL_REJECT_CODE,
      ],
    ],
  );
});

test("demo custom nonce store segment pins a Map-backed NonceStore (same nonce under two keyids passes twice, same keyid replays, forgery does not pollute)", async () => {
  const r = await runDemo();
  assert.equal(
    DEMO_CUSTOM_NONCE_STORE_KEY_ID_A,
    "demo-custom-nonce-store-key-a",
  );
  assert.equal(
    DEMO_CUSTOM_NONCE_STORE_KEY_ID_B,
    "demo-custom-nonce-store-key-b",
  );
  assert.equal(
    DEMO_CUSTOM_NONCE_STORE_KEY_ID_C,
    "demo-custom-nonce-store-key-c",
  );
  assert.equal(
    DEMO_CUSTOM_NONCE_STORE_URL,
    "https://api.example.com/v1/payments",
  );
  assert.equal(
    DEMO_CUSTOM_NONCE_STORE_NONCE,
    "demo-custom-nonce-store-nonce-1",
  );
  assert.equal(DEMO_CUSTOM_NONCE_STORE_NOW, DEMO_CREATED);
  assert.equal(DEMO_CUSTOM_NONCE_STORE_CREATED, DEMO_CREATED);
  assert.equal(DEMO_CUSTOM_NONCE_STORE_REJECT_CODE, "NONCE_REPLAY");
  assert.equal(
    DEMO_CUSTOM_NONCE_STORE_REJECT_REASON,
    `nonce replay detected: "${DEMO_CUSTOM_NONCE_STORE_NONCE}" was already seen`,
  );
  assert.equal(DEMO_CUSTOM_NONCE_STORE_FORGED_CODE, "SIGNATURE_MISMATCH");
  // Wire shapes: all three signatures carry the same nonce, at the
  // pinned created instant, under their own keyids.
  for (const [signed, keyId] of [
    [r.customNonceStoreSignedA, DEMO_CUSTOM_NONCE_STORE_KEY_ID_A],
    [r.customNonceStoreSignedB, DEMO_CUSTOM_NONCE_STORE_KEY_ID_B],
    [r.customNonceStoreSignedC, DEMO_CUSTOM_NONCE_STORE_KEY_ID_C],
  ] as const) {
    const part = signed.headers["signature-input"]!;
    assert.match(part, /;created=1700000000/);
    assert.match(part, new RegExp(`;keyid="${keyId}"`));
    assert.ok(part.includes(`nonce="${DEMO_CUSTOM_NONCE_STORE_NONCE}"`));
  }
  assert.equal(r.customNonceStoreVerificationA.ok, true);
  assert.equal(
    r.customNonceStoreVerificationA.keyId,
    DEMO_CUSTOM_NONCE_STORE_KEY_ID_A,
  );
  assert.equal(
    r.customNonceStoreVerificationA.nonce,
    DEMO_CUSTOM_NONCE_STORE_NONCE,
  );
  assert.equal(r.customNonceStoreVerificationB.ok, true);
  assert.equal(
    r.customNonceStoreVerificationB.keyId,
    DEMO_CUSTOM_NONCE_STORE_KEY_ID_B,
  );
  assert.equal(
    r.customNonceStoreVerificationB.nonce,
    DEMO_CUSTOM_NONCE_STORE_NONCE,
  );
  assert.equal(r.customNonceStoreSecondVerificationA.ok, false);
  assert.equal(
    r.customNonceStoreSecondVerificationA.code,
    DEMO_CUSTOM_NONCE_STORE_REJECT_CODE,
  );
  assert.equal(
    r.customNonceStoreSecondVerificationA.reason,
    DEMO_CUSTOM_NONCE_STORE_REJECT_REASON,
  );
  assert.equal(
    r.customNonceStoreSecondVerificationA.keyId,
    DEMO_CUSTOM_NONCE_STORE_KEY_ID_A,
  );
  assert.equal(
    r.customNonceStoreSecondVerificationA.nonce,
    DEMO_CUSTOM_NONCE_STORE_NONCE,
  );
  assert.equal(r.customNonceStoreForgedVerification.ok, false);
  assert.equal(
    r.customNonceStoreForgedVerification.code,
    DEMO_CUSTOM_NONCE_STORE_FORGED_CODE,
  );
  assert.equal(
    r.customNonceStoreForgedVerification.keyId,
    DEMO_CUSTOM_NONCE_STORE_KEY_ID_C,
  );
  assert.equal(
    r.customNonceStoreForgedVerification.nonce,
    DEMO_CUSTOM_NONCE_STORE_NONCE,
  );
  assert.equal(r.customNonceStoreVerificationC.ok, true);
  assert.equal(
    r.customNonceStoreVerificationC.keyId,
    DEMO_CUSTOM_NONCE_STORE_KEY_ID_C,
  );
  assert.equal(
    r.customNonceStoreVerificationC.nonce,
    DEMO_CUSTOM_NONCE_STORE_NONCE,
  );
  assert.equal(r.customNonceStoreSize, 3);
  // Independent checks driven directly (the same custom-store
  // semantics bench/bench.ts pins): fresh key pairs, an own
  // `Map`-backed store, the same nonce under three keyids.
  class TestMapNonceStore implements NonceStore {
    private readonly seen = new Map<string, number>();

    check(nonce: string, now = 0, scope = ""): boolean {
      const key = `${scope}\0${nonce}`;
      if (this.seen.has(key)) return true;
      this.seen.set(key, now);
      return false;
    }

    get size(): number {
      return this.seen.size;
    }

    has(nonce: string, scope: string): boolean {
      return this.seen.has(`${scope}\0${nonce}`);
    }
  }
  const pairA = generateEd25519KeyPair();
  const pairB = generateEd25519KeyPair();
  const pairC = generateEd25519KeyPair();
  const signWithKeyId = (keyId: string, privateKey: KeyObject) =>
    signRequest(
      {
        method: "POST",
        url: DEMO_CUSTOM_NONCE_STORE_URL,
        headers: { "content-type": "application/json" },
        body: DEMO_BODY,
      },
      {
        keyId,
        alg: "ed25519",
        key: privateKey,
        created: DEMO_CUSTOM_NONCE_STORE_CREATED,
        nonce: DEMO_CUSTOM_NONCE_STORE_NONCE,
      },
    );
  const firstA = signWithKeyId(
    DEMO_CUSTOM_NONCE_STORE_KEY_ID_A,
    pairA.privateKey,
  );
  const firstB = signWithKeyId(
    DEMO_CUSTOM_NONCE_STORE_KEY_ID_B,
    pairB.privateKey,
  );
  const firstC = signWithKeyId(
    DEMO_CUSTOM_NONCE_STORE_KEY_ID_C,
    pairC.privateKey,
  );
  const store = new TestMapNonceStore();
  const opts = (key: KeyObject) => ({
    key,
    now: DEMO_CUSTOM_NONCE_STORE_NOW,
    replayCache: store,
    maxSignatureAgeSec: DEMO_MAX_AGE_SEC,
  });
  assert.equal(verifyRequest(firstA, opts(pairA.publicKey)).ok, true);
  assert.equal(store.size, 1);
  assert.equal(verifyRequest(firstB, opts(pairB.publicKey)).ok, true);
  assert.equal(store.size, 2);
  assert.equal(
    store.has(
      DEMO_CUSTOM_NONCE_STORE_NONCE,
      DEMO_CUSTOM_NONCE_STORE_KEY_ID_A,
    ),
    true,
  );
  assert.equal(
    store.has(
      DEMO_CUSTOM_NONCE_STORE_NONCE,
      DEMO_CUSTOM_NONCE_STORE_KEY_ID_B,
    ),
    true,
  );
  const replayA = verifyRequest(firstA, opts(pairA.publicKey));
  assert.equal(replayA.ok, false);
  assert.equal(replayA.code, DEMO_CUSTOM_NONCE_STORE_REJECT_CODE);
  assert.equal(replayA.reason, DEMO_CUSTOM_NONCE_STORE_REJECT_REASON);
  assert.equal(store.size, 2);
  // Forged C: last signature byte flipped, same nonce, same keyid.
  const sigField = firstC.headers["signature"];
  const sigMatch = /^sig1=:(.+):$/.exec(sigField);
  if (!sigMatch)
    throw new Error(
      `test fixture broken: unexpected signature header shape ${JSON.stringify(sigField)}`,
    );
  const raw = Buffer.from(sigMatch[1], "base64");
  raw[raw.length - 1] ^= 0xff;
  const forgedC = {
    ...firstC,
    headers: {
      ...firstC.headers,
      signature: `sig1=:${raw.toString("base64")}:`,
    },
  };
  const forged = verifyRequest(forgedC, opts(pairC.publicKey));
  assert.equal(forged.ok, false);
  assert.equal(forged.code, DEMO_CUSTOM_NONCE_STORE_FORGED_CODE);
  assert.equal(store.size, 2);
  assert.equal(verifyRequest(firstC, opts(pairC.publicKey)).ok, true);
  assert.equal(store.size, 3);
  assert.equal(
    store.has(
      DEMO_CUSTOM_NONCE_STORE_NONCE,
      DEMO_CUSTOM_NONCE_STORE_KEY_ID_C,
    ),
    true,
  );
});

test("demo lines contain the per-label replay cache segment (pre-seeded merchant replays, gateway first-passes, shared cache passes both first and replays both second, followed by the custom nonce store segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(
    out,
    /Per-label replay cache: verifyAllLabels' replayCacheByLabel/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-label replay cache:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 3), [
    "Per-label replay cache: verifyAllLabels' replayCacheByLabel map gives each label its own nonce store — the merchant and gateway signatures carry the same bare nonce string, because each party mints nonces in its own namespace, and a single shared cache scopes entries by keyid, so it splits a dual whose labels carry different keyids (the first presentation passes both labels; only the second presentation replays both) — while the map keeps the pre-seeded merchant replay confined to the merchant label — the merchant store was pre-seeded with the nonce before the dual verification, so the dual call is the merchant label's second presentation and the gateway label's first presentation in its own store",
    `Replay split: both signatures carry nonce "${DEMO_REPLAY_CACHE_BY_LABEL_NONCE}", verified with replayCacheByLabel { merchant: merchantCache, gateway: gatewayCache } after the merchant store was pre-seeded with that nonce: merchant FAILED (label ${DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL}, code ${DEMO_REPLAY_CACHE_BY_LABEL_REJECT_CODE}: ${DEMO_REPLAY_CACHE_BY_LABEL_REJECT_REASON}), gateway OK (label ${DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL}, keyid="${DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_KEY_ID}", alg="ed25519") — the same bare nonce is a replay in one label's store and fresh in the other's`,
    `Shared cache contrast: the same fixture re-verified with a single global replayCache and no map: first presentation merchant OK (label ${DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL}, keyid="${DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_KEY_ID}") and gateway OK (label ${DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL}, keyid="${DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_KEY_ID}"), second presentation against the same store merchant FAILED (label ${DEMO_REPLAY_CACHE_BY_LABEL_MERCHANT_LABEL}, code ${DEMO_REPLAY_CACHE_BY_LABEL_REJECT_CODE}: ${DEMO_REPLAY_CACHE_BY_LABEL_REJECT_REASON}) and gateway FAILED (label ${DEMO_REPLAY_CACHE_BY_LABEL_GATEWAY_LABEL}, code ${DEMO_REPLAY_CACHE_BY_LABEL_REJECT_CODE}: ${DEMO_REPLAY_CACHE_BY_LABEL_REJECT_REASON}) — entries are scoped by keyid, so the shared cache splits the two signers on first presentation, but one namespace still remembers both scopes, and a label with no map entry falls back to the global store`,
  ]);
  // The header plus its two lines are followed by a blank line
  // and the custom nonce store segment's header, not by the
  // per-label maximum-signature-age segment or the end of the demo.
  assert.equal(lines[headerIdx + 3], "");
  assert.ok(
    lines[headerIdx + 4]!.startsWith("Custom nonce store:"),
  );
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Per-label replay cache:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 3),
    lines.slice(headerIdx, headerIdx + 3),
  );
});

test("demo lines contain the custom nonce store segment (scope isolation, same-keyid replay, forgery without pollution, followed by the maximum-signature-age segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(
    out,
    /Custom nonce store: verifyRequest accepts any caller-supplied NonceStore/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Custom nonce store:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "Custom nonce store: verifyRequest accepts any caller-supplied NonceStore as its replayCache — the demo brings a plain Map-backed store keyed by (keyid, nonce), so two signers sharing one store never collide on the same nonce string: the scope contract of backlog #1412, which a store that ignores the scope argument silently breaks — and a failed verification never records its nonce, so a forgery cannot plant or consume one",
    `Scope isolation: the same nonce "${DEMO_CUSTOM_NONCE_STORE_NONCE}" presented under keyid "${DEMO_CUSTOM_NONCE_STORE_KEY_ID_A}" and keyid "${DEMO_CUSTOM_NONCE_STORE_KEY_ID_B}" both verify (label sig1, alg="ed25519"), and the store holds 2 entries — one per keyid scope, not one per nonce string`,
    `Replay: presenting keyid "${DEMO_CUSTOM_NONCE_STORE_KEY_ID_A}"'s signature a second time FAILED (code ${DEMO_CUSTOM_NONCE_STORE_REJECT_CODE}: ${DEMO_CUSTOM_NONCE_STORE_REJECT_REASON}) and the store still holds 2 entries — the same keyid reusing its nonce is a replay even though the nonce string is shared across scopes`,
    `No pollution: a forged keyid "${DEMO_CUSTOM_NONCE_STORE_KEY_ID_C}" signature (last signature byte flipped) FAILED (code ${DEMO_CUSTOM_NONCE_STORE_FORGED_CODE}) and the store still holds 2 entries, so the genuine keyid "${DEMO_CUSTOM_NONCE_STORE_KEY_ID_C}" signature with the same nonce still verifies first time and the store ends at 3 entries — a failed verification never records its nonce`,
  ]);
  // The header plus its three lines are followed by a blank line
  // and the per-label maximum-signature-age segment's header, not
  // by the end of the demo.
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(
    lines[headerIdx + 5]!.startsWith("Per-label maximum signature age:"),
  );
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Custom nonce store:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo per-label maximum signature age segment pins maxSignatureAgeSecByLabel (stale merchant rejected, fresh gateway passes, unmapped gateway falls back to the global window)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_LABEL, "merchant");
  assert.equal(DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_LABEL, "gateway");
  assert.equal(
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_KEY_ID,
    "demo-max-signature-age-by-label-merchant-1",
  );
  assert.equal(
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_KEY_ID,
    "demo-max-signature-age-by-label-gateway-1",
  );
  assert.equal(
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_URL,
    "https://api.example.com/v1/payments",
  );
  assert.equal(DEMO_MAX_SIGNATURE_AGE_BY_LABEL_NOW, DEMO_CREATED);
  assert.equal(DEMO_MAX_SIGNATURE_AGE_BY_LABEL_AGE_SEC, 300);
  assert.equal(
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_CREATED,
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_NOW -
      DEMO_MAX_SIGNATURE_AGE_BY_LABEL_AGE_SEC,
  );
  assert.equal(DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_WINDOW_SEC, 60);
  assert.equal(DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_WINDOW_SEC, 3600);
  assert.equal(DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GLOBAL_WINDOW_SEC, 3600);
  assert.equal(DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_CODE, "SIGNATURE_TOO_OLD");
  assert.equal(
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_REASON,
    `signature is too old: created ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_AGE_SEC}s ago, older than maxSignatureAgeSec=${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_WINDOW_SEC}`,
  );
  // Wire shapes: both labels carry the same 300s-old created instant,
  // under their own keyids.
  const parts = (
    r.maxSignatureAgeByLabelSigned.headers["signature-input"]!
  ).split(", ");
  const merchantPart = parts.find((p) =>
    p.startsWith(`${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_LABEL}=`),
  )!;
  const gatewayPart = parts.find((p) =>
    p.startsWith(`${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_LABEL}=`),
  )!;
  assert.match(
    merchantPart,
    new RegExp(`;created=${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_CREATED}`),
  );
  assert.match(
    gatewayPart,
    new RegExp(`;created=${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_CREATED}`),
  );
  assert.match(
    merchantPart,
    /;keyid="demo-max-signature-age-by-label-merchant-1"/,
  );
  assert.match(
    gatewayPart,
    /;keyid="demo-max-signature-age-by-label-gateway-1"/,
  );
  assert.equal(r.maxSignatureAgeByLabelVerification.length, 2);
  assert.deepEqual(
    r.maxSignatureAgeByLabelVerification.map((x) => [x.label, x.ok]),
    [
      [DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_LABEL, false],
      [DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_LABEL, true],
    ],
  );
  assert.equal(
    r.maxSignatureAgeByLabelVerification[0].code,
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_CODE,
  );
  assert.equal(
    r.maxSignatureAgeByLabelVerification[0].reason,
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_REASON,
  );
  assert.equal(
    r.maxSignatureAgeByLabelVerification[0].keyId,
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(
    r.maxSignatureAgeByLabelVerification[1].keyId,
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_KEY_ID,
  );
  // The global-fallback re-verification: the merchant label still
  // fails under its mapped 60s window, the unmapped gateway label
  // verifies by falling back to the 3600s global window.
  assert.equal(r.maxSignatureAgeByLabelFallbackVerification.length, 2);
  assert.deepEqual(
    r.maxSignatureAgeByLabelFallbackVerification.map((x) => [x.label, x.ok]),
    [
      [DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_LABEL, false],
      [DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_LABEL, true],
    ],
  );
  assert.equal(
    r.maxSignatureAgeByLabelFallbackVerification[0].code,
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_CODE,
  );
  assert.equal(
    r.maxSignatureAgeByLabelFallbackVerification[0].reason,
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_REASON,
  );
  assert.equal(
    r.maxSignatureAgeByLabelFallbackVerification[0].keyId,
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(
    r.maxSignatureAgeByLabelFallbackVerification[1].keyId,
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_KEY_ID,
  );
  // Independent checks driven directly (the same per-label
  // age semantics test/maxSignatureAgeSecByLabel.test.ts pins):
  // fresh ed25519 pairs, both labels 300s old, verified under
  // the map and under a global window plus a merchant-only map.
  const merchant = generateEd25519KeyPair();
  const gateway = generateEd25519KeyPair();
  const signLabel = (label: string, keyId: string, pair: KeyObject) =>
    signRequest(
      {
        method: "POST",
        url: DEMO_MAX_SIGNATURE_AGE_BY_LABEL_URL,
        headers: { "content-type": "application/json" },
        body: DEMO_BODY,
      },
      {
        label,
        keyId,
        alg: "ed25519",
        key: pair,
        created: DEMO_MAX_SIGNATURE_AGE_BY_LABEL_CREATED,
      },
    );
  const first = signLabel(
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_LABEL,
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_KEY_ID,
    merchant.privateKey,
  );
  const second = signLabel(
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_LABEL,
    DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_KEY_ID,
    gateway.privateKey,
  );
  const dual = {
    ...first,
    headers: {
      ...first.headers,
      "signature-input": `${first.headers["signature-input"]}, ${second.headers["signature-input"]}`,
      signature: `${first.headers["signature"]}, ${second.headers["signature"]}`,
    },
  };
  const keys = {
    merchant: merchant.publicKey,
    gateway: gateway.publicKey,
  };
  const direct = verifyAllLabels(dual, {
    keys,
    now: DEMO_MAX_SIGNATURE_AGE_BY_LABEL_NOW,
    maxSignatureAgeSecByLabel: {
      merchant: DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_WINDOW_SEC,
      gateway: DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_WINDOW_SEC,
    },
  });
  assert.deepEqual(
    direct.map((x) => [x.label, x.ok, x.code]),
    [
      [
        DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_LABEL,
        false,
        DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_CODE,
      ],
      [DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_LABEL, true, undefined],
    ],
  );
  const directFallback = verifyAllLabels(dual, {
    keys,
    now: DEMO_MAX_SIGNATURE_AGE_BY_LABEL_NOW,
    maxSignatureAgeSec: DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GLOBAL_WINDOW_SEC,
    maxSignatureAgeSecByLabel: {
      merchant: DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_WINDOW_SEC,
    },
  });
  assert.deepEqual(
    directFallback.map((x) => [x.label, x.ok, x.code]),
    [
      [
        DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_LABEL,
        false,
        DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_CODE,
      ],
      [DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_LABEL, true, undefined],
    ],
  );
});

test("demo lines contain the per-label maximum signature age segment (stale merchant rejected, fresh gateway passes, unmapped gateway falls back to the global window)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(
    out,
    /Per-label maximum signature age: verifyAllLabels' maxSignatureAgeSecByLabel/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-label maximum signature age:"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 3), [
    "Per-label maximum signature age: verifyAllLabels' maxSignatureAgeSecByLabel map gives each label its own freshness window — the merchant window is 60s, the gateway window is 3600s, and both signatures are 300s old, so a single global window cannot split them: the merchant label is already stale while the gateway label is still fresh — an age check only rejects an otherwise cryptographically valid signature after its window, it never changes the signature itself — and a label absent from the map falls back to the global window rather than skipping the age check",
    `Age split: both signatures created ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_AGE_SEC}s ago, verified with maxSignatureAgeSecByLabel { merchant: ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_WINDOW_SEC}, gateway: ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_WINDOW_SEC} }: merchant FAILED (label ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_LABEL}, code ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_CODE}: ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_REASON}), gateway still OK (label ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_LABEL}, keyid="${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_KEY_ID}", alg="ed25519") — only the stale label is rejected`,
    `Map fallback: the same fixture re-verified with maxSignatureAgeSec ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GLOBAL_WINDOW_SEC} plus maxSignatureAgeSecByLabel { merchant: ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_WINDOW_SEC} }: merchant still FAILED (label ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_MERCHANT_LABEL}, code ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_CODE}: ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_REJECT_REASON}), gateway still OK (label ${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_LABEL}, keyid="${DEMO_MAX_SIGNATURE_AGE_BY_LABEL_GATEWAY_KEY_ID}") — the mapped window wins for the merchant label, and the unmapped gateway label falls back to the global window rather than skipping the check`,
  ]);
  // The maximum-signature-age block is no longer the demo's
  // closing segment: the @query-param segment follows it after
  // one blank separator line.
  assert.equal(lines[headerIdx + 3], "");
  assert.ok(
    lines[headerIdx + 4]!.startsWith(
      "Query-parameter binding (@query-param):",
    ),
  );
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Per-label maximum signature age:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 3),
    lines.slice(headerIdx, headerIdx + 3),
  );
});

test("demo @query-param segment pins the named-parameter binding (original verifies, unbound-b tamper verifies, bound-a tamper rejected)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_QUERY_PARAM_URL, "https://api.example.com/v1/payments?a=1&b=2");
  assert.equal(DEMO_QUERY_PARAM_KEY_ID, "demo-query-param-1");
  assert.deepEqual(DEMO_QUERY_PARAM_COVERED, ['@query-param;name="a"']);
  assert.equal(DEMO_QUERY_PARAM_NOW, DEMO_CREATED + 60);
  assert.equal(
    DEMO_QUERY_PARAM_UNBOUND_TAMPERED_URL,
    "https://api.example.com/v1/payments?a=1&b=9",
  );
  assert.equal(
    DEMO_QUERY_PARAM_BOUND_TAMPERED_URL,
    "https://api.example.com/v1/payments?a=9&b=2",
  );
  assert.equal(DEMO_QUERY_PARAM_REJECT_CODE, "SIGNATURE_MISMATCH");
  assert.match(
    r.queryParamSigned.headers["signature-input"]!,
    /"@query-param";name="a"/,
  );
  assert.equal(r.queryParamSigned.url, DEMO_QUERY_PARAM_URL);
  assert.equal(r.queryParamVerification.ok, true);
  assert.equal(r.queryParamVerification.label, "sig1");
  assert.equal(r.queryParamVerification.keyId, DEMO_QUERY_PARAM_KEY_ID);
  assert.equal(r.queryParamUnboundTamperVerification.ok, true);
  assert.equal(
    r.queryParamUnboundTamperVerification.keyId,
    DEMO_QUERY_PARAM_KEY_ID,
  );
  assert.equal(r.queryParamBoundTamperVerification.ok, false);
  assert.equal(
    r.queryParamBoundTamperVerification.code,
    DEMO_QUERY_PARAM_REJECT_CODE,
  );
  assert.equal(
    r.queryParamBoundTamperVerification.keyId,
    DEMO_QUERY_PARAM_KEY_ID,
  );
  // Independent checks driven directly (the same @query-param
  // semantics test/queryParamComponent.test.ts pins): a fresh
  // key pair, the same three URLs, the same covered component.
  const pair = generateEd25519KeyPair();
  const signed = signRequest(
    { method: "GET", url: DEMO_QUERY_PARAM_URL, headers: {} },
    {
      keyId: DEMO_QUERY_PARAM_KEY_ID,
      alg: "ed25519",
      key: pair.privateKey,
      created: DEMO_CREATED,
      coveredComponents: [...DEMO_QUERY_PARAM_COVERED],
    },
  );
  const opts = { key: pair.publicKey, now: DEMO_QUERY_PARAM_NOW };
  assert.equal(verifyRequest(signed, opts).ok, true);
  assert.equal(
    verifyRequest(
      { ...signed, url: DEMO_QUERY_PARAM_UNBOUND_TAMPERED_URL },
      opts,
    ).ok,
    true,
  );
  const bound = verifyRequest(
    { ...signed, url: DEMO_QUERY_PARAM_BOUND_TAMPERED_URL },
    opts,
  );
  assert.equal(bound.ok, false);
  assert.equal(bound.code, DEMO_QUERY_PARAM_REJECT_CODE);
});

test("demo lines contain the @query-param segment (bound value authenticated, unbound parameter free)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Query-parameter binding \(@query-param\):/);
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Query-parameter binding (@query-param):"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "Query-parameter binding (@query-param): the signature covers only the named parameter's value, not the whole query string — the request carries ?a=1&b=2 and covers `@query-param;name=\"a\"` alone, so the bound value is what the signature authenticates",
    `Query-param verification: OK (label sig1, keyid="${DEMO_QUERY_PARAM_KEY_ID}", alg="ed25519") — the signature binds a=1`,
    `Unbound parameter changed (b: 2 -> 9, a untouched): OK (label sig1, keyid="${DEMO_QUERY_PARAM_KEY_ID}") — an unbound parameter is not part of the signed bytes`,
    `Bound parameter changed (a: 1 -> 9, b untouched): FAILED (code ${DEMO_QUERY_PARAM_REJECT_CODE}: signature mismatch) — the bound value is authenticated, and the parameter name matches exactly with no normalization (order/encoding sensitive when several parameters are covered)`,
  ]);
  // The @query-param block is no longer the demo's closing segment:
  // the ;bs segment follows it after one blank separator line.
  assert.equal(lines[headerIdx + 4], "");
  assert.ok(
    lines[headerIdx + 5]!.startsWith("Byte-sequence binding (;bs):"),
  );
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Query-parameter binding (@query-param):"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo ;bs segment pins the raw-bytes binding (original verifies, one-byte and stripped tampers rejected, base line is a byte sequence)", async () => {
  const r = await runDemo();
  assert.equal(DEMO_BS_URL, "https://api.example.com/v1/charge");
  assert.equal(DEMO_BS_KEY_ID, "demo-bs-1");
  assert.equal(DEMO_BS_HEADER_VALUE, "ch_42, settled ");
  assert.equal(DEMO_BS_TAMPERED_HEADER_VALUE, "ch_43, settled ");
  assert.equal(DEMO_BS_STRIPPED_HEADER_VALUE, "ch_42, settled");
  assert.deepEqual(DEMO_BS_COVERED, ["@method", "x-charge-ref;bs"]);
  assert.equal(DEMO_BS_NOW, DEMO_CREATED + 60);
  assert.equal(DEMO_BS_REJECT_CODE, "SIGNATURE_MISMATCH");
  assert.equal(
    DEMO_BS_BASE_LINE,
    '"x-charge-ref";bs: :Y2hfNDIsIHNldHRsZWQg:',
  );
  assert.match(
    r.bsSigned.headers["signature-input"]!,
    /"x-charge-ref";bs/,
  );
  assert.equal(r.bsSigned.url, DEMO_BS_URL);
  assert.equal(
    r.bsSigned.headers["x-charge-ref"],
    DEMO_BS_HEADER_VALUE,
  );
  assert.ok(r.bsSignatureBase.includes(DEMO_BS_BASE_LINE));
  assert.equal(r.bsVerification.ok, true);
  assert.equal(r.bsVerification.label, "sig1");
  assert.equal(r.bsVerification.keyId, DEMO_BS_KEY_ID);
  assert.equal(r.bsTamperVerification.ok, false);
  assert.equal(r.bsTamperVerification.code, DEMO_BS_REJECT_CODE);
  assert.equal(r.bsTamperVerification.keyId, DEMO_BS_KEY_ID);
  assert.equal(r.bsStrippedVerification.ok, false);
  assert.equal(r.bsStrippedVerification.code, DEMO_BS_REJECT_CODE);
  assert.equal(r.bsStrippedVerification.keyId, DEMO_BS_KEY_ID);
  // Independent checks driven directly (the same ;bs semantics
  // test/bsComponent.test.ts pins): a fresh key pair, the same
  // header value, the same covered components.
  const pair = generateEd25519KeyPair();
  const signed = signRequest(
    {
      method: "POST",
      url: DEMO_BS_URL,
      headers: { "x-charge-ref": DEMO_BS_HEADER_VALUE },
    },
    {
      keyId: DEMO_BS_KEY_ID,
      alg: "ed25519",
      key: pair.privateKey,
      created: DEMO_CREATED,
      coveredComponents: [...DEMO_BS_COVERED],
    },
  );
  const opts = { key: pair.publicKey, now: DEMO_BS_NOW };
  assert.equal(verifyRequest(signed, opts).ok, true);
  assert.ok(
    buildSignatureBase([...DEMO_BS_COVERED], signed, {
      created: DEMO_CREATED,
      keyid: DEMO_BS_KEY_ID,
      alg: "ed25519",
    }).includes(DEMO_BS_BASE_LINE),
  );
  const tampered = verifyRequest(
    {
      ...signed,
      headers: {
        ...signed.headers,
        "x-charge-ref": DEMO_BS_TAMPERED_HEADER_VALUE,
      },
    },
    opts,
  );
  assert.equal(tampered.ok, false);
  assert.equal(tampered.code, DEMO_BS_REJECT_CODE);
  const stripped = verifyRequest(
    {
      ...signed,
      headers: {
        ...signed.headers,
        "x-charge-ref": DEMO_BS_STRIPPED_HEADER_VALUE,
      },
    },
    opts,
  );
  assert.equal(stripped.ok, false);
  assert.equal(stripped.code, DEMO_BS_REJECT_CODE);
});

test("demo lines contain the ;bs segment (raw bytes bound as a byte sequence, both tampers rejected, followed by the request-target segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Byte-sequence binding \(;bs\):/);
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Byte-sequence binding (;bs):"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), [
    "Byte-sequence binding (;bs): the signature covers the header field \"x-charge-ref\" with the ;bs parameter, so the signed bytes are that field's raw bytes — trailing space and comma included — serialized as a base64 byte sequence instead of the whitespace-normalized field value; ;bs changes only the serialization, not where the value comes from",
    `Signature base ;bs line: ${DEMO_BS_BASE_LINE} — the raw value "ch_42, settled " (trailing space kept) as a base64 byte sequence`,
    `Byte-sequence verification: OK (label sig1, keyid="${DEMO_BS_KEY_ID}", alg="ed25519") — the raw bytes verify`,
    `Value changed by one byte (ch_42 -> ch_43): FAILED (code ${DEMO_BS_REJECT_CODE}: signature mismatch) — one raw byte differs, so the bound bytes no longer match`,
    `Trailing space stripped: FAILED (code ${DEMO_BS_REJECT_CODE}: signature mismatch) — a plain component would still verify after normalization, but ;bs binds the raw bytes, so the strip is a tamper`,
  ]);
  // The header plus its four lines are followed by the
  // request-target segment (the demo's closing segment since #833),
  // with nothing between them but the blank separator line.
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(
    lines[headerIdx + 6]!.startsWith(
      "Request-target override (requestTarget):",
    ),
  );
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Byte-sequence binding (;bs):"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 5),
    lines.slice(headerIdx, headerIdx + 5),
  );
});

test("demo request-target segment pins all four forms, their base lines, and the tampered-override rejection", async () => {
  const r = await runDemo();
  assert.equal(DEMO_RT_URL, "https://api.example.com/v1/payments?a=1");
  assert.equal(DEMO_RT_KEY_ID, "demo-request-target-1");
  assert.deepEqual(DEMO_RT_COVERED, ["@request-target"]);
  assert.equal(DEMO_RT_NOW, DEMO_CREATED + 60);
  assert.equal(DEMO_RT_REJECT_CODE, "SIGNATURE_MISMATCH");
  assert.equal(DEMO_RT_ORIGIN_FORM, "/v1/payments?a=1");
  assert.equal(
    DEMO_RT_ABSOLUTE_FORM,
    "https://api.example.com/v1/payments?a=1",
  );
  assert.equal(DEMO_RT_AUTHORITY_FORM, "api.example.com:443");
  assert.equal(DEMO_RT_ASTERISK_FORM, "*");
  assert.equal(DEMO_RT_TAMPERED_FORM, "/v1/refunds");
  assert.deepEqual(r.requestTargetForms, [
    {
      form: "Origin-form (default)",
      target: DEMO_RT_ORIGIN_FORM,
      baseLine: `"@request-target": ${DEMO_RT_ORIGIN_FORM}`,
    },
    {
      form: "Absolute-form",
      target: DEMO_RT_ABSOLUTE_FORM,
      baseLine: `"@request-target": ${DEMO_RT_ABSOLUTE_FORM}`,
    },
    {
      form: "Authority-form",
      target: DEMO_RT_AUTHORITY_FORM,
      baseLine: `"@request-target": ${DEMO_RT_AUTHORITY_FORM}`,
    },
    {
      form: "Asterisk-form",
      target: DEMO_RT_ASTERISK_FORM,
      baseLine: `"@request-target": ${DEMO_RT_ASTERISK_FORM}`,
    },
  ]);
  assert.equal(r.requestTargetVerifications.length, 4);
  for (const v of r.requestTargetVerifications) {
    assert.equal(v.ok, true);
    assert.equal(v.label, "sig1");
    assert.equal(v.keyId, DEMO_RT_KEY_ID);
  }
  assert.equal(r.requestTargetTamperVerification.ok, false);
  assert.equal(r.requestTargetTamperVerification.code, DEMO_RT_REJECT_CODE);
  assert.equal(r.requestTargetTamperVerification.keyId, DEMO_RT_KEY_ID);
  // Independent library cross-check (not the demo's own assertions):
  // re-sign each form with a fresh keypair, verify it, and confirm
  // the rebuilt base carries the pinned line.
  const pair = generateEd25519KeyPair();
  const opts = { key: pair.publicKey, now: DEMO_RT_NOW };
  const forms: Array<string | undefined> = [
    undefined,
    DEMO_RT_ABSOLUTE_FORM,
    DEMO_RT_AUTHORITY_FORM,
    DEMO_RT_ASTERISK_FORM,
  ];
  for (let i = 0; i < forms.length; i++) {
    const target = forms[i];
    const req =
      target === undefined
        ? { method: "POST", url: DEMO_RT_URL, headers: {} }
        : {
            method: "POST",
            url: DEMO_RT_URL,
            headers: {},
            requestTarget: target,
          };
    const signed = signRequest(req, {
      keyId: DEMO_RT_KEY_ID,
      alg: "ed25519",
      key: pair.privateKey,
      created: DEMO_CREATED,
      coveredComponents: [...DEMO_RT_COVERED],
    });
    assert.equal(verifyRequest(signed, opts).ok, true);
    assert.ok(
      buildSignatureBase([...DEMO_RT_COVERED], signed, {
        created: DEMO_CREATED,
        keyid: DEMO_RT_KEY_ID,
        alg: "ed25519",
      }).includes(r.requestTargetForms[i]!.baseLine),
    );
  }
  const asteriskSigned = signRequest(
    {
      method: "POST",
      url: DEMO_RT_URL,
      headers: {},
      requestTarget: DEMO_RT_ASTERISK_FORM,
    },
    {
      keyId: DEMO_RT_KEY_ID,
      alg: "ed25519",
      key: pair.privateKey,
      created: DEMO_CREATED,
      coveredComponents: [...DEMO_RT_COVERED],
    },
  );
  const tampered = verifyRequest(
    { ...asteriskSigned, requestTarget: DEMO_RT_TAMPERED_FORM },
    opts,
  );
  assert.equal(tampered.ok, false);
  assert.equal(tampered.code, DEMO_RT_REJECT_CODE);
});

test("demo lines contain the request-target segment (four forms plus tampered override, followed by the response-signing segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");
  assert.match(out, /Request-target override \(requestTarget\):/);
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Request-target override (requestTarget):"),
  );
  assert.ok(headerIdx !== -1);
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 6), [
    "Request-target override (requestTarget): the signature covers @request-target, and by default that is the origin-form path plus query — but a proxy or gateway signs the request-line target it actually saw, so RequestLike.requestTarget lets the caller pin absolute-form, authority-form, or asterisk-form instead; the override enters the signature base verbatim, so changing it after signing breaks verification",
    `Origin-form (default): "@request-target": ${DEMO_RT_ORIGIN_FORM} — verified OK (label sig1, keyid="${DEMO_RT_KEY_ID}", alg="ed25519")`,
    `Absolute-form: "@request-target": ${DEMO_RT_ABSOLUTE_FORM} — verified OK (label sig1, keyid="${DEMO_RT_KEY_ID}", alg="ed25519")`,
    `Authority-form: "@request-target": ${DEMO_RT_AUTHORITY_FORM} — verified OK (label sig1, keyid="${DEMO_RT_KEY_ID}", alg="ed25519")`,
    `Asterisk-form: "@request-target": ${DEMO_RT_ASTERISK_FORM} — verified OK (label sig1, keyid="${DEMO_RT_KEY_ID}", alg="ed25519")`,
    `Override tampered after signing (${DEMO_RT_ASTERISK_FORM} -> ${DEMO_RT_TAMPERED_FORM}): FAILED (code ${DEMO_RT_REJECT_CODE}: signature mismatch) — the override is part of the signed bytes, so presenting a different target breaks the signature`,
  ]);
  // The request-target segment is followed by the response-signing
  // segment (blank separator, then its header), and then the HMAC
  // oct JWK segment that closes the demo.
  assert.equal(lines[headerIdx + 6], "");
  assert.ok(lines[headerIdx + 7]!.startsWith("Response signing:"));
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Request-target override (requestTarget):"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 6),
    lines.slice(headerIdx, headerIdx + 6),
  );
});

test("demo signing-side guard segment rejects unknown alg, over-long tag and 65 covered components (input untouched, ed25519 control verifies)", async () => {
  const {
    signGuardRejections,
    signGuardRequestHeadersUnchanged,
    signGuardControlSigned,
    signGuardControlVerification,
  } = await runDemo();

  // Expectations are the literals hand-pinned in
  // DEMO_SIGN_GUARD_UNKNOWN_ALG / DEMO_SIGN_GUARD_LONG_TAG /
  // DEMO_SIGN_GUARD_LONG_TAG_LENGTH /
  // DEMO_SIGN_GUARD_MANY_COMPONENTS_COUNT /
  // DEMO_SIGN_GUARD_ERRORS and cross-checked against src/sign.ts
  // (MAX_TAG_LENGTH 256, MAX_COVERED_COMPONENTS 64) and the
  // signUnknownAlg / signParamLimits suites. The test pins the
  // literals again here so a drift in either place fails.
  assert.equal(DEMO_SIGN_GUARD_UNKNOWN_ALG, "none");
  assert.equal(DEMO_SIGN_GUARD_LONG_TAG_LENGTH, 257);
  assert.equal(DEMO_SIGN_GUARD_LONG_TAG, "t".repeat(257));
  assert.equal(DEMO_SIGN_GUARD_LONG_TAG.length, 257);
  assert.equal(DEMO_SIGN_GUARD_MANY_COMPONENTS_COUNT, 65);
  assert.equal(MAX_TAG_LENGTH, 256);
  assert.equal(MAX_COVERED_COMPONENTS, 64);
  assert.deepEqual(DEMO_SIGN_GUARD_ERRORS, [
    `signRequest: unsupported alg "none"`,
    `signRequest: "tag" must be at most 256 characters, got 257`,
    `signRequest: too many covered components: 65 (max 64)`,
  ]);
  assert.deepEqual(signGuardRejections, [...DEMO_SIGN_GUARD_ERRORS]);
  assert.equal(signGuardRequestHeadersUnchanged, true);

  // The ed25519 control: the same fixed request signs and verifies
  // with the pinned identity.
  assert.equal(signGuardControlVerification.ok, true);
  assert.equal(signGuardControlVerification.label, "sig1");
  assert.equal(signGuardControlVerification.keyId, DEMO_KEY_ID);
  assert.equal(signGuardControlVerification.alg, "ed25519");
  assert.equal(signGuardControlVerification.nonce, DEMO_NONCE);
  assert.equal(signGuardControlSigned.headers["signature-input"] !== undefined, true);

  // Cross-check against the library guard called directly: the same
  // inputs throw with the same messages, the input request is left
  // untouched, and the legal control verifies.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const req = {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: { "content-type": "application/json" },
    body: DEMO_BODY,
  };
  const before = JSON.stringify(req);
  assert.throws(
    () =>
      signRequest(req, {
        keyId: DEMO_KEY_ID,
        alg: DEMO_SIGN_GUARD_UNKNOWN_ALG as never,
        key: privateKey,
        created: DEMO_CREATED,
        nonce: DEMO_NONCE,
      }),
    (e: unknown) =>
      e instanceof Error && e.message === DEMO_SIGN_GUARD_ERRORS[0],
  );
  assert.throws(
    () =>
      signRequest(req, {
        keyId: DEMO_KEY_ID,
        alg: "ed25519",
        key: privateKey,
        created: DEMO_CREATED,
        nonce: DEMO_NONCE,
        tag: DEMO_SIGN_GUARD_LONG_TAG,
      }),
    (e: unknown) =>
      e instanceof Error && e.message === DEMO_SIGN_GUARD_ERRORS[1],
  );
  assert.throws(
    () =>
      signRequest(req, {
        keyId: DEMO_KEY_ID,
        alg: "ed25519",
        key: privateKey,
        created: DEMO_CREATED,
        nonce: DEMO_NONCE,
        coveredComponents: Array.from(
          { length: DEMO_SIGN_GUARD_MANY_COMPONENTS_COUNT },
          (_, i) => `x-sign-guard-pad-${String(i + 1).padStart(2, "0")}`,
        ),
      }),
    (e: unknown) =>
      e instanceof Error && e.message === DEMO_SIGN_GUARD_ERRORS[2],
  );
  assert.equal(JSON.stringify(req), before);
  const control = signRequest(req, {
    keyId: DEMO_KEY_ID,
    alg: "ed25519",
    key: privateKey,
    created: DEMO_CREATED,
    nonce: DEMO_NONCE,
  });
  const controlVerification = verifyRequest(control, {
    key: publicKey,
    now: DEMO_CREATED + 60,
  });
  assert.equal(controlVerification.ok, true);
  assert.equal(controlVerification.label, "sig1");
  assert.equal(controlVerification.keyId, DEMO_KEY_ID);
  assert.equal(controlVerification.alg, "ed25519");
  assert.equal(controlVerification.nonce, DEMO_NONCE);
});

test("demo lines contain the signing-side guard rejection segment (rejections then ed25519 control, before the per-label structured-field types segment)", async () => {
  const { lines } = await runDemo();
  const out = lines.join("\n");

  assert.match(out, /Signing-side guard rejections: signRequest fails fast/);
  // The guard segment sits after the
  // verified-handler segment, with a blank separator between them.
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Signing-side guard rejections:"),
  );
  const handlerIdx = lines.findIndex((l) =>
    l.startsWith("Verified handler:"),
  );
  assert.ok(handlerIdx !== -1 && headerIdx !== -1 && handlerIdx < headerIdx);
  assert.equal(lines[headerIdx - 1], "");
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 5), [
    "Signing-side guard rejections: signRequest fails fast before the signature base is built or any crypto runs — an unknown alg (including the \"none\" downgrade), an over-long tag, and more than 64 covered components are all refused with an explicit error, and the input request is left untouched; the same request signed with ed25519 verifies",
    `Unknown alg rejected at signing: ${DEMO_SIGN_GUARD_ERRORS[0]} (the input request headers are unchanged)`,
    `Over-long tag rejected at signing: ${DEMO_SIGN_GUARD_ERRORS[1]}`,
    `Too many covered components rejected at signing: ${DEMO_SIGN_GUARD_ERRORS[2]}`,
    `Control: the same request signed with ed25519: OK (label sig1, keyid="${DEMO_KEY_ID}", alg="ed25519")`,
  ]);
  // The guard segment no longer closes the demo: the per-label
  // structured-field types segment follows it, after a blank
  // separator.
  assert.equal(lines[headerIdx + 5], "");
  assert.ok(
    (lines[headerIdx + 6] ?? "").startsWith(
      "Per-label structured-field types:",
    ),
  );

  // Deterministic double run: the guard segment's lines are
  // pinned constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Signing-side guard rejections:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 5),
    lines.slice(headerIdx, headerIdx + 5),
  );
});

test("demo per-label structured-field types segment verifies the token field under split registries and rejects only the mis-registered label", async () => {
  const {
    sfTypesByLabelTokenVerification,
    sfTypesByLabelMismatchVerification,
    lines,
  } = await runDemo();
  const out = lines.join("\n");

  // The fixtures are the literals pinned in src/demo.ts — the test
  // pins them again here so a drift in either place fails loudly.
  assert.equal(DEMO_SF_TYPES_BY_LABEL_TOKEN_VALUE, "a");
  assert.equal(DEMO_SF_TYPES_BY_LABEL_DICT_VALUE, "a=1");
  assert.equal(
    DEMO_SF_TYPES_BY_LABEL_REJECT_CODE,
    "SIGNATURE_BASE_BUILD_FAILED",
  );
  assert.equal(
    DEMO_SF_TYPES_BY_LABEL_REJECT_REASON,
    `cannot rebuild signature base: covered header field "x-quota" cannot be serialized with ";sf": not a valid Item Structured Field value: trailing characters after item`,
  );

  // First pass: the lone token verifies under both labels — the
  // merchant registry reads it as a Dictionary, the gateway
  // registry as an Item, and the two serializations coincide.
  assert.equal(sfTypesByLabelTokenVerification.length, 2);
  assert.equal(
    sfTypesByLabelTokenVerification[0].label,
    DEMO_SF_TYPES_BY_LABEL_MERCHANT_LABEL,
  );
  assert.equal(sfTypesByLabelTokenVerification[0].ok, true);
  assert.equal(
    sfTypesByLabelTokenVerification[0].keyId,
    DEMO_SF_TYPES_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(sfTypesByLabelTokenVerification[0].alg, "ed25519");
  assert.equal(
    sfTypesByLabelTokenVerification[1].label,
    DEMO_SF_TYPES_BY_LABEL_GATEWAY_LABEL,
  );
  assert.equal(sfTypesByLabelTokenVerification[1].ok, true);
  assert.equal(
    sfTypesByLabelTokenVerification[1].keyId,
    DEMO_SF_TYPES_BY_LABEL_GATEWAY_KEY_ID,
  );
  assert.equal(sfTypesByLabelTokenVerification[1].alg, "ed25519");

  // Second pass: the Dictionary-shaped value verifies for the
  // Dictionary-registered label only — the Item-registered label
  // fails closed with SIGNATURE_BASE_BUILD_FAILED (a base-build
  // failure carries no keyid, so none is asserted for it).
  assert.equal(sfTypesByLabelMismatchVerification.length, 2);
  assert.equal(
    sfTypesByLabelMismatchVerification[0].label,
    DEMO_SF_TYPES_BY_LABEL_MERCHANT_LABEL,
  );
  assert.equal(sfTypesByLabelMismatchVerification[0].ok, true);
  assert.equal(
    sfTypesByLabelMismatchVerification[0].keyId,
    DEMO_SF_TYPES_BY_LABEL_MERCHANT_KEY_ID,
  );
  assert.equal(sfTypesByLabelMismatchVerification[0].alg, "ed25519");
  assert.equal(
    sfTypesByLabelMismatchVerification[1].label,
    DEMO_SF_TYPES_BY_LABEL_GATEWAY_LABEL,
  );
  assert.equal(sfTypesByLabelMismatchVerification[1].ok, false);
  assert.equal(
    sfTypesByLabelMismatchVerification[1].code,
    DEMO_SF_TYPES_BY_LABEL_REJECT_CODE,
  );
  assert.equal(
    sfTypesByLabelMismatchVerification[1].reason,
    DEMO_SF_TYPES_BY_LABEL_REJECT_REASON,
  );

  // Independent re-derivation with fresh key pairs (not the
  // demo's): the same two outcomes hold outside the demo, and
  // reversing the map reverses which label fails — the registry,
  // not the wire value or the label, decides the outcome.
  const merchantPair = generateEd25519KeyPair();
  const gatewayPair = generateEd25519KeyPair();
  const keys = {
    [DEMO_SF_TYPES_BY_LABEL_MERCHANT_LABEL]: merchantPair.publicKey,
    [DEMO_SF_TYPES_BY_LABEL_GATEWAY_LABEL]: gatewayPair.publicKey,
  };
  const splitMap = {
    [DEMO_SF_TYPES_BY_LABEL_MERCHANT_LABEL]: {
      "x-quota": "dictionary" as const,
    },
    [DEMO_SF_TYPES_BY_LABEL_GATEWAY_LABEL]: {
      "x-quota": "item" as const,
    },
  };
  const dual = (value: string, withRegistries: boolean) => {
    const req = {
      method: "POST",
      url: DEMO_SF_TYPES_BY_LABEL_URL,
      headers: { "x-quota": value },
    };
    const merchantSigned = signRequest(req, {
      keyId: DEMO_SF_TYPES_BY_LABEL_MERCHANT_KEY_ID,
      alg: "ed25519",
      key: merchantPair.privateKey,
      created: DEMO_SF_TYPES_BY_LABEL_CREATED,
      label: DEMO_SF_TYPES_BY_LABEL_MERCHANT_LABEL,
      coveredComponents: [...DEMO_SF_TYPES_BY_LABEL_COVERED],
      ...(withRegistries
        ? { structuredFieldTypes: { "x-quota": "dictionary" } }
        : {}),
    });
    return addSignature(merchantSigned, {
      keyId: DEMO_SF_TYPES_BY_LABEL_GATEWAY_KEY_ID,
      alg: "ed25519",
      key: gatewayPair.privateKey,
      created: DEMO_SF_TYPES_BY_LABEL_CREATED,
      label: DEMO_SF_TYPES_BY_LABEL_GATEWAY_LABEL,
      coveredComponents: [...DEMO_SF_TYPES_BY_LABEL_COVERED],
      ...(withRegistries
        ? { structuredFieldTypes: { "x-quota": "item" } }
        : {}),
    });
  };
  const tokenResults = verifyAllLabels(
    dual(DEMO_SF_TYPES_BY_LABEL_TOKEN_VALUE, true),
    { keys, now: DEMO_SF_TYPES_BY_LABEL_NOW, structuredFieldTypesByLabel: splitMap },
  );
  assert.deepEqual(
    tokenResults.map((r) => r.ok),
    [true, true],
  );
  const mismatchResults = verifyAllLabels(
    dual(DEMO_SF_TYPES_BY_LABEL_DICT_VALUE, false),
    { keys, now: DEMO_SF_TYPES_BY_LABEL_NOW, structuredFieldTypesByLabel: splitMap },
  );
  assert.deepEqual(
    mismatchResults.map((r) => r.ok),
    [true, false],
  );
  assert.equal(
    mismatchResults[1].code,
    DEMO_SF_TYPES_BY_LABEL_REJECT_CODE,
  );
  const reversedResults = verifyAllLabels(
    dual(DEMO_SF_TYPES_BY_LABEL_DICT_VALUE, false),
    {
      keys,
      now: DEMO_SF_TYPES_BY_LABEL_NOW,
      structuredFieldTypesByLabel: {
        [DEMO_SF_TYPES_BY_LABEL_MERCHANT_LABEL]: {
          "x-quota": "item",
        },
        [DEMO_SF_TYPES_BY_LABEL_GATEWAY_LABEL]: {
          "x-quota": "dictionary",
        },
      },
    },
  );
  assert.deepEqual(
    reversedResults.map((r) => r.ok),
    [false, true],
  );
  assert.equal(
    reversedResults[0].code,
    DEMO_SF_TYPES_BY_LABEL_REJECT_CODE,
  );

  // Printed lines: the per-label header, one line per pass, in
  // order, sitting after the signing-side guard segment.
  assert.match(
    out,
    /Per-label structured-field types: verifyAllLabels' structuredFieldTypesByLabel map gives each label its own structured-field type registry/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Per-label structured-field types:"),
  );
  const guardIdx = lines.findIndex((l) =>
    l.startsWith("Signing-side guard rejections:"),
  );
  assert.ok(
    guardIdx !== -1 && headerIdx !== -1 && guardIdx < headerIdx,
  );
  assert.equal(lines[headerIdx - 1], "");
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 3), [
    "Per-label structured-field types: verifyAllLabels' structuredFieldTypesByLabel map gives each label its own structured-field type registry — the merchant signature parses \"x-quota\" as a Dictionary while the gateway signature parses the same field as an Item, and a single global registry cannot split a dual signature whose labels disagree on a field's type — a type disagreement fails that label's base build, it never drags the other label down",
    `Token field "x-quota: a" verified with structuredFieldTypesByLabel { sig1: dictionary, gateway: item }: sig1 OK (label ${DEMO_SF_TYPES_BY_LABEL_MERCHANT_LABEL}, keyid="${DEMO_SF_TYPES_BY_LABEL_MERCHANT_KEY_ID}", alg="ed25519"), gateway OK (label ${DEMO_SF_TYPES_BY_LABEL_GATEWAY_LABEL}, keyid="${DEMO_SF_TYPES_BY_LABEL_GATEWAY_KEY_ID}", alg="ed25519") — the lone token serializes identically as a Dictionary and an Item`,
    `Dictionary field "x-quota: a=1" verified with structuredFieldTypesByLabel { sig1: dictionary, gateway: item }: sig1 OK (label ${DEMO_SF_TYPES_BY_LABEL_MERCHANT_LABEL}, keyid="${DEMO_SF_TYPES_BY_LABEL_MERCHANT_KEY_ID}", alg="ed25519"), gateway FAILED (label ${DEMO_SF_TYPES_BY_LABEL_GATEWAY_LABEL}, code ${DEMO_SF_TYPES_BY_LABEL_REJECT_CODE}: ${DEMO_SF_TYPES_BY_LABEL_REJECT_REASON}) — only the mis-registered label is rejected`,
  ]);

  // The segment is followed by the JWKS auto-refresh segment
  // (backlog #1212), which is followed in turn by the JWKS
  // single-flight refresh segment (backlog #1240) that closes
  // the demo.
  assert.equal(lines[headerIdx + 3], "");
  assert.ok(
    lines[headerIdx + 4].startsWith("JWKS auto-refresh:"),
  );

  // Deterministic double run: the segment's lines are pinned
  // constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("Per-label structured-field types:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 3),
    lines.slice(headerIdx, headerIdx + 3),
  );
});

test("demo JWKS auto-refresh segment drives startAutoRefresh on a fake timer (tick refreshes, stop ends it, clear resets it)", async () => {
  const {
    jwksAutoRefreshIntervalMs,
    jwksAutoRefreshUnrefCalls,
    jwksAutoRefreshSecondStartError,
    jwksAutoRefreshFetchCalls,
    jwksAutoRefreshRefreshes,
    jwksAutoRefreshSize,
    jwksAutoRefreshResolved,
    jwksAutoRefreshLastRefreshedAt,
    jwksAutoRefreshStoppedFetchCalls,
    jwksAutoRefreshStopClearCalls,
    jwksAutoRefreshClearedRefreshes,
    jwksAutoRefreshClearedSize,
    jwksAutoRefreshClearCalls,
    lines,
  } = await runDemo();
  const out = lines.join("\n");

  // The fixtures are the literals pinned in src/demo.ts — the
  // test pins them again here so a drift in either place fails
  // loudly.
  assert.equal(
    DEMO_JWKS_AUTO_REFRESH_KEY_ID,
    "demo-jwks-auto-refresh-1",
  );
  assert.equal(DEMO_JWKS_AUTO_REFRESH_INTERVAL_MS, 60_000);
  assert.equal(DEMO_JWKS_AUTO_REFRESH_TTL_SEC, 300);
  assert.equal(DEMO_JWKS_AUTO_REFRESH_STALE_ADVANCE_SEC, 301);
  assert.equal(DEMO_JWKS_AUTO_REFRESH_FETCH_CALLS, 1);
  assert.equal(DEMO_JWKS_AUTO_REFRESH_REFRESHES, 1);
  assert.equal(DEMO_JWKS_AUTO_REFRESH_SIZE, 1);
  assert.equal(
    DEMO_JWKS_AUTO_REFRESH_LAST_REFRESHED_AT,
    DEMO_CREATED,
  );
  assert.equal(
    DEMO_JWKS_AUTO_REFRESH_SECOND_START_ERROR,
    "JwksKeyStore: auto-refresh is already running (call the stop() returned by startAutoRefresh() or clear() first)",
  );
  assert.equal(DEMO_JWKS_AUTO_REFRESH_STOPPED_FETCH_CALLS, 1);
  assert.equal(DEMO_JWKS_AUTO_REFRESH_STOP_CLEAR_CALLS, 1);
  assert.equal(DEMO_JWKS_AUTO_REFRESH_CLEARED_REFRESHES, 0);
  assert.equal(DEMO_JWKS_AUTO_REFRESH_CLEARED_SIZE, 0);
  assert.equal(DEMO_JWKS_AUTO_REFRESH_CLEAR_CALLS, 2);

  // DemoResult fields: timer created at the pinned interval and
  // unref()d once, second start rejected, one tick refreshes the
  // stale snapshot, a tick after stop() fetches nothing, and a
  // restart plus clear() stops the second timer and resets the
  // counters while the restart's stop() stays a no-op.
  assert.equal(
    jwksAutoRefreshIntervalMs,
    DEMO_JWKS_AUTO_REFRESH_INTERVAL_MS,
  );
  assert.equal(jwksAutoRefreshUnrefCalls, 1);
  assert.equal(
    jwksAutoRefreshSecondStartError,
    DEMO_JWKS_AUTO_REFRESH_SECOND_START_ERROR,
  );
  assert.equal(
    jwksAutoRefreshFetchCalls,
    DEMO_JWKS_AUTO_REFRESH_FETCH_CALLS,
  );
  assert.equal(
    jwksAutoRefreshRefreshes,
    DEMO_JWKS_AUTO_REFRESH_REFRESHES,
  );
  assert.equal(jwksAutoRefreshSize, DEMO_JWKS_AUTO_REFRESH_SIZE);
  assert.equal(jwksAutoRefreshResolved, true);
  assert.equal(
    jwksAutoRefreshLastRefreshedAt,
    DEMO_JWKS_AUTO_REFRESH_LAST_REFRESHED_AT,
  );
  assert.equal(
    jwksAutoRefreshStoppedFetchCalls,
    DEMO_JWKS_AUTO_REFRESH_STOPPED_FETCH_CALLS,
  );
  assert.equal(
    jwksAutoRefreshStopClearCalls,
    DEMO_JWKS_AUTO_REFRESH_STOP_CLEAR_CALLS,
  );
  assert.equal(
    jwksAutoRefreshClearedRefreshes,
    DEMO_JWKS_AUTO_REFRESH_CLEARED_REFRESHES,
  );
  assert.equal(
    jwksAutoRefreshClearedSize,
    DEMO_JWKS_AUTO_REFRESH_CLEARED_SIZE,
  );
  assert.equal(
    jwksAutoRefreshClearCalls,
    DEMO_JWKS_AUTO_REFRESH_CLEAR_CALLS,
  );

  // Independent re-derivation with a fresh key pair and a
  // loopback endpoint (not the demo's): the same lifecycle holds
  // outside the demo — a tick refreshes a stale store, a tick
  // after stop() fetches nothing even once stale again, and
  // clear() stops the restarted timer and resets the counters.
  const pair = generateEd25519KeyPair();
  let fetchCalls = 0;
  const sockets = new Set<Socket>();
  const server = createServer((req, res) => {
    fetchCalls++;
    res.setHeader("content-type", "application/json");
    res.end(
      JSON.stringify({
        keys: [
          {
            ...exportPublicKeyJwk(pair.publicKey),
            kid: DEMO_JWKS_AUTO_REFRESH_KEY_ID,
          },
        ],
      }),
    );
  });
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => {
      sockets.delete(socket);
    });
  });
  try {
    const port = await new Promise<AddressInfo>((resolve, reject) => {
      server.on("error", reject);
      server.listen(0, "127.0.0.1", () => {
        resolve(server.address() as AddressInfo);
      });
    }).then((info) => info.port);
    let nowSec = DEMO_CREATED;
    const timers: {
      callback: () => void;
      cleared: boolean;
      unrefCalls: number;
      clearCalls: number;
    }[] = [];
    const fire = (): void => {
      const latest = timers[timers.length - 1];
      if (latest === undefined || latest.cleared) return;
      latest.callback();
    };
    const store = new JwksKeyStore(
      `http://127.0.0.1:${port}/.well-known/jwks.json`,
      {
        ttlSec: DEMO_JWKS_AUTO_REFRESH_TTL_SEC,
        now: () => nowSec,
      },
    );
    const stop = store.startAutoRefresh(
      DEMO_JWKS_AUTO_REFRESH_INTERVAL_MS,
      {
        setIntervalImpl: (callback, ms) => {
          assert.equal(ms, DEMO_JWKS_AUTO_REFRESH_INTERVAL_MS);
          const timer = {
            callback,
            cleared: false,
            unrefCalls: 0,
            clearCalls: 0,
          };
          timers.push(timer);
          return {
            unref: () => {
              timer.unrefCalls++;
            },
            clear: () => {
              timer.clearCalls++;
              timer.cleared = true;
            },
          };
        },
      },
    );
    assert.equal(timers.length, 1);
    assert.equal(timers[0].unrefCalls, 1);
    assert.throws(
      () =>
        store.startAutoRefresh(DEMO_JWKS_AUTO_REFRESH_INTERVAL_MS, {}),
      new RegExp(
        DEMO_JWKS_AUTO_REFRESH_SECOND_START_ERROR.replace(
          /[.*+?^${}()|[\]\\]/g,
          "\\$&",
        ),
      ),
    );
    fire();
    for (
      let i = 0;
      i < 5000 && store.stats().refreshes !== 1;
      i++
    ) {
      await new Promise<void>((resolve) => setTimeout(resolve, 1));
    }
    assert.equal(fetchCalls, 1);
    assert.equal(store.stats().refreshes, 1);
    assert.equal(store.size, 1);
    assert.equal(store.lastRefreshedAt, DEMO_CREATED);
    assert.notEqual(
      store.resolve(DEMO_JWKS_AUTO_REFRESH_KEY_ID),
      undefined,
    );
    nowSec += DEMO_JWKS_AUTO_REFRESH_STALE_ADVANCE_SEC;
    assert.equal(store.isStale(), true);
    stop();
    fire();
    assert.equal(fetchCalls, 1);
    assert.equal(store.stats().refreshes, 1);
    stop();
    assert.equal(timers[0].clearCalls, 1);
    const stop2 = store.startAutoRefresh(
      DEMO_JWKS_AUTO_REFRESH_INTERVAL_MS,
      {
        setIntervalImpl: (callback) => {
          const timer = {
            callback,
            cleared: false,
            unrefCalls: 0,
            clearCalls: 0,
          };
          timers.push(timer);
          return {
            unref: () => {
              timer.unrefCalls++;
            },
            clear: () => {
              timer.clearCalls++;
              timer.cleared = true;
            },
          };
        },
      },
    );
    store.clear();
    assert.equal(store.stats().refreshes, 0);
    assert.equal(store.size, 0);
    stop2();
    assert.equal(
      timers.reduce((sum, timer) => sum + timer.clearCalls, 0),
      2,
    );
  } finally {
    for (const socket of sockets) socket.destroy();
    server.close();
  }

  // Printed lines: the auto-refresh header plus five lines, in
  // order, sitting after the per-label structured-field types
  // segment — and the segment is followed by the JWKS
  // single-flight refresh segment (backlog #1240), which closes
  // the demo.
  assert.match(
    out,
    /JWKS auto-refresh: startAutoRefresh\(60000\) drives refreshIfStale\(\) on a timer/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("JWKS auto-refresh:"),
  );
  const sfTypesIdx = lines.findIndex((l) =>
    l.startsWith("Per-label structured-field types:"),
  );
  assert.ok(
    sfTypesIdx !== -1 && headerIdx !== -1 && sfTypesIdx < headerIdx,
  );
  assert.equal(lines[headerIdx - 1], "");
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 6), [
    "JWKS auto-refresh: startAutoRefresh(60000) drives refreshIfStale() on a timer, so a long-lived gateway verifier picks up key rotation without a hand-written polling loop — the timer is unref()d and a failed tick never throws",
    `Auto-refresh timer created with interval ${DEMO_JWKS_AUTO_REFRESH_INTERVAL_MS} ms, unref() called 1 time (the timer never holds the process open on its own)`,
    `Auto-refresh second start while running: FAILED (${DEMO_JWKS_AUTO_REFRESH_SECOND_START_ERROR})`,
    `Auto-refresh tick 1 (stale snapshot): refreshed — 1 fetch, stats.refreshes 1, size 1, lastRefreshedAt ${DEMO_CREATED}, key "${DEMO_JWKS_AUTO_REFRESH_KEY_ID}" resolves`,
    `Auto-refresh stop() then tick 2 (stale again after +${DEMO_JWKS_AUTO_REFRESH_STALE_ADVANCE_SEC}s): no fetch — 1 fetch total, stats.refreshes still 1, clear() calls 1 (stop() is idempotent: a second stop() clears nothing more)`,
    `Auto-refresh restart then clear(): timer stopped (clear() calls 2 across both timers), stats reset (refreshes 0, size 0), stop() afterwards is a no-op`,
  ]);
  assert.equal(lines[headerIdx + 6], "");
  assert.ok(
    lines[headerIdx + 7].startsWith("JWKS single-flight refresh:"),
  );

  // Deterministic double run: the segment's lines are pinned
  // constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("JWKS auto-refresh:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 6),
    lines.slice(headerIdx, headerIdx + 6),
  );
});

test("demo JWKS single-flight refresh segment merges eight concurrent refresh() calls into one fetch (serial refresh fetches again)", async () => {
  const {
    jwksSingleFlightFetchCalls,
    jwksSingleFlightLastRefreshedAt,
    jwksSingleFlightResolved,
    jwksSingleFlightStats,
    jwksSingleFlightFetchCallsAfterSerial,
    jwksSingleFlightStatsAfterSerial,
    lines,
  } = await runDemo();
  const out = lines.join("\n");

  // The fixtures are the literals pinned in src/demo.ts — the
  // test pins them again here so a drift in either place fails
  // loudly.
  assert.equal(
    DEMO_JWKS_SINGLE_FLIGHT_KEY_ID,
    "demo-jwks-single-flight-1",
  );
  assert.equal(DEMO_JWKS_SINGLE_FLIGHT_TTL_SEC, 300);
  assert.equal(DEMO_JWKS_SINGLE_FLIGHT_CONCURRENCY, 8);
  assert.equal(DEMO_JWKS_SINGLE_FLIGHT_FETCH_CALLS, 1);
  assert.equal(DEMO_JWKS_SINGLE_FLIGHT_REFRESHES, 1);
  assert.equal(
    DEMO_JWKS_SINGLE_FLIGHT_LAST_REFRESHED_AT,
    DEMO_CREATED,
  );
  assert.deepEqual(DEMO_JWKS_SINGLE_FLIGHT_STATS, {
    refreshes: 1,
    refreshFailures: 0,
    hits: 1,
    misses: 0,
    conditionalRefreshes: 0,
    notModified: 0,
    duplicateKids: 0,
    staleResolutions: 0,
  });
  assert.equal(DEMO_JWKS_SINGLE_FLIGHT_FETCH_CALLS_AFTER_SERIAL, 2);
  assert.equal(DEMO_JWKS_SINGLE_FLIGHT_REFRESHES_AFTER_SERIAL, 2);
  assert.deepEqual(DEMO_JWKS_SINGLE_FLIGHT_STATS_AFTER_SERIAL, {
    refreshes: 2,
    refreshFailures: 0,
    hits: 1,
    misses: 0,
    conditionalRefreshes: 0,
    notModified: 0,
    duplicateKids: 0,
    staleResolutions: 0,
  });

  // DemoResult fields: the eight-way batch made one fetch and
  // counted one refresh, the shared snapshot reads the pinned
  // instant and resolves the scripted key, and the serial
  // refresh afterwards fetched again.
  assert.equal(
    jwksSingleFlightFetchCalls,
    DEMO_JWKS_SINGLE_FLIGHT_FETCH_CALLS,
  );
  assert.equal(
    jwksSingleFlightLastRefreshedAt,
    DEMO_JWKS_SINGLE_FLIGHT_LAST_REFRESHED_AT,
  );
  assert.equal(jwksSingleFlightResolved, true);
  assert.deepEqual(
    jwksSingleFlightStats,
    DEMO_JWKS_SINGLE_FLIGHT_STATS,
  );
  assert.equal(
    jwksSingleFlightFetchCallsAfterSerial,
    DEMO_JWKS_SINGLE_FLIGHT_FETCH_CALLS_AFTER_SERIAL,
  );
  assert.deepEqual(
    jwksSingleFlightStatsAfterSerial,
    DEMO_JWKS_SINGLE_FLIGHT_STATS_AFTER_SERIAL,
  );

  // Independent re-derivation with a fresh key pair and a
  // counting fake fetch (not the demo's): eight concurrent
  // refresh() calls make one fetch and count one refresh, every
  // waiter sees the same snapshot instant, and a serial refresh
  // afterwards fetches again.
  const pair = generateEd25519KeyPair();
  let fetchCalls = 0;
  const store = new JwksKeyStore(DEMO_JWKS_URL, {
    fetchImpl: async () => {
      fetchCalls++;
      return {
        ok: true,
        status: 200,
        json: async () => ({
          keys: [
            {
              ...exportPublicKeyJwk(pair.publicKey),
              kid: DEMO_JWKS_SINGLE_FLIGHT_KEY_ID,
            },
          ],
        }),
      };
    },
    ttlSec: DEMO_JWKS_SINGLE_FLIGHT_TTL_SEC,
    now: () => DEMO_CREATED,
  });
  await Promise.all(
    Array.from(
      { length: DEMO_JWKS_SINGLE_FLIGHT_CONCURRENCY },
      () => store.refresh(),
    ),
  );
  assert.equal(fetchCalls, 1);
  assert.equal(store.stats().refreshes, 1);
  assert.equal(store.lastRefreshedAt, DEMO_CREATED);
  assert.notEqual(
    store.resolve(DEMO_JWKS_SINGLE_FLIGHT_KEY_ID),
    undefined,
  );
  assert.equal(store.stats().hits, 1);
  await store.refresh();
  assert.equal(fetchCalls, 2);
  assert.equal(store.stats().refreshes, 2);
  assert.equal(store.lastRefreshedAt, DEMO_CREATED);

  // Printed lines: the single-flight header plus two lines, in
  // order, sitting after the JWKS auto-refresh segment — and the
  // async-keyResolver segment follows it (backlog #1450), so the
  // single-flight segment is no longer the last one.
  assert.match(
    out,
    /JWKS single-flight refresh: eight concurrent refresh\(\) calls share one in-flight fetch/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("JWKS single-flight refresh:"),
  );
  const autoRefreshIdx = lines.findIndex((l) =>
    l.startsWith("JWKS auto-refresh:"),
  );
  assert.ok(
    autoRefreshIdx !== -1 &&
      headerIdx !== -1 &&
      autoRefreshIdx < headerIdx,
  );
  assert.equal(lines[headerIdx - 1], "");
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 3), [
    "JWKS single-flight refresh: eight concurrent refresh() calls share one in-flight fetch — a gateway cold-start or key rotation never stampedes the JWKS endpoint, because only overlapping calls merge and a settled refresh is never cached",
    `JWKS single-flight refresh: 8 concurrent refresh() calls made 1 fetch (stats.refreshes 1), lastRefreshedAt ${DEMO_CREATED}, key "${DEMO_JWKS_SINGLE_FLIGHT_KEY_ID}" resolves (all eight waiters shared the one snapshot)`,
    `JWKS single-flight refresh: a serial refresh() afterwards fetched again — 2 fetches total, stats.refreshes 2 (only overlapping calls merge)`,
  ]);
  assert.equal(lines[headerIdx + 3], "");
  assert.ok(
    lines[headerIdx + 4].startsWith("Asynchronous keyResolver:"),
  );

  // Deterministic double run: the segment's lines are pinned
  // constants, identical between runs.
  const again = await runDemo();
  const againIdx = again.lines.findIndex((l) =>
    l.startsWith("JWKS single-flight refresh:"),
  );
  assert.deepEqual(
    again.lines.slice(againIdx, againIdx + 3),
    lines.slice(headerIdx, headerIdx + 3),
  );
});

test("demo async keyResolver segment resolves the old key, rotates to the new key, and refuses the retired and unknown keyids", async () => {
  const {
    asyncKeyResolverOldVerification,
    asyncKeyResolverNewVerification,
    asyncKeyResolverRetiredVerification,
    asyncKeyResolverUnknownVerification,
    asyncKeyResolverThrowingVerification,
    asyncKeyResolverCallsAfterOld,
    asyncKeyResolverCallsAfterNew,
    asyncKeyResolverCallsAfterRetired,
    asyncKeyResolverCallsAfterUnknown,
    asyncKeyResolverThrowingCalls,
  } = await runDemo();

  // The fixtures are the literals pinned in src/demo.ts — the
  // test pins them again here so a drift in either place fails
  // loudly.
  assert.equal(DEMO_ASYNC_KEY_RESOLVER_OLD_KEY_ID, "demo-async-old-1");
  assert.equal(DEMO_ASYNC_KEY_RESOLVER_NEW_KEY_ID, "demo-async-new-1");
  assert.equal(
    DEMO_ASYNC_KEY_RESOLVER_OLD_NONCE,
    "demo-async-nonce-old-001",
  );
  assert.equal(
    DEMO_ASYNC_KEY_RESOLVER_NEW_NONCE,
    "demo-async-nonce-new-001",
  );
  assert.equal(
    DEMO_ASYNC_KEY_RESOLVER_UNKNOWN_KEY_ID,
    "demo-async-unknown-1",
  );
  assert.equal(
    DEMO_ASYNC_KEY_RESOLVER_UNKNOWN_NONCE,
    "demo-async-nonce-unknown-001",
  );
  assert.equal(DEMO_ASYNC_KEY_RESOLVER_CALLS_AFTER_OLD, 1);
  assert.equal(DEMO_ASYNC_KEY_RESOLVER_CALLS_AFTER_NEW, 2);
  assert.equal(DEMO_ASYNC_KEY_RESOLVER_CALLS_AFTER_RETIRED, 3);
  assert.equal(DEMO_ASYNC_KEY_RESOLVER_CALLS_AFTER_UNKNOWN, 4);
  assert.equal(DEMO_ASYNC_KEY_RESOLVER_THROWING_CALLS, 1);
  assert.equal(
    DEMO_ASYNC_KEY_RESOLVER_UNRESOLVED_CODE,
    "KEY_RESOLUTION_FAILED",
  );
  assert.equal(
    DEMO_ASYNC_KEY_RESOLVER_THROWING_CODE,
    "VERIFICATION_ERROR",
  );
  assert.equal(
    DEMO_ASYNC_KEY_RESOLVER_THROWING_REASON,
    "key resolver threw an error",
  );

  // Pre-rotation: the old keyid resolves and verifies.
  assert.equal(asyncKeyResolverOldVerification.ok, true);
  assert.equal(
    asyncKeyResolverOldVerification.keyId,
    DEMO_ASYNC_KEY_RESOLVER_OLD_KEY_ID,
  );
  assert.equal(asyncKeyResolverOldVerification.alg, "ed25519");
  assert.equal(
    asyncKeyResolverOldVerification.nonce,
    DEMO_ASYNC_KEY_RESOLVER_OLD_NONCE,
  );
  assert.equal(
    asyncKeyResolverCallsAfterOld,
    DEMO_ASYNC_KEY_RESOLVER_CALLS_AFTER_OLD,
  );

  // Post-rotation: the new keyid resolves and verifies.
  assert.equal(asyncKeyResolverNewVerification.ok, true);
  assert.equal(
    asyncKeyResolverNewVerification.keyId,
    DEMO_ASYNC_KEY_RESOLVER_NEW_KEY_ID,
  );
  assert.equal(asyncKeyResolverNewVerification.alg, "ed25519");
  assert.equal(
    asyncKeyResolverNewVerification.nonce,
    DEMO_ASYNC_KEY_RESOLVER_NEW_NONCE,
  );
  assert.equal(
    asyncKeyResolverCallsAfterNew,
    DEMO_ASYNC_KEY_RESOLVER_CALLS_AFTER_NEW,
  );

  // The retired old keyid no longer resolves after the rotation.
  assert.equal(asyncKeyResolverRetiredVerification.ok, false);
  assert.equal(
    asyncKeyResolverRetiredVerification.code,
    DEMO_ASYNC_KEY_RESOLVER_UNRESOLVED_CODE,
  );
  assert.equal(
    asyncKeyResolverRetiredVerification.reason,
    `keyid "${DEMO_ASYNC_KEY_RESOLVER_OLD_KEY_ID}" could not be resolved to a key`,
  );
  assert.equal(
    asyncKeyResolverCallsAfterRetired,
    DEMO_ASYNC_KEY_RESOLVER_CALLS_AFTER_RETIRED,
  );

  // A keyid the resolver never serves is refused the same way.
  assert.equal(asyncKeyResolverUnknownVerification.ok, false);
  assert.equal(
    asyncKeyResolverUnknownVerification.code,
    DEMO_ASYNC_KEY_RESOLVER_UNRESOLVED_CODE,
  );
  assert.equal(
    asyncKeyResolverUnknownVerification.reason,
    `keyid "${DEMO_ASYNC_KEY_RESOLVER_UNKNOWN_KEY_ID}" could not be resolved to a key`,
  );
  assert.equal(
    asyncKeyResolverCallsAfterUnknown,
    DEMO_ASYNC_KEY_RESOLVER_CALLS_AFTER_UNKNOWN,
  );

  // The throwing resolver is contained: the code and reason are
  // the library's own, and the resolver's error text never leaks.
  assert.equal(asyncKeyResolverThrowingVerification.ok, false);
  assert.equal(
    asyncKeyResolverThrowingVerification.code,
    DEMO_ASYNC_KEY_RESOLVER_THROWING_CODE,
  );
  assert.equal(
    asyncKeyResolverThrowingVerification.reason,
    DEMO_ASYNC_KEY_RESOLVER_THROWING_REASON,
  );
  assert.doesNotMatch(
    asyncKeyResolverThrowingVerification.reason ?? "",
    /async keystore down/,
  );
  assert.equal(
    asyncKeyResolverThrowingCalls,
    DEMO_ASYNC_KEY_RESOLVER_THROWING_CALLS,
  );
});

test("demo async keyResolver segment lines print the rotation, the retired and unknown refusals, and the throwing containment — byte-identical across runs", async () => {
  const first = await runDemo();
  const { lines } = first;
  const out = lines.join("\n");

  assert.match(
    out,
    /Asynchronous keyResolver: verifyRequestAsync awaits the resolver/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Asynchronous keyResolver:"),
  );
  const singleFlightIdx = lines.findIndex((l) =>
    l.startsWith("JWKS single-flight refresh:"),
  );
  assert.ok(singleFlightIdx !== -1 && headerIdx !== -1);
  // The segment sits after the JWKS single-flight segment — and
  // the response-side async-keyResolver twin follows it (backlog
  // #1463), so the request segment is no longer the last one.
  assert.ok(singleFlightIdx < headerIdx);
  assert.equal(lines[headerIdx - 1], "");
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 6), [
    "Asynchronous keyResolver: verifyRequestAsync awaits the resolver — a key behind a remote JWKS endpoint, a Vault, or a KMS is one async hop per verification, and a key rotation is just the resolver returning a different key on the next call",
    `Async keyResolver (old keyid "${DEMO_ASYNC_KEY_RESOLVER_OLD_KEY_ID}"): OK (label sig1, keyid="${DEMO_ASYNC_KEY_RESOLVER_OLD_KEY_ID}", alg="ed25519", nonce="${DEMO_ASYNC_KEY_RESOLVER_OLD_NONCE}") — resolved after 1 async call`,
    `Key rotation: the resolver now serves the new keyid "${DEMO_ASYNC_KEY_RESOLVER_NEW_KEY_ID}" — async keyResolver (new keyid): OK (label sig1, keyid="${DEMO_ASYNC_KEY_RESOLVER_NEW_KEY_ID}", alg="ed25519", nonce="${DEMO_ASYNC_KEY_RESOLVER_NEW_NONCE}") — resolved after 2 async calls`,
    `Retired keyid re-presented (old keyid "${DEMO_ASYNC_KEY_RESOLVER_OLD_KEY_ID}" after rotation): FAILED (code KEY_RESOLUTION_FAILED: keyid "${DEMO_ASYNC_KEY_RESOLVER_OLD_KEY_ID}" could not be resolved to a key) — the old key no longer resolves`,
    `Unknown keyid "${DEMO_ASYNC_KEY_RESOLVER_UNKNOWN_KEY_ID}": FAILED (code KEY_RESOLUTION_FAILED: keyid "${DEMO_ASYNC_KEY_RESOLVER_UNKNOWN_KEY_ID}" could not be resolved to a key)`,
    `Throwing async resolver: FAILED (code VERIFICATION_ERROR: key resolver threw an error) — the resolver's own error is never copied into the verdict`,
  ]);
  assert.equal(lines[headerIdx + 6], "");
  assert.ok(
    lines[headerIdx + 7].startsWith("Asynchronous response keyResolver:"),
  );

  // Deterministic double run: only keyids, counts and outcomes
  // are printed — never fresh key material — so the segment's
  // lines are byte-identical between runs.
  const second = await runDemo();
  const secondIdx = second.lines.findIndex((l) =>
    l.startsWith("Asynchronous keyResolver:"),
  );
  assert.deepEqual(
    second.lines.slice(secondIdx, secondIdx + 6),
    lines.slice(headerIdx, headerIdx + 6),
  );
});

test("demo async keyResolver rotation re-derived outside the demo with a fresh resolver", async () => {
  // Re-derive the segment's shape independently, outside the
  // demo: a fresh async resolver with the same generation rule
  // must give the same code/count pattern — the rotation is
  // library behavior, not a demo print artifact.
  const oldPair = generateEd25519KeyPair();
  const newPair = generateEd25519KeyPair();
  let calls = 0;
  let generation = 0;
  const resolver = async (keyId: string) => {
    await new Promise((resolve) => setTimeout(resolve, 0));
    calls++;
    if (generation === 0)
      return keyId === DEMO_ASYNC_KEY_RESOLVER_OLD_KEY_ID
        ? oldPair.publicKey
        : undefined;
    return keyId === DEMO_ASYNC_KEY_RESOLVER_NEW_KEY_ID
      ? newPair.publicKey
      : undefined;
  };
  const request = (keyId: string, key: KeyObject, nonce: string) =>
    signRequest(
      {
        method: "POST",
        url: "https://api.example.com/v1/payments",
        headers: { "content-type": "application/json" },
        body: DEMO_BODY,
      },
      {
        keyId,
        alg: "ed25519",
        key,
        created: DEMO_CREATED,
        nonce,
      },
    );
  const oldSigned = request(
    DEMO_ASYNC_KEY_RESOLVER_OLD_KEY_ID,
    oldPair.privateKey,
    DEMO_ASYNC_KEY_RESOLVER_OLD_NONCE,
  );
  const oldResult = await verifyRequestAsync(oldSigned, {
    keyResolver: resolver,
    now: DEMO_CREATED + 60,
  });
  assert.equal(oldResult.ok, true);
  assert.equal(calls, 1);

  generation = 1;
  const newSigned = request(
    DEMO_ASYNC_KEY_RESOLVER_NEW_KEY_ID,
    newPair.privateKey,
    DEMO_ASYNC_KEY_RESOLVER_NEW_NONCE,
  );
  const newResult = await verifyRequestAsync(newSigned, {
    keyResolver: resolver,
    now: DEMO_CREATED + 60,
  });
  assert.equal(newResult.ok, true);
  assert.equal(calls, 2);

  const retiredResult = await verifyRequestAsync(oldSigned, {
    keyResolver: resolver,
    now: DEMO_CREATED + 60,
  });
  assert.equal(retiredResult.ok, false);
  assert.equal(retiredResult.code, "KEY_RESOLUTION_FAILED");
  assert.equal(calls, 3);

  const throwingResult = await verifyRequestAsync(oldSigned, {
    keyResolver: async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
      throw new Error("re-derived keystore down");
    },
    now: DEMO_CREATED + 60,
  });
  assert.equal(throwingResult.ok, false);
  assert.equal(throwingResult.code, "VERIFICATION_ERROR");
  assert.equal(throwingResult.reason, "key resolver threw an error");
  assert.doesNotMatch(throwingResult.reason ?? "", /re-derived keystore/);
});

test("demo async response keyResolver segment resolves the old key, rotates to the new key, and refuses the retired keyid", async () => {
  const {
    asyncResponseKeyResolverOldVerification,
    asyncResponseKeyResolverNewVerification,
    asyncResponseKeyResolverRetiredVerification,
    asyncResponseKeyResolverCallsAfterOld,
    asyncResponseKeyResolverCallsAfterNew,
    asyncResponseKeyResolverCallsAfterRetired,
  } = await runDemo();

  // The fixtures are the literals pinned in src/demo.ts — the
  // test pins them again here so a drift in either place fails
  // loudly.
  assert.equal(
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_KEY_ID,
    "demo-async-response-old-1",
  );
  assert.equal(
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_NEW_KEY_ID,
    "demo-async-response-new-1",
  );
  assert.equal(
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_NONCE,
    "demo-async-response-nonce-old-001",
  );
  assert.equal(
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_NEW_NONCE,
    "demo-async-response-nonce-new-001",
  );
  assert.equal(DEMO_ASYNC_RESPONSE_KEY_RESOLVER_CALLS_AFTER_OLD, 1);
  assert.equal(DEMO_ASYNC_RESPONSE_KEY_RESOLVER_CALLS_AFTER_NEW, 2);
  assert.equal(DEMO_ASYNC_RESPONSE_KEY_RESOLVER_CALLS_AFTER_RETIRED, 3);
  assert.equal(
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_UNRESOLVED_CODE,
    "KEY_RESOLUTION_FAILED",
  );

  // Pre-rotation: the old keyid resolves and the response verifies.
  assert.equal(asyncResponseKeyResolverOldVerification.ok, true);
  assert.equal(
    asyncResponseKeyResolverOldVerification.keyId,
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_KEY_ID,
  );
  assert.equal(asyncResponseKeyResolverOldVerification.alg, "ed25519");
  assert.equal(
    asyncResponseKeyResolverOldVerification.nonce,
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_NONCE,
  );
  assert.equal(
    asyncResponseKeyResolverCallsAfterOld,
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_CALLS_AFTER_OLD,
  );

  // Post-rotation: the new keyid resolves and the re-signed
  // response verifies.
  assert.equal(asyncResponseKeyResolverNewVerification.ok, true);
  assert.equal(
    asyncResponseKeyResolverNewVerification.keyId,
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_NEW_KEY_ID,
  );
  assert.equal(asyncResponseKeyResolverNewVerification.alg, "ed25519");
  assert.equal(
    asyncResponseKeyResolverNewVerification.nonce,
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_NEW_NONCE,
  );
  assert.equal(
    asyncResponseKeyResolverCallsAfterNew,
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_CALLS_AFTER_NEW,
  );

  // The retired old keyid no longer resolves after the rotation.
  assert.equal(asyncResponseKeyResolverRetiredVerification.ok, false);
  assert.equal(
    asyncResponseKeyResolverRetiredVerification.code,
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_UNRESOLVED_CODE,
  );
  assert.equal(
    asyncResponseKeyResolverRetiredVerification.reason,
    `keyid "${DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_KEY_ID}" could not be resolved to a key`,
  );
  assert.equal(
    asyncResponseKeyResolverCallsAfterRetired,
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_CALLS_AFTER_RETIRED,
  );
});

test("demo async response keyResolver segment lines print the rotation and the retired refusal — byte-identical across runs", async () => {
  const first = await runDemo();
  const { lines } = first;
  const out = lines.join("\n");

  assert.match(
    out,
    /Asynchronous response keyResolver: verifyResponseAsync awaits the resolver/,
  );
  const headerIdx = lines.findIndex((l) =>
    l.startsWith("Asynchronous response keyResolver:"),
  );
  const requestIdx = lines.findIndex((l) =>
    l.startsWith("Asynchronous keyResolver:"),
  );
  assert.ok(requestIdx !== -1 && headerIdx !== -1);
  // The segment sits after the request-side async-keyResolver
  // segment and is the last one in the demo.
  assert.ok(requestIdx < headerIdx);
  assert.equal(lines[headerIdx - 1], "");
  assert.deepEqual(lines.slice(headerIdx, headerIdx + 4), [
    "Asynchronous response keyResolver: verifyResponseAsync awaits the resolver — a signed settlement response verifies through the same async hop as a request, and a key rotation is just the resolver returning a different key on the next call",
    `Async response keyResolver (old keyid "${DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_KEY_ID}"): OK (label sig1, keyid="${DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_KEY_ID}", alg="ed25519", nonce="${DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_NONCE}") — resolved after 1 async call`,
    `Key rotation: the resolver now serves the new keyid "${DEMO_ASYNC_RESPONSE_KEY_RESOLVER_NEW_KEY_ID}" — async response keyResolver (new keyid): OK (label sig1, keyid="${DEMO_ASYNC_RESPONSE_KEY_RESOLVER_NEW_KEY_ID}", alg="ed25519", nonce="${DEMO_ASYNC_RESPONSE_KEY_RESOLVER_NEW_NONCE}") — resolved after 2 async calls`,
    `Retired keyid re-presented (old keyid "${DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_KEY_ID}" after rotation): FAILED (code KEY_RESOLUTION_FAILED: keyid "${DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_KEY_ID}" could not be resolved to a key) — the old key no longer resolves`,
  ]);
  assert.equal(headerIdx + 4, lines.length);

  // Deterministic double run: only keyids, counts and outcomes
  // are printed — never fresh key material — so the segment's
  // lines are byte-identical between runs.
  const second = await runDemo();
  const secondIdx = second.lines.findIndex((l) =>
    l.startsWith("Asynchronous response keyResolver:"),
  );
  assert.deepEqual(
    second.lines.slice(secondIdx, secondIdx + 4),
    lines.slice(headerIdx, headerIdx + 4),
  );
});

test("demo async response keyResolver rotation re-derived outside the demo with a fresh resolver", async () => {
  // Re-derive the segment's shape independently, outside the
  // demo: a fresh async resolver with the same generation rule
  // must give the same code/count pattern — the rotation is
  // library behavior, not a demo print artifact.
  const oldPair = generateEd25519KeyPair();
  const newPair = generateEd25519KeyPair();
  let calls = 0;
  let generation = 0;
  const resolver = async (keyId: string) => {
    await new Promise((resolve) => setImmediate(resolve));
    calls++;
    if (generation === 0)
      return keyId === DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_KEY_ID
        ? oldPair.publicKey
        : undefined;
    return keyId === DEMO_ASYNC_RESPONSE_KEY_RESOLVER_NEW_KEY_ID
      ? newPair.publicKey
      : undefined;
  };
  const response = (keyId: string, key: KeyObject, nonce: string) =>
    signResponse(
      {
        status: DEMO_GATEWAY_RESPONSE_STATUS,
        headers: { "content-type": "application/json" },
        body: DEMO_GATEWAY_RESPONSE_BODY,
      },
      {
        keyId,
        alg: "ed25519",
        key,
        created: DEMO_CREATED,
        nonce,
      },
    );
  const oldSigned = response(
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_KEY_ID,
    oldPair.privateKey,
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_OLD_NONCE,
  );
  const oldResult = await verifyResponseAsync(oldSigned, {
    keyResolver: resolver,
    now: DEMO_CREATED + 60,
  });
  assert.equal(oldResult.ok, true);
  assert.equal(calls, 1);

  generation = 1;
  const newSigned = response(
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_NEW_KEY_ID,
    newPair.privateKey,
    DEMO_ASYNC_RESPONSE_KEY_RESOLVER_NEW_NONCE,
  );
  const newResult = await verifyResponseAsync(newSigned, {
    keyResolver: resolver,
    now: DEMO_CREATED + 60,
  });
  assert.equal(newResult.ok, true);
  assert.equal(calls, 2);

  const retiredResult = await verifyResponseAsync(oldSigned, {
    keyResolver: resolver,
    now: DEMO_CREATED + 60,
  });
  assert.equal(retiredResult.ok, false);
  assert.equal(retiredResult.code, "KEY_RESOLUTION_FAILED");
  assert.equal(calls, 3);
});
