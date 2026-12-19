import {
  createHash,
  createPrivateKey,
  createPublicKey,
  createSecretKey,
  generateKeyPairSync,
  KeyObject,
  randomBytes,
} from "node:crypto";
import type { SignAlg } from "./sign.js";

/**
 * Re-encode a base64url JWK member at its fixed octet length.
 * RFC 7518 §6.2/§6.3 define EC coordinates and private scalars (and
 * RFC 8037 the Ed25519 `x`/`d`) as fixed-size octet sequences, but
 * node:crypto's JWK export is not length-stable across Node
 * versions: the same P-256 scalar whose fixed-width form starts
 * with 0x00 re-exports as 31 bytes on one version and 32 on
 * another. Left-pad with zero octets so the exported
 * JWK is the canonical fixed-width form on every Node version; a
 * member longer than the fixed width is a shape node:crypto should
 * never produce and is refused by the caller's shape check.
 */
function fixedWidthBase64url(
  value: string,
  byteLength: number,
  fnName: string,
  member: string,
): string {
  const bytes = Buffer.from(value, "base64url");
  if (bytes.length > byteLength)
    throw new Error(
      `${fnName}: node:crypto returned an unexpected JWK shape: ` +
        `"${member}" decoded to ${bytes.length} bytes, over the ` +
        `${byteLength}-byte fixed width`,
    );
  if (bytes.length === byteLength) return value;
  const padded = Buffer.alloc(byteLength);
  bytes.copy(padded, byteLength - bytes.length);
  return padded.toString("base64url");
}

/**
 * Import-side twin of {@link fixedWidthBase64url}: refuse a JWK
 * member that does not decode to exactly its fixed octet width.
 * node:crypto accepts some short encodings (a 31-byte P-256 scalar
 * imports on Node 22) and re-exports them at a version-dependent
 * width, so acceptance would be Node-version-dependent; the RFC
 * 7518 fixed-width form is the only canonical encoding, and a
 * short or overlong member is malformed input, refused by name.
 */
function assertJwkFixedWidth(
  value: string,
  byteLength: number,
  member: string,
  crvLabel: string,
  fail: (why: string) => never,
): void {
  const bytes = Buffer.from(value, "base64url");
  if (bytes.length !== byteLength)
    fail(
      `"${member}" must decode to exactly ${byteLength} bytes for ` +
        `${crvLabel} (a fixed-width octet sequence), got ${bytes.length} bytes`,
    );
}

/** Generate a fresh ed25519 key pair for signing / verification. */
export function generateEd25519KeyPair(): {
  publicKey: KeyObject;
  privateKey: KeyObject;
} {
  return generateKeyPairSync("ed25519");
}

/**
 * Generate a fresh NIST P-256 (secp256r1) key pair for the
 * `ecdsa-p256-sha256` algorithm (RFC 9421 §3.3.4). The signatures
 * produced from this pair are the raw concatenation of the two ECDSA
 * integers r and s, each padded to 32 octets (64 octets in total), as
 * §3.3.4 defines — `signRequest` / `verifyRequest` both pass
 * `dsaEncoding: "ieee-p1363"` to node:crypto, so the wire format stays
 * spec-conformant.
 */
export function generateP256KeyPair(): {
  publicKey: KeyObject;
  privateKey: KeyObject;
} {
  return generateKeyPairSync("ec", { namedCurve: "P-256" });
}

/**
 * Generate a fresh NIST P-384 (secp384r1) key pair for the
 * `ecdsa-p384-sha384` algorithm (RFC 9421 §3.3.5). The signatures
 * produced from this pair are the raw concatenation of the two ECDSA
 * integers r and s, each padded to 48 octets (96 octets in total), as
 * §3.3.5 defines — `signRequest` / `verifyRequest` both pass
 * `dsaEncoding: "ieee-p1363"` to node:crypto, so the wire format stays
 * spec-conformant. P-384 is the stronger-curve tier common in
 * enterprise PKI / government gateway deployments.
 */
export function generateP384KeyPair(): {
  publicKey: KeyObject;
  privateKey: KeyObject;
} {
  return generateKeyPairSync("ec", { namedCurve: "P-384" });
}

/**
 * Generate a fresh NIST P-521 (secp521r1) key pair for the
 * `ecdsa-p521-sha512` algorithm (RFC 9421 §3.3.6). The signatures
 * produced from this pair are the raw concatenation of the two ECDSA
 * integers r and s, each padded to 66 octets (132 octets in total), as
 * §3.3.6 defines — `signRequest` / `verifyRequest` both pass
 * `dsaEncoding: "ieee-p1363"` to node:crypto, so the wire format stays
 * spec-conformant. P-521 is the highest-strength tier in the RFC's
 * registry, common in enterprise / government PKI deployments; with it,
 * every ECDSA algorithm RFC 9421 registers is implemented here.
 */
export function generateP521KeyPair(): {
  publicKey: KeyObject;
  privateKey: KeyObject;
} {
  return generateKeyPairSync("ec", { namedCurve: "P-521" });
}

/**
 * Minimum RSA modulus size in bits accepted by this library's RSA
 * signature algorithms (`rsa-pss-sha512`, `rsa-v1_5-sha256`). The key
 * generators below mint exactly this size; production deployments
 * should prefer ≥3072 bits. The sign and verify paths for both RSA
 * algorithms (`rsa-pss-sha512` and `rsa-v1_5-sha256`) enforce this
 * floor via {@link assertRsaModulusLength} so a sub-floor key fails
 * loudly as a caller configuration error instead of minting weak
 * signatures.
 */
export const MIN_RSA_MODULUS_BITS = 2048;

/**
 * Enforce the RSA key-shape and modulus floor for an RSA signature
 * algorithm. Throws a caller-configuration `Error` — not a verification
 * failure — when `key` is not an RSA key at all (e.g. a P-256 key paired
 * with `alg: "rsa-pss-sha512"` or `"rsa-v1_5-sha256"`) or when its modulus
 * is shorter than {@link MIN_RSA_MODULUS_BITS}. Shared by the sign and
 * verify paths so both sides reject the same bad configuration
 * identically. A `null` / non-`KeyObject` key is refused with the same
 * named `Error` shape (naming the received value) instead of a bare
 * `TypeError` from reading `key.asymmetricKeyType` — the guard is an
 * `instanceof KeyObject` check, the same shape the key exporters use.
 */
export function assertRsaModulusLength(key: KeyObject, context: string): void {
  if (!(key instanceof KeyObject))
    throw new Error(
      `${context}: expected an RSA KeyObject, got ` +
        `${key === null ? "null" : typeof key}`,
    );
  if (key.asymmetricKeyType !== "rsa")
    throw new Error(
      `${context}: expected an RSA key, got ${
        key.type === "secret"
          ? "a secret (symmetric) key"
          : `an asymmetric ${key.asymmetricKeyType ?? "unknown"} key`
      }`,
    );
  const bits = key.asymmetricKeyDetails?.modulusLength;
  if (bits !== undefined && bits < MIN_RSA_MODULUS_BITS)
    throw new Error(
      `${context}: RSA modulus must be at least ${MIN_RSA_MODULUS_BITS} bits, got ${bits} bits`,
    );
}

/**
 * Generate a fresh RSA key pair for the `rsa-pss-sha512` algorithm
 * (RFC 9421 §3.3.1: RSASSA-PSS with SHA-512, MGF1 with SHA-512, and a
 * 64-byte salt). 2048-bit modulus is the minimum recommended size for
 * this demo; production deployments should prefer ≥3072 bits.
 * `signRequest` / `verifyRequest` both use PSS padding with
 * `saltLength: 64` per the RFC, so the wire format stays spec-conformant.
 *
 * The pair is plain RSA key material: the same keys can also sign with
 * `rsa-v1_5-sha256` (see {@link generateRsaV15KeyPair}) — padding and
 * hash are chosen per signature by the `alg` parameter, never by the
 * key, and verifiers dispatch on the declared `alg` for the same reason.
 */
export function generateRsaPssKeyPair(): {
  publicKey: KeyObject;
  privateKey: KeyObject;
} {
  return generateKeyPairSync("rsa", { modulusLength: 2048 });
}

/**
 * Generate a fresh RSA key pair for the `rsa-v1_5-sha256` algorithm
 * (RFC 9421 §3.3.2: RSASSA-PKCS1-v1_5 with SHA-256). This is the exact
 * same RSA key material {@link generateRsaPssKeyPair} produces — one
 * RSA key can serve both algorithms, and the JWK export
 * ({@link exportPublicKeyJwkRsa}) is shared too: a JWK carries no `alg`,
 * so the two algorithms are distinguished solely by the `alg` parameter
 * in `signature-input`, which the verifier uses to pick the padding.
 * Prefer `rsa-pss-sha512` or `ed25519` for new deployments; v1.5 exists
 * here for interoperability with legacy gateway/webhook signers.
 */
export function generateRsaV15KeyPair(): {
  publicKey: KeyObject;
  privateKey: KeyObject;
} {
  return generateKeyPairSync("rsa", { modulusLength: 2048 });
}

/**
 * Minimum HMAC shared-secret length in bytes. RFC 2104 §3 advises that the
 * HMAC key be at least as long as the hash output; for hmac-sha256 that is
 * 32 bytes. Shorter keys are brute-forceable and are rejected everywhere
 * this library consumes an HMAC secret (`secretKey`, `signRequest`, and
 * `verifyRequest`), so a weak key fails loudly at setup time instead of
 * producing signatures of dubious strength.
 */
export const MIN_HMAC_SECRET_BYTES = 32;

/**
 * Minimum HMAC shared-secret length in bytes for `hmac-sha512`. RFC 2104 §3
 * advises that the HMAC key be at least as long as the hash output; for
 * sha-512 that is 64 bytes. Each HMAC algorithm enforces its own floor —
 * {@link MIN_HMAC_SECRET_BYTES} (32 bytes) for `hmac-sha256`, this constant
 * (64 bytes) for `hmac-sha512` — so a key that is only adequate for one
 * algorithm is never silently accepted for the other.
 */
export const MIN_HMAC_SHA512_SECRET_BYTES = 64;

/**
 * Enforce the per-algorithm HMAC secret-length floor on an HMAC secret
 * KeyObject. The floor is paired with the algorithm: `hmac-sha256` → ≥
 * {@link MIN_HMAC_SECRET_BYTES} (32) bytes, `hmac-sha512` → ≥
 * {@link MIN_HMAC_SHA512_SECRET_BYTES} (64) bytes (RFC 2104 §3: the key
 * SHOULD be at least as long as the hash output). `alg` defaults to
 * `"hmac-sha256"` for backwards compatibility.
 * Throws a caller-configuration `Error` — not a verification failure —
 * so both the sign and verify sides fail identically on a weak key.
 * Asymmetric keys passed here are also rejected (they are never valid
 * HMAC secrets); use {@link secretKey} or `node:crypto`'s
 * `createSecretKey` with enough entropy for the chosen algorithm.
 */
export function assertHmacSecretLength(
  key: KeyObject,
  alg: "hmac-sha256" | "hmac-sha512" = "hmac-sha256",
): void {
  const minBytes =
    alg === "hmac-sha512"
      ? MIN_HMAC_SHA512_SECRET_BYTES
      : MIN_HMAC_SECRET_BYTES;
  const size = key.symmetricKeySize;
  if (size === undefined)
    throw new Error(
      "assertHmacSecretLength: expected a symmetric secret KeyObject " +
        "(see keys.secretKey), got a non-symmetric key",
    );
  if (size < minBytes)
    throw new Error(
      `assertHmacSecretLength: ${alg} secret must be at least ` +
        `${minBytes} bytes (RFC 2104: the key SHOULD be at least ` +
        `as long as the hash output; ${
          alg === "hmac-sha512" ? "sha-512" : "sha-256"
        } → ${minBytes} ` +
        `bytes), got ${size} bytes`,
    );
}

/**
 * Generate a fresh random HMAC shared secret of the right length for the
 * chosen algorithm, drawn from node:crypto's CSPRNG (`randomBytes`) — the
 * webhook/gateway counterpart of the asymmetric key-pair generators above,
 * so a caller provisioning a webhook HMAC secret never hand-rolls
 * `crypto.randomBytes` and counts bytes itself. The default length is the
 * per-algorithm floor: `hmac-sha256` → {@link MIN_HMAC_SECRET_BYTES} (32)
 * bytes, `hmac-sha512` → {@link MIN_HMAC_SHA512_SECRET_BYTES} (64) bytes
 * (RFC 2104 §3: the key SHOULD be at least as long as the hash output).
 * An explicit `bytes` only ever goes longer — a value below the floor
 * throws with exactly the same wording {@link assertHmacSecretLength}
 * uses on the sign/verify side, so a too-short secret is caught here
 * instead of at first-signature time.
 *
 * The result is a raw `Buffer`: wrap it with {@link secretKey} before
 * passing it to `signRequest` / `verifyRequest`, which take a secret
 * `KeyObject`.
 *
 * @example
 * ```ts
 * const secret = secretKey(generateHmacSecret()); // hmac-sha256, 32 bytes
 * const secret512 = secretKey(generateHmacSecret("hmac-sha512")); // 64 bytes
 * const longLived = secretKey(generateHmacSecret("hmac-sha256", 64));
 * ```
 */
export function generateHmacSecret(
  alg: "hmac-sha256" | "hmac-sha512" = "hmac-sha256",
  bytes?: number,
): Buffer {
  if (alg !== "hmac-sha256" && alg !== "hmac-sha512")
    throw new Error(
      `generateHmacSecret: unsupported alg ${JSON.stringify(alg)} ` +
        `(expected "hmac-sha256" or "hmac-sha512")`,
    );
  if (
    bytes !== undefined &&
    (typeof bytes !== "number" || !Number.isInteger(bytes) || bytes < 0)
  )
    throw new Error(
      `generateHmacSecret: \`bytes\` must be a non-negative integer, got ${String(
        bytes,
      )}`,
    );
  const length =
    bytes ??
    (alg === "hmac-sha512"
      ? MIN_HMAC_SHA512_SECRET_BYTES
      : MIN_HMAC_SECRET_BYTES);
  const raw = randomBytes(length);
  // Reuse the sign/verify side's exact weak-key wording for a below-floor
  // explicit length, so the failure reads identically wherever it surfaces.
  assertHmacSecretLength(createSecretKey(raw), alg);
  return raw;
}

/**
 * Human-readable description of a KeyObject's shape, used in caller
 * configuration error messages on both the sign and verify sides. Only
 * `null` / `undefined` is refused, with a named `Error` (naming the
 * received value) instead of a bare `TypeError` from reading
 * `key.type`. Any other input stays descriptive on purpose: this
 * helper formats the error message *about* a bad key, so it must not
 * itself throw on a key-like object — the `?? "unknown"` fallback is
 * pinned by the stub case in `test/algKeyShape.test.ts`, and a number
 * or plain object simply describes as an unknown asymmetric key.
 */
export function describeKey(key: KeyObject): string {
  if (key === null || key === undefined)
    throw new Error(
      `describeKey: expected a KeyObject, got ` +
        `${key === null ? "null" : "undefined"}`,
    );
  if (key.type === "secret") return "a secret (symmetric) key";
  const curve = key.asymmetricKeyDetails?.namedCurve;
  return `an asymmetric ${key.asymmetricKeyType ?? "unknown"} key${
    curve ? ` (${curve})` : ""
  }`;
}

/**
 * Whether an algorithm name is compatible with a key's shape:
 * `ed25519` needs an Ed25519 key, `hmac-*` a secret key, each
 * `ecdsa-p*-*` the EC key on the matching curve, `rsa-*` an RSA key.
 * The shared predicate behind the sign-side and verify-side
 * fail-fast checks, so the two sides can never drift apart: the
 * sign side throws before any crypto runs, the verify side (under
 * the `algFallback: "infer"` opt-in) throws instead of handing
 * node:crypto a mismatched pair. An unknown `alg` value is not
 * this predicate's job — it returns false for every unknown value,
 * so callers must reject unknown values first with their own
 * `unsupported alg` wording: the sign side does that in
 * `signRequest` (backlog #1058), the verify side fails unknown wire
 * values with `UNSUPPORTED_ALG` in its crypto dispatch. A `null` /
 * non-`KeyObject` key is refused with a named `Error` (naming the
 * received value) instead of a bare `TypeError` from reading
 * `key.asymmetricKeyType` — the guard is an `instanceof KeyObject`
 * check, the same shape the key exporters use.
 */
export function algMatchesKeyShape(alg: string, key: KeyObject): boolean {
  if (!(key instanceof KeyObject))
    throw new Error(
      `algMatchesKeyShape: expected a KeyObject, got ` +
        `${key === null ? "null" : typeof key}`,
    );
  return (
    (alg === "ed25519" && key.asymmetricKeyType === "ed25519") ||
    (alg === "hmac-sha256" && key.type === "secret") ||
    (alg === "hmac-sha512" && key.type === "secret") ||
    (alg === "ecdsa-p256-sha256" &&
      key.asymmetricKeyType === "ec" &&
      key.asymmetricKeyDetails?.namedCurve === "prime256v1") ||
    (alg === "ecdsa-p384-sha384" &&
      key.asymmetricKeyType === "ec" &&
      key.asymmetricKeyDetails?.namedCurve === "secp384r1") ||
    (alg === "ecdsa-p521-sha512" &&
      key.asymmetricKeyType === "ec" &&
      key.asymmetricKeyDetails?.namedCurve === "secp521r1") ||
    (alg === "rsa-pss-sha512" && key.asymmetricKeyType === "rsa") ||
    (alg === "rsa-v1_5-sha256" && key.asymmetricKeyType === "rsa")
  );
}

/**
 * Infer the signature algorithm from a key's shape — the single
 * key-shape→alg mapping both sides share, so they can never disagree
 * about which alg goes with which key. A secret key maps to
 * `hmac-sha256` (never `hmac-sha512`: a secret carries no length
 * signal that names the hash, so the mapping picks the lower floor —
 * a caller that wants sha-512 names it explicitly), ed25519 to
 * `ed25519`, each NIST curve to its matching `ecdsa-p*-*` algorithm,
 * and any RSA key to `rsa-pss-sha512` (the RSA default; `rsa-v1_5-sha256`
 * is only ever chosen explicitly). The sign side uses it for
 * `SignOptions.alg: "infer"`; the verify side for
 * `VerifyOptions.algFallback: "infer"` when `signature-input` carries
 * no `alg`. An unmappable key shape (e.g. a secp256k1 EC key) throws
 * a configuration error naming this helper — both callers catch it and
 * rethrow with their own entry-point prefix (`signRequest: ...` /
 * `verifyRequest: ...`), so the message a caller sees always names
 * the function it called. A `null` / non-`KeyObject` key is refused
 * with a named `Error` (naming the received value) instead of a bare
 * `TypeError` from reading `key.type` — the guard is an
 * `instanceof KeyObject` check, the same shape the key exporters use.
 */
export function inferAlgFromKeyShape(key: KeyObject): SignAlg {
  if (!(key instanceof KeyObject))
    throw new Error(
      `inferAlgFromKeyShape: expected a KeyObject, got ` +
        `${key === null ? "null" : typeof key}`,
    );
  if (key.type === "secret") return "hmac-sha256";
  if (key.asymmetricKeyType === "ed25519") return "ed25519";
  if (
    key.asymmetricKeyType === "ec" &&
    key.asymmetricKeyDetails?.namedCurve === "prime256v1"
  )
    return "ecdsa-p256-sha256";
  if (
    key.asymmetricKeyType === "ec" &&
    key.asymmetricKeyDetails?.namedCurve === "secp384r1"
  )
    return "ecdsa-p384-sha384";
  if (
    key.asymmetricKeyType === "ec" &&
    key.asymmetricKeyDetails?.namedCurve === "secp521r1"
  )
    return "ecdsa-p521-sha512";
  if (key.asymmetricKeyType === "rsa") return "rsa-pss-sha512";
  throw new Error(
    `inferAlgFromKeyShape: cannot infer an algorithm for ${describeKey(key)} — supported key shapes are secret keys (hmac-sha256), ed25519 keys, P-256 (prime256v1) EC keys, P-384 (secp384r1) EC keys, P-521 (secp521r1) EC keys, and RSA keys (rsa-pss-sha512)`,
  );
}

/**
 * Wrap a shared secret for HMAC signing. Enforces the `hmac-sha256` floor
 * (≥ {@link MIN_HMAC_SECRET_BYTES} bytes); a ≥ 64-byte secret produced here
 * also satisfies the `hmac-sha512` floor
 * ({@link MIN_HMAC_SHA512_SECRET_BYTES}). For `hmac-sha512` with a secret
 * between 32 and 63 bytes, the sign/verify paths throw — the floor is
 * paired with the algorithm, never silently relaxed.
 *
 * The input must be a `string` or a `Buffer`: anything else throws a named
 * caller-configuration `Error` (`secretKey: hmac secret must be a string
 * or a Buffer, got …`) before any byte is read, so a mistyped secret is
 * never reported as a bare `TypeError` from `node:crypto` or from reading
 * `.length` off `null`.
 */
export function secretKey(secret: string | Buffer): KeyObject {
  if (typeof secret !== "string" && !Buffer.isBuffer(secret))
    throw new Error(
      `secretKey: hmac secret must be a string or a Buffer, got ` +
        `${secret === null ? "null" : typeof secret}`,
    );
  const bytes =
    typeof secret === "string" ? Buffer.from(secret, "utf8") : secret;
  if (bytes.length < MIN_HMAC_SECRET_BYTES)
    throw new Error(
      `secretKey: hmac secret must be at least ${MIN_HMAC_SECRET_BYTES} bytes ` +
        `(RFC 2104: the key SHOULD be at least as long as the hash output; ` +
        `sha-256 → ${MIN_HMAC_SECRET_BYTES} bytes), got ${bytes.length} bytes`,
    );
  return createSecretKey(bytes);
}

/**
 * Import a private key from a PKCS#8 PEM string (or `Buffer`).
 *
 * The input must be a `string` or a `Buffer`: anything else throws a named
 * caller-configuration `Error` (`importPrivateKey: pem must be a string
 * or a Buffer, got …`) before `node:crypto` is reached, so a mistyped
 * input is never reported as a bare `TypeError` that does not name this
 * function. An empty or malformed PEM still fails in `node:crypto` /
 * OpenSSL with its own error, unchanged.
 */
export function importPrivateKey(pem: string | Buffer): KeyObject {
  if (typeof pem !== "string" && !Buffer.isBuffer(pem))
    throw new Error(
      `importPrivateKey: pem must be a string or a Buffer, got ` +
        `${pem === null ? "null" : typeof pem}`,
    );
  return createPrivateKey(pem);
}

/**
 * Import a public key from a SubjectPublicKeyInfo PEM string (or `Buffer`).
 *
 * The input must be a `string` or a `Buffer`: anything else throws a named
 * caller-configuration `Error` (`importPublicKey: pem must be a string
 * or a Buffer, got …`) before `node:crypto` is reached, so a mistyped
 * input is never reported as a bare `TypeError` that does not name this
 * function. An empty or malformed PEM still fails in `node:crypto` /
 * OpenSSL with its own error, unchanged.
 */
export function importPublicKey(pem: string | Buffer): KeyObject {
  if (typeof pem !== "string" && !Buffer.isBuffer(pem))
    throw new Error(
      `importPublicKey: pem must be a string or a Buffer, got ` +
        `${pem === null ? "null" : typeof pem}`,
    );
  return createPublicKey(pem);
}

/**
 * Export a private key as a PKCS#8 PEM string, ready to store or ship
 * to a trusted holder. Uses node:crypto's native PEM support — no
 * third-party dependencies.
 *
 * A `null` / non-`KeyObject` key is refused with a named `Error`
 * (naming the received value) instead of a bare `TypeError` from
 * reading `key.export` — the guard is an `instanceof KeyObject`
 * check (the same shape used by `createVerifiedHandler`'s
 * `assertSignResponseOptions`), so a number, string or plain object
 * gets the same named rejection as `null`. A real `KeyObject` of the
 * wrong kind (e.g. a public key) still fails in node:crypto with its
 * own error, unchanged.
 */
export function exportPrivateKeyPem(key: KeyObject): string {
  if (!(key instanceof KeyObject))
    throw new Error(
      `exportPrivateKeyPem: expected a private KeyObject, got ` +
        `${key === null ? "null" : typeof key}`,
    );
  return key.export({ format: "pem", type: "pkcs8" }).toString();
}

/**
 * Export a public key as a SubjectPublicKeyInfo PEM string, ready to
 * store or ship to a verifier. Uses node:crypto's native PEM support
 * — no third-party dependencies.
 *
 * A `null` / non-`KeyObject` key is refused with a named `Error`
 * (naming the received value) instead of a bare `TypeError` from
 * reading `key.export` — the guard is an `instanceof KeyObject`
 * check (the same shape used by `createVerifiedHandler`'s
 * `assertSignResponseOptions`), so a number, string or plain object
 * gets the same named rejection as `null`. A real `KeyObject` of the
 * wrong kind (e.g. a private key) still fails in node:crypto with its
 * own error, unchanged.
 */
export function exportPublicKeyPem(key: KeyObject): string {
  if (!(key instanceof KeyObject))
    throw new Error(
      `exportPublicKeyPem: expected a public KeyObject, got ` +
        `${key === null ? "null" : typeof key}`,
    );
  return key.export({ format: "pem", type: "spki" }).toString();
}

/**
 * Public-key-only JWK view of an ed25519 key, exactly as produced by
 * `exportPublicKeyJwk`. Deliberately narrow: this demo only needs ed25519
 * public keys (the public-key-distribution case in webhook / gateway
 * deployments, where PEM is awkward to ship). Private JWKs (`"d"`
 * present) are never produced or accepted here.
 */
export interface Ed25519PublicJwk {
  kty: "OKP";
  crv: "Ed25519";
  /** Base64url-encoded 32-byte ed25519 public key. */
  x: string;
  /**
   * Present only when the exporter ran with `includeUsage: true`:
   * the JWK's declared purpose, `"sig"` (RFC 7517 §4.2) — the same
   * value the importers (#1560) and `JwksKeyStore.refresh()` (#940)
   * accept for a verification key.
   */
  use?: "sig";
  /**
   * Present only when the exporter ran with `includeUsage: true`:
   * the permitted operations, `["verify"]` (RFC 7517 §4.3).
   */
  key_ops?: ["verify"];
}

/**
 * Options shared by the five public-key JWK exporters
 * (`exportPublicKeyJwk`, `exportPublicKeyJwkP256` / `P384` / `P521` /
 * `exportPublicKeyJwkRsa`) and by {@link buildJwksDocument}.
 */
export interface ExportPublicKeyJwkOptions {
  /**
   * When true, annotate the exported JWK with its signing purpose:
   * `use: "sig"` and `key_ops: ["verify"]` (RFC 7517 §4.2/§4.3) — the
   * same declaration the importers (#1560) and `JwksKeyStore.refresh()`
   * (#940) accept for a verification key, so a strict consumer that
   * filters published keys on `use` no longer drops a key this library
   * published as "purpose unknown". Defaults to false: the bare shape
   * is unchanged for callers that pin it (snapshot envelopes, golden
   * fixtures), and a JWK carrying neither field is still accepted on
   * the import side.
   */
  includeUsage?: boolean;
}

/**
 * Read the opt-in usage flag out of an exporter options object,
 * fail-fast on a malformed options value (same style as the `alg` /
 * `kid` checks in {@link exportSymmetricKeyJwk}).
 */
function includeUsageFrom(
  opts: { includeUsage?: boolean } | undefined,
  fnName: string,
): boolean {
  if (opts === undefined) return false;
  if (typeof opts !== "object" || opts === null || Array.isArray(opts))
    throw new Error(
      `${fnName}: \`opts\` must be an object, got ${
        Array.isArray(opts)
          ? "an array"
          : opts === null
            ? "null"
            : typeof opts
      }`,
    );
  if (opts.includeUsage !== undefined && typeof opts.includeUsage !== "boolean")
    throw new Error(
      `${fnName}: \`includeUsage\` must be a boolean, got ${JSON.stringify(opts.includeUsage)}`,
    );
  return opts.includeUsage === true;
}

/**
 * Export an ed25519 public key as a plain-object JWK (RFC 8037), ready to
 * `JSON.stringify` and ship to a verifier. Uses node:crypto's native JWK
 * support — no third-party dependencies.
 *
 * Throws a caller-configuration `Error` for anything that is not an
 * ed25519 public KeyObject (private keys, symmetric secrets, other
 * algorithms); this helper is the public-key-distribution case only.
 * A `null` / `undefined` key is refused with the same named `Error`
 * shape (naming the received value) instead of a bare `TypeError`
 * from reading `key.type` — the import side
 * ({@link importPublicKeyJwk}) already rejects a `null` JWK this way,
 * and the export side now matches it.
 *
 * Pass `{ includeUsage: true }` to annotate the JWK with
 * `use: "sig"` + `key_ops: ["verify"]` (see
 * {@link ExportPublicKeyJwkOptions}); by default the bare
 * `{ kty, crv, x }` shape is emitted, unchanged.
 */
export function exportPublicKeyJwk(
  key: KeyObject,
  opts: ExportPublicKeyJwkOptions = {},
): Ed25519PublicJwk {
  if (key === null || key === undefined)
    throw new Error(
      `exportPublicKeyJwk: expected an ed25519 public KeyObject, got ` +
        `${key === null ? "null" : "undefined"}`,
    );
  if (key.type !== "public" || key.asymmetricKeyType !== "ed25519")
    throw new Error(
      `exportPublicKeyJwk: expected an ed25519 public KeyObject, got ` +
        `type=${String(key.type)} ` +
        `asymmetricKeyType=${String(key.asymmetricKeyType)} ` +
        `(JWK support here is ed25519 public keys only — the public-key-distribution case)`,
    );
  const raw = key.export({ format: "jwk" }) as unknown as Record<
    string,
    unknown
  >;
  // Node emits exactly { kty: "OKP", crv: "Ed25519", x: "<base64url>" }.
  if (
    raw["kty"] !== "OKP" ||
    raw["crv"] !== "Ed25519" ||
    typeof raw["x"] !== "string"
  )
    throw new Error(
      "exportPublicKeyJwk: node:crypto returned an unexpected JWK shape " +
        `for an ed25519 public key: ${JSON.stringify(Object.keys(raw))}`,
    );
  const jwk: Ed25519PublicJwk = {
    kty: "OKP",
    crv: "Ed25519",
    x: fixedWidthBase64url(raw["x"], 32, "exportPublicKeyJwk", "x"),
  };
  if (includeUsageFrom(opts, "exportPublicKeyJwk")) {
    jwk.use = "sig";
    jwk.key_ops = ["verify"];
  }
  return jwk;
}

/**
 * Private-key JWK view of an ed25519 key, exactly as produced by
 * {@link exportPrivateKeyJwk} and accepted by
 * {@link importPrivateKeyJwk}. RFC 8037: the private half adds the
 * base64url `d` (32-byte seed) to the public shape.
 *
 * Unlike the public-key JWK shapes above, this one *is* secret
 * material: whoever holds it can sign as the key's owner. It exists
 * for trusted key migration / backup only — export it over a channel
 * already trusted for the private key itself, never log it, and never
 * publish it (see {@link buildJwksDocument}, which still refuses
 * private keys outright).
 */
export interface Ed25519PrivateJwk {
  kty: "OKP";
  crv: "Ed25519";
  /** Base64url-encoded 32-byte ed25519 public key. */
  x: string;
  /** Base64url-encoded 32-byte ed25519 private seed. */
  d: string;
}

/**
 * Export an ed25519 private key as a plain-object JWK (RFC 8037) —
 * the private counterpart of {@link exportPublicKeyJwk}, closing the
 * generate → export → wire round-trip → {@link importPrivateKeyJwk}
 * → sign key-management loop without a PEM detour. Uses node:crypto's
 * native JWK support — no third-party dependencies.
 *
 * The returned shape is exactly what {@link importPrivateKeyJwk}
 * accepts (`{ kty: "OKP", crv: "Ed25519", x, d }`, no extra members),
 * so an exported JWK survives a `JSON.stringify` / `JSON.parse`
 * round-trip and re-imports to the same key.
 *
 * Throws a caller-configuration `Error` for anything that is not an
 * ed25519 private KeyObject (a public key, a symmetric secret, another
 * algorithm or curve). Private JWKs are secret material by design:
 * only export over a channel already trusted for the private key
 * itself, never log the result, and never hand it to
 * {@link buildJwksDocument}.
 *
 * A `null` / `undefined` key is refused with the same named `Error`
 * shape (naming the received value) instead of a bare `TypeError`
 * from reading `key.type` — the import side
 * ({@link importPrivateKeyJwk}) already rejects a `null` JWK this way,
 * and the export side now matches it.
 */
export function exportPrivateKeyJwk(key: KeyObject): Ed25519PrivateJwk {
  if (key === null || key === undefined)
    throw new Error(
      `exportPrivateKeyJwk: expected an ed25519 private KeyObject, got ` +
        `${key === null ? "null" : "undefined"}`,
    );
  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519")
    throw new Error(
      `exportPrivateKeyJwk: expected an ed25519 private KeyObject, got ` +
        `type=${String(key.type)} ` +
        `asymmetricKeyType=${String(key.asymmetricKeyType)} ` +
        `(this helper exports ed25519 private keys only — a public key or a symmetric secret is a caller error)`,
    );
  const raw = key.export({ format: "jwk" }) as unknown as Record<
    string,
    unknown
  >;
  // Node emits exactly { kty: "OKP", crv: "Ed25519", x: "<base64url>", d: "<base64url>" }.
  if (
    raw["kty"] !== "OKP" ||
    raw["crv"] !== "Ed25519" ||
    typeof raw["x"] !== "string" ||
    typeof raw["d"] !== "string"
  )
    throw new Error(
      "exportPrivateKeyJwk: node:crypto returned an unexpected JWK shape " +
        `for an ed25519 private key: ${JSON.stringify(Object.keys(raw))}`,
    );
  return {
    kty: "OKP",
    crv: "Ed25519",
    x: fixedWidthBase64url(raw["x"], 32, "exportPrivateKeyJwk", "x"),
    d: fixedWidthBase64url(raw["d"], 32, "exportPrivateKeyJwk", "d"),
  };
}


/**
 * Key-use gate shared by the public-key and symmetric JWK importers
 * (backlog #1560): a JWK that declares its purpose must declare a
 * signing/verification purpose. `use` present and not `"sig"` is
 * refused, and `key_ops` present without the required operation
 * (`"verify"` for the verification-side importers) is refused — the
 * same policy `importPrivateKeyJwk` already enforces with `"sign"`,
 * and the same filter `JwksKeyStore.refresh()` applies before import
 * (#940). A JWK carrying neither field is still accepted: both are
 * optional in a JWK, and most published verification keys declare
 * neither. A malformed value — a non-string `use`, a non-array
 * `key_ops`, a non-string member — is refused rather than coerced:
 * the fail-closed direction for a key that would otherwise become a
 * verification key. The refusal carries the caller's `invalid JWK:`
 * prefix via its `fail`, never a bare `TypeError`.
 */
function assertJwkVerifyUse(
  o: Record<string, unknown>,
  fail: (why: string) => never,
  requiredOp: string,
): void {
  if ("use" in o) {
    if (o["use"] !== "sig")
      fail(
        `unsupported "use" ${JSON.stringify(o["use"])} for a verification key ` +
          `(only "sig" is accepted; an "enc" key cannot verify)`,
      );
  }
  if ("key_ops" in o) {
    const ops = o["key_ops"];
    if (!Array.isArray(ops) || ops.some((op) => typeof op !== "string"))
      fail(`"key_ops" must be an array of strings when present`);
    // `fail` above returns `never`, but TypeScript does not narrow
    // `ops` through a never-returning call, so the cast pins the
    // array-of-strings shape the guard just established.
    if (!(ops as string[]).includes(requiredOp))
      fail(
        `"key_ops" must include "${requiredOp}" for a verification key, got ${JSON.stringify(ops)}`,
      );
  }
}

/**
 * Import an ed25519 public key from a JWK object (RFC 8037), as produced by
 * {@link exportPublicKeyJwk} and typically received over the wire as JSON.
 *
 * Strictly validates before touching node:crypto: the input must be a
 * plain object with `kty: "OKP"`, `crv: "Ed25519"`, and a non-empty string
 * `x`. Anything else throws a descriptive `Error` — never a verification
 * failure, since this is key setup, not signature checking. JWKs carrying
 * private material (`"d"`) are refused outright: this helper is public-key
 * distribution only, and silently accepting a private JWK would encourage
 * shipping secrets around.
 */
export function importPublicKeyJwk(jwk: unknown): KeyObject {
  const fail = (why: string): never => {
    throw new Error(`importPublicKeyJwk: invalid JWK: ${why}`);
  };
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk))
    fail(
      `expected a JWK object, got ${
        Array.isArray(jwk) ? "an array" : jwk === null ? "null" : typeof jwk
      }`,
    );
  const o = jwk as Record<string, unknown>;
  assertJwkVerifyUse(o, fail, "verify");
  if ("d" in o)
    fail(
      'private key material ("d") is not accepted; this helper imports ' +
        "public keys only (keep private keys in PEM on the signer side)",
    );
  if (!("kty" in o)) fail(`missing "kty" parameter`);
  if (o["kty"] !== "OKP")
    fail(`expected kty "OKP", got ${JSON.stringify(o["kty"])}`);
  if (!("crv" in o)) fail(`missing "crv" parameter`);
  if (o["crv"] !== "Ed25519")
    fail(`expected crv "Ed25519", got ${JSON.stringify(o["crv"])}`);
  const x = o["x"];
  if (typeof x !== "string" || x.length === 0)
    throw new Error(
      `importPublicKeyJwk: invalid JWK: missing or empty "x" (the base64url public key parameter)`,
    );
  assertJwkFixedWidth(x, 32, "x", "Ed25519", fail);
  try {
    return createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x },
      format: "jwk",
    });
  } catch (err) {
    throw new Error(
      `importPublicKeyJwk: node:crypto rejected the JWK: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
}

/**
 * Public-key-only JWK view of a NIST P-256 key, exactly as produced by
 * {@link exportPublicKeyJwkP256}. RFC 7518 §6.2: EC public keys carry
 * `kty: "EC"`, `crv: "P-256"`, and base64url `x` / `y` coordinates.
 * Private JWKs (`"d"` present) are never produced or accepted here —
 * same public-key-distribution-only policy as {@link Ed25519PublicJwk}.
 */
export interface P256PublicJwk {
  kty: "EC";
  crv: "P-256";
  /** Base64url-encoded 32-byte x coordinate. */
  x: string;
  /** Base64url-encoded 32-byte y coordinate. */
  y: string;
  /**
   * Present only when the exporter ran with `includeUsage: true`:
   * the JWK's declared purpose, `"sig"` (RFC 7517 §4.2).
   */
  use?: "sig";
  /**
   * Present only when the exporter ran with `includeUsage: true`:
   * the permitted operations, `["verify"]` (RFC 7517 §4.3).
   */
  key_ops?: ["verify"];
}

/**
 * Export a NIST P-256 public key as a plain-object JWK (RFC 7518 §6.2),
 * ready to `JSON.stringify` and ship to a verifier. Uses node:crypto's
 * native JWK support — no third-party dependencies.
 *
 * Throws a caller-configuration `Error` for anything that is not a P-256
 * public KeyObject (private keys, symmetric secrets, other curves or
 * algorithms); this helper is the public-key-distribution case only.
 * A `null` / `undefined` key is refused with the same named `Error`
 * shape (naming the received value) instead of a bare `TypeError`
 * from reading `key.asymmetricKeyDetails` — the import side
 * ({@link importPublicKeyJwkP256}) already rejects a `null` JWK this way,
 * and the export side now matches it.
 *
 * Pass `{ includeUsage: true }` to annotate the JWK with
 * `use: "sig"` + `key_ops: ["verify"]` (see
 * {@link ExportPublicKeyJwkOptions}); by default the bare shape
 * is emitted, unchanged.
 */
export function exportPublicKeyJwkP256(
  key: KeyObject,
  opts: ExportPublicKeyJwkOptions = {},
): P256PublicJwk {
  if (key === null || key === undefined)
    throw new Error(
      `exportPublicKeyJwkP256: expected a P-256 public KeyObject, got ` +
        `${key === null ? "null" : "undefined"}`,
    );
  const namedCurve = key.asymmetricKeyDetails?.namedCurve;
  if (
    key.type !== "public" ||
    key.asymmetricKeyType !== "ec" ||
    namedCurve !== "prime256v1"
  )
    throw new Error(
      `exportPublicKeyJwkP256: expected a P-256 public KeyObject, got ` +
        `type=${String(key.type)} ` +
        `asymmetricKeyType=${String(key.asymmetricKeyType)} ` +
        `namedCurve=${String(namedCurve)} ` +
        `(JWK support here is P-256 public keys only — the public-key-distribution case)`,
    );
  const raw = key.export({ format: "jwk" }) as unknown as Record<
    string,
    unknown
  >;
  // Node emits exactly { kty: "EC", crv: "P-256", x: "<base64url>", y: "<base64url>" }.
  if (
    raw["kty"] !== "EC" ||
    raw["crv"] !== "P-256" ||
    typeof raw["x"] !== "string" ||
    typeof raw["y"] !== "string"
  )
    throw new Error(
      "exportPublicKeyJwkP256: node:crypto returned an unexpected JWK shape " +
        `for a P-256 public key: ${JSON.stringify(Object.keys(raw))}`,
    );
  const jwk: P256PublicJwk = {
    kty: "EC",
    crv: "P-256",
    x: fixedWidthBase64url(raw["x"], 32, "exportPublicKeyJwkP256", "x"),
    y: fixedWidthBase64url(raw["y"], 32, "exportPublicKeyJwkP256", "y"),
  };
  if (includeUsageFrom(opts, "exportPublicKeyJwkP256")) {
    jwk.use = "sig";
    jwk.key_ops = ["verify"];
  }
  return jwk;
}

/**
 * Private-key JWK view of a NIST P-256 key, exactly as produced by
 * {@link exportPrivateKeyJwkP256} and accepted by
 * {@link importPrivateKeyJwk}. RFC 7518 §6.2: the private half adds
 * the base64url `d` (32-byte scalar) to the public shape.
 *
 * Secret material, same policy as {@link Ed25519PrivateJwk}: trusted
 * key migration / backup only — never log it, never publish it (see
 * {@link buildJwksDocument}, which still refuses private keys).
 */
export interface P256PrivateJwk {
  kty: "EC";
  crv: "P-256";
  /** Base64url-encoded 32-byte x coordinate. */
  x: string;
  /** Base64url-encoded 32-byte y coordinate. */
  y: string;
  /** Base64url-encoded 32-byte private scalar. */
  d: string;
}

/**
 * Export a NIST P-256 private key as a plain-object JWK (RFC 7518
 * §6.2) — the private counterpart of {@link exportPublicKeyJwkP256},
 * closing the generate → export → wire round-trip →
 * {@link importPrivateKeyJwk} → sign key-management loop without a
 * PEM detour. Uses node:crypto's native JWK support — no third-party
 * dependencies.
 *
 * The returned shape is exactly what {@link importPrivateKeyJwk}
 * accepts (`{ kty: "EC", crv: "P-256", x, y, d }`, no extra members),
 * so an exported JWK survives a `JSON.stringify` / `JSON.parse`
 * round-trip and re-imports to the same key.
 *
 * Throws a caller-configuration `Error` for anything that is not a
 * P-256 private KeyObject (a public key, a symmetric secret, another
 * curve or algorithm — a P-384 key is refused here, never silently
 * re-interpreted). Private JWKs are secret material by design: only
 * export over a channel already trusted for the private key itself,
 * never log the result, and never hand it to
 * {@link buildJwksDocument}.
 */
export function exportPrivateKeyJwkP256(key: KeyObject): P256PrivateJwk {
  const namedCurve = key.asymmetricKeyDetails?.namedCurve;
  if (
    key.type !== "private" ||
    key.asymmetricKeyType !== "ec" ||
    namedCurve !== "prime256v1"
  )
    throw new Error(
      `exportPrivateKeyJwkP256: expected a P-256 private KeyObject, got ` +
        `type=${String(key.type)} ` +
        `asymmetricKeyType=${String(key.asymmetricKeyType)} ` +
        `namedCurve=${String(namedCurve)} ` +
        `(this helper exports P-256 private keys only — a public key, a symmetric secret, or another curve is a caller error)`,
    );
  const raw = key.export({ format: "jwk" }) as unknown as Record<
    string,
    unknown
  >;
  // Node emits exactly { kty: "EC", crv: "P-256", x: "<base64url>", y: "<base64url>", d: "<base64url>" }.
  if (
    raw["kty"] !== "EC" ||
    raw["crv"] !== "P-256" ||
    typeof raw["x"] !== "string" ||
    typeof raw["y"] !== "string" ||
    typeof raw["d"] !== "string"
  )
    throw new Error(
      "exportPrivateKeyJwkP256: node:crypto returned an unexpected JWK shape " +
        `for a P-256 private key: ${JSON.stringify(Object.keys(raw))}`,
    );
  return {
    kty: "EC",
    crv: "P-256",
    x: fixedWidthBase64url(raw["x"], 32, "exportPrivateKeyJwkP256", "x"),
    y: fixedWidthBase64url(raw["y"], 32, "exportPrivateKeyJwkP256", "y"),
    d: fixedWidthBase64url(raw["d"], 32, "exportPrivateKeyJwkP256", "d"),
  };
}

/**
 * Import a NIST P-256 public key from a JWK object (RFC 7518 §6.2), as
 * produced by {@link exportPublicKeyJwkP256} and typically received over
 * the wire as JSON.
 *
 * Strictly validates before touching node:crypto: the input must be a
 * plain object with `kty: "EC"`, `crv: "P-256"`, and non-empty string
 * `x` / `y`. Anything else throws a descriptive `Error` — never a
 * verification failure, since this is key setup, not signature checking.
 * JWKs carrying private material (`"d"`) are refused outright: this
 * helper is public-key distribution only, and silently accepting a
 * private JWK would encourage shipping secrets around.
 */
export function importPublicKeyJwkP256(jwk: unknown): KeyObject {
  const fail = (why: string): never => {
    throw new Error(`importPublicKeyJwkP256: invalid JWK: ${why}`);
  };
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk))
    fail(
      `expected a JWK object, got ${
        Array.isArray(jwk) ? "an array" : jwk === null ? "null" : typeof jwk
      }`,
    );
  const o = jwk as Record<string, unknown>;
  assertJwkVerifyUse(o, fail, "verify");
  if ("d" in o)
    fail(
      'private key material ("d") is not accepted; this helper imports ' +
        "public keys only (keep private keys in PEM on the signer side)",
    );
  if (!("kty" in o)) fail(`missing "kty" parameter`);
  if (o["kty"] !== "EC")
    fail(`expected kty "EC", got ${JSON.stringify(o["kty"])}`);
  if (!("crv" in o)) fail(`missing "crv" parameter`);
  if (o["crv"] !== "P-256")
    fail(`expected crv "P-256", got ${JSON.stringify(o["crv"])}`);
  const x = o["x"];
  if (typeof x !== "string" || x.length === 0)
    throw new Error(
      `importPublicKeyJwkP256: invalid JWK: missing or empty "x" (the base64url x-coordinate)`,
    );
  const y = o["y"];
  if (typeof y !== "string" || y.length === 0)
    throw new Error(
      `importPublicKeyJwkP256: invalid JWK: missing or empty "y" (the base64url y-coordinate)`,
    );
  assertJwkFixedWidth(x, 32, "x", "P-256", fail);
  assertJwkFixedWidth(y, 32, "y", "P-256", fail);
  try {
    return createPublicKey({
      key: { kty: "EC", crv: "P-256", x, y },
      format: "jwk",
    });
  } catch (err) {
    throw new Error(
      `importPublicKeyJwkP256: node:crypto rejected the JWK: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
}

/**
 * Public-key-only JWK view of a NIST P-384 key, exactly as produced by
 * {@link exportPublicKeyJwkP384}. RFC 7518 §6.2: EC public keys carry
 * `kty: "EC"`, `crv: "P-384"`, and base64url `x` / `y` coordinates.
 * Private JWKs (`"d"` present) are never produced or accepted here —
 * same public-key-distribution-only policy as {@link P256PublicJwk}.
 */
export interface P384PublicJwk {
  kty: "EC";
  crv: "P-384";
  /** Base64url-encoded 48-byte x coordinate. */
  x: string;
  /** Base64url-encoded 48-byte y coordinate. */
  y: string;
  /**
   * Present only when the exporter ran with `includeUsage: true`:
   * the JWK's declared purpose, `"sig"` (RFC 7517 §4.2).
   */
  use?: "sig";
  /**
   * Present only when the exporter ran with `includeUsage: true`:
   * the permitted operations, `["verify"]` (RFC 7517 §4.3).
   */
  key_ops?: ["verify"];
}

/**
 * Export a NIST P-384 public key as a plain-object JWK (RFC 7518 §6.2),
 * ready to `JSON.stringify` and ship to a verifier. Uses node:crypto's
 * native JWK support — no third-party dependencies.
 *
 * Throws a caller-configuration `Error` for anything that is not a P-384
 * public KeyObject (private keys, symmetric secrets, other curves or
 * algorithms); this helper is the public-key-distribution case only.
 * A `null` / `undefined` key is refused with the same named `Error`
 * shape (naming the received value) instead of a bare `TypeError`
 * from reading `key.asymmetricKeyDetails` — the import side
 * ({@link importPublicKeyJwkP384}) already rejects a `null` JWK this way,
 * and the export side now matches it.
 *
 * Pass `{ includeUsage: true }` to annotate the JWK with
 * `use: "sig"` + `key_ops: ["verify"]` (see
 * {@link ExportPublicKeyJwkOptions}); by default the bare shape
 * is emitted, unchanged.
 */
export function exportPublicKeyJwkP384(
  key: KeyObject,
  opts: ExportPublicKeyJwkOptions = {},
): P384PublicJwk {
  if (key === null || key === undefined)
    throw new Error(
      `exportPublicKeyJwkP384: expected a P-384 public KeyObject, got ` +
        `${key === null ? "null" : "undefined"}`,
    );
  const namedCurve = key.asymmetricKeyDetails?.namedCurve;
  if (
    key.type !== "public" ||
    key.asymmetricKeyType !== "ec" ||
    namedCurve !== "secp384r1"
  )
    throw new Error(
      `exportPublicKeyJwkP384: expected a P-384 public KeyObject, got ` +
        `type=${String(key.type)} ` +
        `asymmetricKeyType=${String(key.asymmetricKeyType)} ` +
        `namedCurve=${String(namedCurve)} ` +
        `(JWK support here is P-384 public keys only — the public-key-distribution case)`,
    );
  const raw = key.export({ format: "jwk" }) as unknown as Record<
    string,
    unknown
  >;
  // Node emits exactly { kty: "EC", crv: "P-384", x: "<base64url>", y: "<base64url>" }.
  if (
    raw["kty"] !== "EC" ||
    raw["crv"] !== "P-384" ||
    typeof raw["x"] !== "string" ||
    typeof raw["y"] !== "string"
  )
    throw new Error(
      "exportPublicKeyJwkP384: node:crypto returned an unexpected JWK shape " +
        `for a P-384 public key: ${JSON.stringify(Object.keys(raw))}`,
    );
  const jwk: P384PublicJwk = {
    kty: "EC",
    crv: "P-384",
    x: fixedWidthBase64url(raw["x"], 48, "exportPublicKeyJwkP384", "x"),
    y: fixedWidthBase64url(raw["y"], 48, "exportPublicKeyJwkP384", "y"),
  };
  if (includeUsageFrom(opts, "exportPublicKeyJwkP384")) {
    jwk.use = "sig";
    jwk.key_ops = ["verify"];
  }
  return jwk;
}

/**
 * Private-key JWK view of a NIST P-384 key, exactly as produced by
 * {@link exportPrivateKeyJwkP384} and accepted by
 * {@link importPrivateKeyJwk}. RFC 7518 §6.2: the private half adds
 * the base64url `d` (48-byte scalar) to the public shape.
 *
 * Secret material, same policy as {@link Ed25519PrivateJwk}: trusted
 * key migration / backup only — never log it, never publish it (see
 * {@link buildJwksDocument}, which still refuses private keys).
 */
export interface P384PrivateJwk {
  kty: "EC";
  crv: "P-384";
  /** Base64url-encoded 48-byte x coordinate. */
  x: string;
  /** Base64url-encoded 48-byte y coordinate. */
  y: string;
  /** Base64url-encoded 48-byte private scalar. */
  d: string;
}

/**
 * Export a NIST P-384 private key as a plain-object JWK (RFC 7518
 * §6.2) — the private counterpart of {@link exportPublicKeyJwkP384},
 * closing the generate → export → wire round-trip →
 * {@link importPrivateKeyJwk} → sign key-management loop without a
 * PEM detour. Uses node:crypto's native JWK support — no third-party
 * dependencies.
 *
 * The returned shape is exactly what {@link importPrivateKeyJwk}
 * accepts (`{ kty: "EC", crv: "P-384", x, y, d }`, no extra members),
 * so an exported JWK survives a `JSON.stringify` / `JSON.parse`
 * round-trip and re-imports to the same key.
 *
 * Throws a caller-configuration `Error` for anything that is not a
 * P-384 private KeyObject (a public key, a symmetric secret, another
 * curve or algorithm — a P-256 key is refused here, never silently
 * re-interpreted). Private JWKs are secret material by design: only
 * export over a channel already trusted for the private key itself,
 * never log the result, and never hand it to
 * {@link buildJwksDocument}.
 */
export function exportPrivateKeyJwkP384(key: KeyObject): P384PrivateJwk {
  const namedCurve = key.asymmetricKeyDetails?.namedCurve;
  if (
    key.type !== "private" ||
    key.asymmetricKeyType !== "ec" ||
    namedCurve !== "secp384r1"
  )
    throw new Error(
      `exportPrivateKeyJwkP384: expected a P-384 private KeyObject, got ` +
        `type=${String(key.type)} ` +
        `asymmetricKeyType=${String(key.asymmetricKeyType)} ` +
        `namedCurve=${String(namedCurve)} ` +
        `(this helper exports P-384 private keys only — a public key, a symmetric secret, or another curve is a caller error)`,
    );
  const raw = key.export({ format: "jwk" }) as unknown as Record<
    string,
    unknown
  >;
  // Node emits exactly { kty: "EC", crv: "P-384", x: "<base64url>", y: "<base64url>", d: "<base64url>" }.
  if (
    raw["kty"] !== "EC" ||
    raw["crv"] !== "P-384" ||
    typeof raw["x"] !== "string" ||
    typeof raw["y"] !== "string" ||
    typeof raw["d"] !== "string"
  )
    throw new Error(
      "exportPrivateKeyJwkP384: node:crypto returned an unexpected JWK shape " +
        `for a P-384 private key: ${JSON.stringify(Object.keys(raw))}`,
    );
  return {
    kty: "EC",
    crv: "P-384",
    x: fixedWidthBase64url(raw["x"], 48, "exportPrivateKeyJwkP384", "x"),
    y: fixedWidthBase64url(raw["y"], 48, "exportPrivateKeyJwkP384", "y"),
    d: fixedWidthBase64url(raw["d"], 48, "exportPrivateKeyJwkP384", "d"),
  };
}

/**
 * Import a NIST P-384 public key from a JWK object (RFC 7518 §6.2), as
 * produced by {@link exportPublicKeyJwkP384} and typically received over
 * the wire as JSON.
 *
 * Strictly validates before touching node:crypto: the input must be a
 * plain object with `kty: "EC"`, `crv: "P-384"`, and non-empty string
 * `x` / `y`. Anything else throws a descriptive `Error` — never a
 * verification failure, since this is key setup, not signature checking.
 * JWKs carrying private material (`"d"`) are refused outright: this
 * helper is public-key distribution only, and silently accepting a
 * private JWK would encourage shipping secrets around. A P-256 JWK is
 * refused here too — the two curves' helpers are deliberately separate
 * so a key can never be silently re-interpreted on the wrong curve.
 */
export function importPublicKeyJwkP384(jwk: unknown): KeyObject {
  const fail = (why: string): never => {
    throw new Error(`importPublicKeyJwkP384: invalid JWK: ${why}`);
  };
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk))
    fail(
      `expected a JWK object, got ${
        Array.isArray(jwk) ? "an array" : jwk === null ? "null" : typeof jwk
      }`,
    );
  const o = jwk as Record<string, unknown>;
  assertJwkVerifyUse(o, fail, "verify");
  if ("d" in o)
    fail(
      'private key material ("d") is not accepted; this helper imports ' +
        "public keys only (keep private keys in PEM on the signer side)",
    );
  if (!("kty" in o)) fail(`missing "kty" parameter`);
  if (o["kty"] !== "EC")
    fail(`expected kty "EC", got ${JSON.stringify(o["kty"])}`);
  if (!("crv" in o)) fail(`missing "crv" parameter`);
  if (o["crv"] !== "P-384")
    fail(`expected crv "P-384", got ${JSON.stringify(o["crv"])}`);
  const x = o["x"];
  if (typeof x !== "string" || x.length === 0)
    throw new Error(
      `importPublicKeyJwkP384: invalid JWK: missing or empty "x" (the base64url x-coordinate)`,
    );
  const y = o["y"];
  if (typeof y !== "string" || y.length === 0)
    throw new Error(
      `importPublicKeyJwkP384: invalid JWK: missing or empty "y" (the base64url y-coordinate)`,
    );
  assertJwkFixedWidth(x, 48, "x", "P-384", fail);
  assertJwkFixedWidth(y, 48, "y", "P-384", fail);
  try {
    return createPublicKey({
      key: { kty: "EC", crv: "P-384", x, y },
      format: "jwk",
    });
  } catch (err) {
    throw new Error(
      `importPublicKeyJwkP384: node:crypto rejected the JWK: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
}

/**
 * Public-key-only JWK view of a NIST P-521 key, exactly as produced by
 * {@link exportPublicKeyJwkP521}. RFC 7518 §6.2: EC public keys carry
 * `kty: "EC"`, `crv: "P-521"`, and base64url `x` / `y` coordinates.
 * Private JWKs (`"d"` present) are never produced or accepted here —
 * same public-key-distribution-only policy as {@link P384PublicJwk}.
 */
export interface P521PublicJwk {
  kty: "EC";
  crv: "P-521";
  /** Base64url-encoded 66-byte x coordinate. */
  x: string;
  /** Base64url-encoded 66-byte y coordinate. */
  y: string;
  /**
   * Present only when the exporter ran with `includeUsage: true`:
   * the JWK's declared purpose, `"sig"` (RFC 7517 §4.2).
   */
  use?: "sig";
  /**
   * Present only when the exporter ran with `includeUsage: true`:
   * the permitted operations, `["verify"]` (RFC 7517 §4.3).
   */
  key_ops?: ["verify"];
}

/**
 * Export a NIST P-521 public key as a plain-object JWK (RFC 7518 §6.2),
 * ready to `JSON.stringify` and ship to a verifier. Uses node:crypto's
 * native JWK support — no third-party dependencies.
 *
 * Throws a caller-configuration `Error` for anything that is not a P-521
 * public KeyObject (private keys, symmetric secrets, other curves or
 * algorithms); this helper is the public-key-distribution case only.
 * A `null` / `undefined` key is refused with the same named `Error`
 * shape (naming the received value) instead of a bare `TypeError`
 * from reading `key.asymmetricKeyDetails` — the import side
 * ({@link importPublicKeyJwkP521}) already rejects a `null` JWK this way,
 * and the export side now matches it.
 *
 * Pass `{ includeUsage: true }` to annotate the JWK with
 * `use: "sig"` + `key_ops: ["verify"]` (see
 * {@link ExportPublicKeyJwkOptions}); by default the bare shape
 * is emitted, unchanged.
 */
export function exportPublicKeyJwkP521(
  key: KeyObject,
  opts: ExportPublicKeyJwkOptions = {},
): P521PublicJwk {
  if (key === null || key === undefined)
    throw new Error(
      `exportPublicKeyJwkP521: expected a P-521 public KeyObject, got ` +
        `${key === null ? "null" : "undefined"}`,
    );
  const namedCurve = key.asymmetricKeyDetails?.namedCurve;
  if (
    key.type !== "public" ||
    key.asymmetricKeyType !== "ec" ||
    namedCurve !== "secp521r1"
  )
    throw new Error(
      `exportPublicKeyJwkP521: expected a P-521 public KeyObject, got ` +
        `type=${String(key.type)} ` +
        `asymmetricKeyType=${String(key.asymmetricKeyType)} ` +
        `namedCurve=${String(namedCurve)} ` +
        `(JWK support here is P-521 public keys only — the public-key-distribution case)`,
    );
  const raw = key.export({ format: "jwk" }) as unknown as Record<
    string,
    unknown
  >;
  // Node emits exactly { kty: "EC", crv: "P-521", x: "<base64url>", y: "<base64url>" }.
  if (
    raw["kty"] !== "EC" ||
    raw["crv"] !== "P-521" ||
    typeof raw["x"] !== "string" ||
    typeof raw["y"] !== "string"
  )
    throw new Error(
      "exportPublicKeyJwkP521: node:crypto returned an unexpected JWK shape " +
        `for a P-521 public key: ${JSON.stringify(Object.keys(raw))}`,
    );
  const jwk: P521PublicJwk = {
    kty: "EC",
    crv: "P-521",
    x: fixedWidthBase64url(raw["x"], 66, "exportPublicKeyJwkP521", "x"),
    y: fixedWidthBase64url(raw["y"], 66, "exportPublicKeyJwkP521", "y"),
  };
  if (includeUsageFrom(opts, "exportPublicKeyJwkP521")) {
    jwk.use = "sig";
    jwk.key_ops = ["verify"];
  }
  return jwk;
}

/**
 * Private-key JWK view of a NIST P-521 key, exactly as produced by
 * {@link exportPrivateKeyJwkP521} and accepted by
 * {@link importPrivateKeyJwk}. RFC 7518 §6.2: the private half adds
 * the base64url `d` (66-byte scalar) to the public shape.
 *
 * Secret material, same policy as {@link Ed25519PrivateJwk}: trusted
 * key migration / backup only — never log it, never publish it (see
 * {@link buildJwksDocument}, which still refuses private keys).
 */
export interface P521PrivateJwk {
  kty: "EC";
  crv: "P-521";
  /** Base64url-encoded 66-byte x coordinate. */
  x: string;
  /** Base64url-encoded 66-byte y coordinate. */
  y: string;
  /** Base64url-encoded 66-byte private scalar. */
  d: string;
}

/**
 * Export a NIST P-521 private key as a plain-object JWK (RFC 7518
 * §6.2) — the private counterpart of {@link exportPublicKeyJwkP521},
 * closing the generate → export → wire round-trip →
 * {@link importPrivateKeyJwk} → sign key-management loop without a
 * PEM detour. Uses node:crypto's native JWK support — no third-party
 * dependencies.
 *
 * The returned shape is exactly what {@link importPrivateKeyJwk}
 * accepts (`{ kty: "EC", crv: "P-521", x, y, d }`, no extra members),
 * so an exported JWK survives a `JSON.stringify` / `JSON.parse`
 * round-trip and re-imports to the same key.
 *
 * Throws a caller-configuration `Error` for anything that is not a
 * P-521 private KeyObject (a public key, a symmetric secret, another
 * curve or algorithm — a P-384 key is refused here, never silently
 * re-interpreted). Private JWKs are secret material by design: only
 * export over a channel already trusted for the private key itself,
 * never log the result, and never hand it to
 * {@link buildJwksDocument}.
 */
export function exportPrivateKeyJwkP521(key: KeyObject): P521PrivateJwk {
  const namedCurve = key.asymmetricKeyDetails?.namedCurve;
  if (
    key.type !== "private" ||
    key.asymmetricKeyType !== "ec" ||
    namedCurve !== "secp521r1"
  )
    throw new Error(
      `exportPrivateKeyJwkP521: expected a P-521 private KeyObject, got ` +
        `type=${String(key.type)} ` +
        `asymmetricKeyType=${String(key.asymmetricKeyType)} ` +
        `namedCurve=${String(namedCurve)} ` +
        `(this helper exports P-521 private keys only — a public key, a symmetric secret, or another curve is a caller error)`,
    );
  const raw = key.export({ format: "jwk" }) as unknown as Record<
    string,
    unknown
  >;
  // Node emits exactly { kty: "EC", crv: "P-521", x: "<base64url>", y: "<base64url>", d: "<base64url>" }.
  if (
    raw["kty"] !== "EC" ||
    raw["crv"] !== "P-521" ||
    typeof raw["x"] !== "string" ||
    typeof raw["y"] !== "string" ||
    typeof raw["d"] !== "string"
  )
    throw new Error(
      "exportPrivateKeyJwkP521: node:crypto returned an unexpected JWK shape " +
        `for a P-521 private key: ${JSON.stringify(Object.keys(raw))}`,
    );
  return {
    kty: "EC",
    crv: "P-521",
    x: fixedWidthBase64url(raw["x"], 66, "exportPrivateKeyJwkP521", "x"),
    y: fixedWidthBase64url(raw["y"], 66, "exportPrivateKeyJwkP521", "y"),
    d: fixedWidthBase64url(raw["d"], 66, "exportPrivateKeyJwkP521", "d"),
  };
}

/**
 * Import a NIST P-521 public key from a JWK object (RFC 7518 §6.2), as
 * produced by {@link exportPublicKeyJwkP521} and typically received over
 * the wire as JSON.
 *
 * Strictly validates before touching node:crypto: the input must be a
 * plain object with `kty: "EC"`, `crv: "P-521"`, and non-empty string
 * `x` / `y`. Anything else throws a descriptive `Error` — never a
 * verification failure, since this is key setup, not signature checking.
 * JWKs carrying private material (`"d"`) are refused outright: this
 * helper is public-key distribution only, and silently accepting a
 * private JWK would encourage shipping secrets around. P-256 / P-384
 * JWKs are refused here too — the curves' helpers are deliberately
 * separate so a key can never be silently re-interpreted on the wrong
 * curve.
 */
export function importPublicKeyJwkP521(jwk: unknown): KeyObject {
  const fail = (why: string): never => {
    throw new Error(`importPublicKeyJwkP521: invalid JWK: ${why}`);
  };
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk))
    fail(
      `expected a JWK object, got ${
        Array.isArray(jwk) ? "an array" : jwk === null ? "null" : typeof jwk
      }`,
    );
  const o = jwk as Record<string, unknown>;
  assertJwkVerifyUse(o, fail, "verify");
  if ("d" in o)
    fail(
      'private key material ("d") is not accepted; this helper imports ' +
        "public keys only (keep private keys in PEM on the signer side)",
    );
  if (!("kty" in o)) fail(`missing "kty" parameter`);
  if (o["kty"] !== "EC")
    fail(`expected kty "EC", got ${JSON.stringify(o["kty"])}`);
  if (!("crv" in o)) fail(`missing "crv" parameter`);
  if (o["crv"] !== "P-521")
    fail(`expected crv "P-521", got ${JSON.stringify(o["crv"])}`);
  const x = o["x"];
  if (typeof x !== "string" || x.length === 0)
    throw new Error(
      `importPublicKeyJwkP521: invalid JWK: missing or empty "x" (the base64url x-coordinate)`,
    );
  const y = o["y"];
  if (typeof y !== "string" || y.length === 0)
    throw new Error(
      `importPublicKeyJwkP521: invalid JWK: missing or empty "y" (the base64url y-coordinate)`,
    );
  assertJwkFixedWidth(x, 66, "x", "P-521", fail);
  assertJwkFixedWidth(y, 66, "y", "P-521", fail);
  try {
    return createPublicKey({
      key: { kty: "EC", crv: "P-521", x, y },
      format: "jwk",
    });
  } catch (err) {
    throw new Error(
      `importPublicKeyJwkP521: node:crypto rejected the JWK: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
}

/**
 * Public-key-only JWK view of an RSA key, exactly as produced by
 * {@link exportPublicKeyJwkRsa}. RFC 7518 §6.3: RSA public keys carry
 * `kty: "RSA"` with base64url `n` (modulus) and `e` (public exponent).
 * Private JWKs (`"d"` present) are never produced or accepted here —
 * same public-key-distribution-only policy as {@link Ed25519PublicJwk}.
 *
 * Honest caveat: node:crypto's JWK importer is lenient about the RSA
 * modulus — a structurally-valid but cryptographically degenerate `n`
 * (e.g. all-zero) would be accepted by node itself. This helper
 * enforces the 2048-bit modulus floor at import (see
 * {@link importPublicKeyJwkRsa}), so a sub-floor key is refused here
 * instead of failing later at the crypto layer. What import still does
 * not check is modulus *primality*: a 2048-bit composite modulus would
 * be imported and would only fail when used to verify a real signature.
 */
export interface RsaPublicJwk {
  kty: "RSA";
  /** Base64url-encoded modulus. */
  n: string;
  /** Base64url-encoded public exponent (typically "AQAB" = 65537). */
  e: string;
  /**
   * Present only when the exporter ran with `includeUsage: true`:
   * the JWK's declared purpose, `"sig"` (RFC 7517 §4.2).
   */
  use?: "sig";
  /**
   * Present only when the exporter ran with `includeUsage: true`:
   * the permitted operations, `["verify"]` (RFC 7517 §4.3).
   */
  key_ops?: ["verify"];
}

/**
 * Export an RSA public key as a plain-object JWK (RFC 7518 §6.3), ready
 * to `JSON.stringify` and ship to a verifier — the RSA counterpart of
 * {@link exportPublicKeyJwk} / {@link exportPublicKeyJwkP256},
 * for gateway/verifier deployments that distribute keys as JSON. The
 * same exported JWK serves both RSA algorithms (`rsa-pss-sha512` and
 * `rsa-v1_5-sha256`): the JWK shape carries no `alg`, so the algorithm
 * distinction lives only in each signature's `alg` parameter.
 *
 * Throws a caller-configuration `Error` for anything that is not an RSA
 * public KeyObject (private keys, symmetric secrets, other algorithms);
 * this helper is the public-key-distribution case only.
 * A `null` / `undefined` key is refused with the same named `Error`
 * shape (naming the received value) instead of a bare `TypeError`
 * from reading `key.type` — the import side
 * ({@link importPublicKeyJwkRsa}) already rejects a `null` JWK this way,
 * and the export side now matches it.
 *
 * Pass `{ includeUsage: true }` to annotate the JWK with
 * `use: "sig"` + `key_ops: ["verify"]` (see
 * {@link ExportPublicKeyJwkOptions}); by default the bare shape
 * is emitted, unchanged.
 */
export function exportPublicKeyJwkRsa(
  key: KeyObject,
  opts: ExportPublicKeyJwkOptions = {},
): RsaPublicJwk {
  if (key === null || key === undefined)
    throw new Error(
      `exportPublicKeyJwkRsa: expected an RSA public KeyObject, got ` +
        `${key === null ? "null" : "undefined"}`,
    );
  if (key.type !== "public" || key.asymmetricKeyType !== "rsa")
    throw new Error(
      `exportPublicKeyJwkRsa: expected an RSA public KeyObject, got ` +
        `type=${String(key.type)} ` +
        `asymmetricKeyType=${String(key.asymmetricKeyType)} ` +
        `(JWK support here is RSA public keys only — the public-key-distribution case)`,
    );
  const raw = key.export({ format: "jwk" }) as unknown as Record<
    string,
    unknown
  >;
  // Node emits exactly { kty: "RSA", n: "<base64url>", e: "<base64url>" }.
  if (
    raw["kty"] !== "RSA" ||
    typeof raw["n"] !== "string" ||
    typeof raw["e"] !== "string"
  )
    throw new Error(
      "exportPublicKeyJwkRsa: node:crypto returned an unexpected JWK shape " +
        `for an RSA public key: ${JSON.stringify(Object.keys(raw))}`,
    );
  const jwk: RsaPublicJwk = { kty: "RSA", n: raw["n"], e: raw["e"] };
  if (includeUsageFrom(opts, "exportPublicKeyJwkRsa")) {
    jwk.use = "sig";
    jwk.key_ops = ["verify"];
  }
  return jwk;
}

/**
 * Private-key JWK view of an RSA key, exactly as produced by
 * {@link exportPrivateKeyJwkRsa} and accepted by
 * {@link importPrivateKeyJwk}. RFC 7518 §6.3: the private half adds
 * `d` plus the full CRT set (`p`, `q`, `dp`, `dq`, `qi`) to the
 * public shape — node:crypto refuses an RSA private JWK with only
 * `n`/`e`/`d`, so all five CRT members are always present here.
 *
 * Secret material, same policy as {@link Ed25519PrivateJwk}: trusted
 * key migration / backup only — never log it, never publish it (see
 * {@link buildJwksDocument}, which still refuses private keys).
 */
export interface RsaPrivateJwk {
  kty: "RSA";
  /** Base64url-encoded modulus. */
  n: string;
  /** Base64url-encoded public exponent (typically "AQAB" = 65537). */
  e: string;
  /** Base64url-encoded private exponent. */
  d: string;
  /** Base64url-encoded first prime factor. */
  p: string;
  /** Base64url-encoded second prime factor. */
  q: string;
  /** Base64url-encoded first CRT exponent (`d mod (p-1)`). */
  dp: string;
  /** Base64url-encoded second CRT exponent (`d mod (q-1)`). */
  dq: string;
  /** Base64url-encoded first CRT coefficient (`q^-1 mod p`). */
  qi: string;
}

/**
 * Export an RSA private key as a plain-object JWK (RFC 7518 §6.3) —
 * the private counterpart of {@link exportPublicKeyJwkRsa}, closing
 * the generate → export → wire round-trip →
 * {@link importPrivateKeyJwk} → sign key-management loop without a
 * PEM detour. Uses node:crypto's native JWK support — no third-party
 * dependencies. The same exported JWK serves both RSA algorithms
 * (`rsa-pss-sha512` and `rsa-v1_5-sha256`): the JWK shape carries no
 * `alg`, so the algorithm distinction lives only in each signature's
 * `alg` parameter.
 *
 * The returned shape is exactly what {@link importPrivateKeyJwk}
 * accepts (`{ kty: "RSA", n, e, d, p, q, dp, dq, qi }`, no extra
 * members), so an exported JWK survives a `JSON.stringify` /
 * `JSON.parse` round-trip and re-imports to the same key.
 *
 * Throws a caller-configuration `Error` for anything that is not an
 * RSA private KeyObject (a public key, a symmetric secret, another
 * algorithm), and for an RSA key below the 2048-bit modulus floor
 * ({@link MIN_RSA_MODULUS_BITS}, via {@link assertRsaModulusLength})
 * — a weak key fails loudly at export, never at first sign. Private
 * JWKs are secret material by design: only export over a channel
 * already trusted for the private key itself, never log the result,
 * and never hand it to {@link buildJwksDocument}.
 */
export function exportPrivateKeyJwkRsa(key: KeyObject): RsaPrivateJwk {
  if (key.type !== "private" || key.asymmetricKeyType !== "rsa")
    throw new Error(
      `exportPrivateKeyJwkRsa: expected an RSA private KeyObject, got ` +
        `type=${String(key.type)} ` +
        `asymmetricKeyType=${String(key.asymmetricKeyType)} ` +
        `(this helper exports RSA private keys only — a public key or a symmetric secret is a caller error)`,
    );
  // Same floor as the importers and the rsa-v1_5-sha256 sign path:
  // a sub-floor private key is refused at export, not parked in a
  // JWK that only fails when first used to sign.
  assertRsaModulusLength(key, "exportPrivateKeyJwkRsa");
  const raw = key.export({ format: "jwk" }) as unknown as Record<
    string,
    unknown
  >;
  // Node emits exactly { kty: "RSA", n, e, d, p, q, dp, dq, qi } (all base64url).
  const members = ["n", "e", "d", "p", "q", "dp", "dq", "qi"] as const;
  if (raw["kty"] !== "RSA" || members.some((m) => typeof raw[m] !== "string"))
    throw new Error(
      "exportPrivateKeyJwkRsa: node:crypto returned an unexpected JWK shape " +
        `for an RSA private key: ${JSON.stringify(Object.keys(raw))}`,
    );
  return {
    kty: "RSA",
    n: raw["n"] as string,
    e: raw["e"] as string,
    d: raw["d"] as string,
    p: raw["p"] as string,
    q: raw["q"] as string,
    dp: raw["dp"] as string,
    dq: raw["dq"] as string,
    qi: raw["qi"] as string,
  };
}

/**
 * Import an RSA public key from a JWK object (RFC 7518 §6.3), as produced
 * by {@link exportPublicKeyJwkRsa} and typically received over the wire
 * as JSON.
 *
 * Strictly validates before touching node:crypto: the input must be a
 * plain object with `kty: "RSA"` and non-empty string `n` / `e`.
 * Anything else throws a descriptive `Error` — never a verification
 * failure, since this is key setup, not signature checking. JWKs carrying
 * private material (`"d"` or other private RSA parameters) are refused
 * outright: this helper is public-key distribution only, and silently
 * accepting a private JWK would encourage shipping secrets around.
 * After node:crypto accepts the JWK, the 2048-bit modulus floor
 * ({@link MIN_RSA_MODULUS_BITS}, via {@link assertRsaModulusLength}) is
 * enforced, so a 1024-bit or degenerate (e.g. all-zero) modulus is
 * refused at import with an `invalid JWK:` error instead of being
 * parked in a JWKS snapshot until a verify happens to use it.
 */
export function importPublicKeyJwkRsa(jwk: unknown): KeyObject {
  const fail = (why: string): never => {
    throw new Error(`importPublicKeyJwkRsa: invalid JWK: ${why}`);
  };
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk))
    fail(
      `expected a JWK object, got ${
        Array.isArray(jwk) ? "an array" : jwk === null ? "null" : typeof jwk
      }`,
    );
  const o = jwk as Record<string, unknown>;
  assertJwkVerifyUse(o, fail, "verify");
  if ("d" in o)
    fail(
      'private key material ("d") is not accepted; this helper imports ' +
        "public keys only (keep private keys in PEM on the signer side)",
    );
  if (!("kty" in o)) fail(`missing "kty" parameter`);
  if (o["kty"] !== "RSA")
    fail(`expected kty "RSA", got ${JSON.stringify(o["kty"])}`);
  const n = o["n"];
  if (typeof n !== "string" || n.length === 0)
    throw new Error(
      `importPublicKeyJwkRsa: invalid JWK: missing or empty "n" (the base64url modulus)`,
    );
  const e = o["e"];
  if (typeof e !== "string" || e.length === 0)
    throw new Error(
      `importPublicKeyJwkRsa: invalid JWK: missing or empty "e" (the base64url public exponent)`,
    );
  // A degenerate exponent: node:crypto's JWK import accepts an
  // exponent that decodes to zero bytes (`"A"`) or to all-zero
  // bytes (`"AA"`), but its JWK export then emits `"e": ""` for
  // that key — and this importer rejects an empty `"e"`. A refresh
  // that installed such a key would therefore produce a snapshot
  // its own restore path refuses, so the exponent is rejected
  // here, fail-closed, before the key is created. Only the
  // round-trip-breaking forms are refused: `"AQ"` (exponent 1)
  // re-exports as `"AQ"` and still imports, so it stays accepted.
  const eBytes = Buffer.from(e, "base64url");
  if (eBytes.length === 0 || eBytes.every((b) => b === 0))
    fail(
      `"e" must decode to a non-zero public exponent (got ${JSON.stringify(e)})`,
    );
  let key: KeyObject;
  try {
    key = createPublicKey({
      key: { kty: "RSA", n, e },
      format: "jwk",
    });
  } catch (err) {
    throw new Error(
      `importPublicKeyJwkRsa: node:crypto rejected the JWK: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
  // The 2048-bit floor is enforced here, at import — a JWKS endpoint
  // publishing a 1024-bit (or degenerate, e.g. all-zero) RSA key must
  // fail loudly at refresh time, never be imported and parked in the
  // snapshot until a verify happens to use it. The guard's message
  // already carries this function's name as its caller context, so
  // strip that prefix before wrapping it in the usual `invalid JWK:`
  // style to avoid repeating the name.
  try {
    assertRsaModulusLength(key, "importPublicKeyJwkRsa");
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(
      `importPublicKeyJwkRsa: invalid JWK: ${detail.replace(/^importPublicKeyJwkRsa: /, "")}`,
    );
  }
  return key;
}

/**
 * Symmetric-key JWK view of an HMAC shared secret, exactly as produced
 * by {@link exportSymmetricKeyJwk}. RFC 7518 §6.4: symmetric keys
 * carry `kty: "oct"` and a base64url `k` holding the raw secret bytes.
 *
 * Unlike the public-key JWK shapes above, this one *is* secret
 * material: whoever holds the JWK can sign as the key's owner, so it
 * must only ever travel over a channel the signer already trusts for
 * the secret itself (an HTTPS JWKS endpoint the verifier trusts, a
 * signed snapshot envelope — never a public directory). `kid` and
 * `alg` are optional metadata: `kid` selects the key in a JWKS
 * document, `alg` pins the HMAC use (`"HS256"` / `"HS512"`).
 */
export interface HmacJwk {
  kty: "oct";
  /** Base64url-encoded shared secret bytes (no padding). */
  k: string;
  kid?: string;
  alg?: "HS256" | "HS512";
  /**
   * Present only when the exporter ran with `includeUsage: true`:
   * the JWK's declared purpose, `"sig"` (RFC 7517 §4.2).
   */
  use?: "sig";
  /**
   * Present only when the exporter ran with `includeUsage: true`:
   * the permitted operations, `["verify"]` (RFC 7517 §4.3).
   */
  key_ops?: ["verify"];
}

/** Options for {@link exportSymmetricKeyJwk}. */
export interface ExportSymmetricKeyJwkOptions {
  /**
   * The HMAC use the exported key is intended for, in JWA naming.
   * Sets the secret-length floor enforced at export
   * (`"HS256"` → ≥ 32 bytes, `"HS512"` → ≥ 64 bytes, via
   * {@link assertHmacSecretLength}) and is recorded as the JWK's
   * `alg` member so an importer (and `JwksKeyStore.refresh()`) can
   * enforce the same floor. Defaults to `"HS256"` when omitted, and
   * the `alg` member is then omitted from the JWK as well.
   */
  alg?: "HS256" | "HS512";
  /**
   * Key id to record as the JWK's `kid` member, so the key can be
   * selected by `keyid` in a JWKS document. Must be a non-empty
   * string when given.
   */
  kid?: string;
  /**
   * When true, annotate the exported JWK with its signing purpose:
   * `use: "sig"` and `key_ops: ["verify"]` (RFC 7517 §4.2/§4.3) —
   * the same declaration `importSymmetricKeyJwk` (#1560) and
   * `JwksKeyStore.refresh()` (#940) accept for a verification key.
   * Defaults to false: the bare shape is unchanged.
   */
  includeUsage?: boolean;
}

/**
 * Export an HMAC shared secret as a plain-object JWK (RFC 7518 §6.4),
 * ready to `JSON.stringify` and ship to a verifier — the symmetric
 * counterpart of {@link exportPublicKeyJwk} / {@link exportPublicKeyJwkRsa},
 * for gateway/webhook deployments that distribute HMAC keys as JSON
 * (a JWKS `oct` entry) instead of PEM.
 *
 * The secret-length floor is enforced per declared use, reusing
 * {@link assertHmacSecretLength}: ≥ 32 bytes for `"HS256"` (the
 * default), ≥ 64 bytes for `"HS512"` (RFC 2104 §3: the key SHOULD be
 * at least as long as the hash output). Uses node:crypto's native
 * JWK support — no third-party dependencies.
 *
 * Throws a caller-configuration `Error` for anything that is not a
 * secret KeyObject (public/private asymmetric keys) or for a secret
 * below the floor for its declared use. This helper exports secret
 * material by design — unlike the public-key exporters — so callers
 * must treat the returned object like the secret itself: only ship
 * it to verifiers over a trusted channel (see {@link HmacJwk}).
 *
 * A `null` / `undefined` key is refused with the same named `Error`
 * shape (naming the received value) instead of a bare `TypeError`
 * from reading `key.type` — the import side
 * ({@link importSymmetricKeyJwk}) already rejects a `null` JWK this
 * way, and the export side now matches it. The null guard runs first,
 * before the `alg` / `kid` checks below. Pass `{ includeUsage: true }`
 * to annotate the JWK with `use: "sig"` + `key_ops: ["verify"]`
 * (RFC 7517 §4.2/§4.3); by default the bare shape is emitted.
 */
export function exportSymmetricKeyJwk(
  key: KeyObject,
  opts: ExportSymmetricKeyJwkOptions = {},
): HmacJwk {
  if (key === null || key === undefined)
    throw new Error(
      `exportSymmetricKeyJwk: expected a secret (symmetric) KeyObject, got ` +
        `${key === null ? "null" : "undefined"}`,
    );
  const { alg, kid, includeUsage } = opts;
  if (includeUsage !== undefined && typeof includeUsage !== "boolean")
    throw new Error(
      `exportSymmetricKeyJwk: \`includeUsage\` must be a boolean, got ${JSON.stringify(includeUsage)}`,
    );
  if (alg !== undefined && alg !== "HS256" && alg !== "HS512")
    throw new Error(
      `exportSymmetricKeyJwk: \`alg\` must be "HS256" or "HS512", got ${JSON.stringify(alg)}`,
    );
  if (kid !== undefined && (typeof kid !== "string" || kid.length === 0))
    throw new Error(
      `exportSymmetricKeyJwk: \`kid\` must be a non-empty string, got ${JSON.stringify(kid)}`,
    );
  if (key.type !== "secret")
    throw new Error(
      `exportSymmetricKeyJwk: expected a secret (symmetric) KeyObject, got ` +
        `type=${String(key.type)} ` +
        `asymmetricKeyType=${String(key.asymmetricKeyType)} ` +
        `(JWK support here is HMAC shared secrets only — public keys use exportPublicKeyJwk*)`,
    );
  assertHmacSecretLength(key, alg === "HS512" ? "hmac-sha512" : "hmac-sha256");
  const raw = key.export({ format: "jwk" }) as unknown as Record<
    string,
    unknown
  >;
  // Node emits exactly { kty: "oct", k: "<base64url>" }.
  if (raw["kty"] !== "oct" || typeof raw["k"] !== "string")
    throw new Error(
      "exportSymmetricKeyJwk: node:crypto returned an unexpected JWK shape " +
        `for a secret key: ${JSON.stringify(Object.keys(raw))}`,
    );
  const jwk: HmacJwk = { kty: "oct", k: raw["k"] };
  if (kid !== undefined) jwk.kid = kid;
  if (alg !== undefined) jwk.alg = alg;
  if (includeUsage === true) {
    jwk.use = "sig";
    jwk.key_ops = ["verify"];
  }
  return jwk;
}

/**
 * Import an HMAC shared secret from a JWK object (RFC 7518 §6.4), as
 * produced by {@link exportSymmetricKeyJwk} and typically received
 * over the wire as JSON (a JWKS `oct` entry).
 *
 * Strictly validates before touching node:crypto: the input must be a
 * plain object with `kty: "oct"` and a non-empty base64url `k`. The
 * decoded secret must satisfy the floor for its declared use, reusing
 * {@link assertHmacSecretLength}: a JWK declaring `alg: "HS512"` needs
 * ≥ 64 bytes, anything else (including no `alg`) needs ≥ 32 bytes.
 * An `alg` value other than `"HS256"` / `"HS512"` is refused, and a
 * non-canonical `k` (characters outside the base64url alphabet,
 * padding, or a length that does not re-encode identically) is
 * refused too — a truncated or mistyped secret must fail here, at
 * setup, never silently become a different key.
 *
 * Anything malformed throws a descriptive `Error` — never a
 * verification failure, since this is key setup, not signature
 * checking. A JWK carrying a `"d"` member is refused outright: `oct`
 * keys have no `"d"`, so its presence means the wrong JWK shape was
 * passed in.
 */
export function importSymmetricKeyJwk(jwk: unknown): KeyObject {
  const fail = (why: string): never => {
    throw new Error(`importSymmetricKeyJwk: invalid JWK: ${why}`);
  };
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk))
    fail(
      `expected a JWK object, got ${
        Array.isArray(jwk) ? "an array" : jwk === null ? "null" : typeof jwk
      }`,
    );
  const o = jwk as Record<string, unknown>;
  assertJwkVerifyUse(o, fail, "verify");
  if ("d" in o)
    fail(
      'unexpected "d" member: oct JWKs carry the secret in "k" only ' +
        "(a JWK with \"d\" is an asymmetric private key, not an HMAC secret)",
    );
  if (!("kty" in o)) fail(`missing "kty" parameter`);
  if (o["kty"] !== "oct")
    fail(`expected kty "oct", got ${JSON.stringify(o["kty"])}`);
  const k = o["k"];
  if (typeof k !== "string" || k.length === 0)
    throw new Error(
      `importSymmetricKeyJwk: invalid JWK: missing or empty "k" (the base64url shared secret)`,
    );
  if (!/^[A-Za-z0-9_-]+$/.test(k))
    fail(
      `"k" must be unpadded base64url (characters A-Z a-z 0-9 - _ only, no "=" padding)`,
    );
  const bytes = Buffer.from(k, "base64url");
  if (bytes.toString("base64url") !== k)
    fail(`"k" is not canonical base64url (decodes to ${bytes.length} bytes but does not re-encode identically)`);
  const alg = o["alg"];
  let signAlg: "hmac-sha256" | "hmac-sha512" = "hmac-sha256";
  if (alg !== undefined) {
    if (alg === "HS256") signAlg = "hmac-sha256";
    else if (alg === "HS512") signAlg = "hmac-sha512";
    else
      fail(
        `unsupported "alg" ${JSON.stringify(alg)} for an oct key (supported: "HS256", "HS512")`,
      );
  }
  const key = createSecretKey(bytes);
  // The floor is the same one the sign/verify paths enforce, so a key
  // imported here can never be weaker than a key the library would
  // accept from `secretKey`. The guard's message already carries its
  // own function name, so strip that prefix before wrapping it in
  // the usual `invalid JWK:` style (same pattern as the RSA importer).
  try {
    assertHmacSecretLength(key, signAlg);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(
      `importSymmetricKeyJwk: invalid JWK: ${detail.replace(/^assertHmacSecretLength: /, "")}`,
    );
  }
  return key;
}

/**
 * One entry of a JWKS document to publish: a public key and the `kid`
 * verifiers will resolve it under. The `kid` is the same identifier
 * the signer puts in `signRequest`'s `keyId` and the verifier's
 * `JwksKeyStore` resolves by — publish and consume must agree on it.
 */
export interface JwksDocumentEntry {
  /** A public `KeyObject` (the `.publicKey` half of a generated pair). */
  key: KeyObject;
  /** Non-empty, document-unique key id, e.g. `"ed-key-1"`. */
  kid: string;
}

/**
 * One key inside a published JWKS document: one of the five public
 * JWK shapes this library exports, tagged with its `kid` and its
 * JWA `alg` (see {@link buildJwksDocument} for the per-family
 * values). Exactly the shape {@link JwksKeyStore} consumes on the
 * verify side, so a document built here round-trips through a store
 * unchanged.
 */
export type JwksDocumentKey =
  | (Ed25519PublicJwk & { kid: string; alg: "EdDSA" })
  | (P256PublicJwk & { kid: string; alg: "ES256" })
  | (P384PublicJwk & { kid: string; alg: "ES384" })
  | (P521PublicJwk & { kid: string; alg: "ES512" })
  | (RsaPublicJwk & { kid: string; alg: "PS512" });

/**
 * A JWKS document (RFC 7517 §5) as served from
 * `/.well-known/jwks.json`: the `{ keys: [...] }` object a signer
 * publishes so verifiers can fetch its public keys by `kid`.
 */
export interface JwksDocument {
  keys: JwksDocumentKey[];
}

/**
 * Options for {@link buildJwksDocument}.
 */
export interface BuildJwksDocumentOptions {
  /**
   * When true, annotate every entry with its signing purpose:
   * `use: "sig"` and `key_ops: ["verify"]` (RFC 7517 §4.2/§4.3),
   * passed through to the per-key exporters (see
   * {@link ExportPublicKeyJwkOptions}) — so a strict consumer that
   * filters published keys on `use` no longer drops a key this
   * library published as "purpose unknown". Defaults to false: the
   * bare document shape is unchanged.
   */
  includeUsage?: boolean;
}

/**
 * Build the JWKS document a signer publishes at
 * `/.well-known/jwks.json` — the publishing half of
 * {@link JwksKeyStore}'s consuming half. Each entry's public key is
 * exported with the matching `exportPublicKeyJwk*` helper (ed25519 →
 * OKP/Ed25519, P-256/P-384/P-521 → EC/`crv`, RSA → `n`/`e`) and
 * tagged with its `kid`, so callers never hand-assemble `{ keys:
 * [...] }` and mistype a `kty`/`crv` or forget a `kid` — mistakes
 * that otherwise surface only later, on the verifier, as
 * `KEY_RESOLUTION_FAILED`.
 *
 * Every entry also carries its JWK `alg` member (RFC 7517 §4.4, in
 * JWA naming — the same vocabulary `JwksKeyStore.refresh()` checks
 * a declared `alg` against, so a document built here passes its
 * own verify side's check): ed25519 → `EdDSA`, P-256 → `ES256`,
 * P-384 → `ES384`, P-521 → `ES512`, RSA → `PS512`. RSA is the one
 * family with two library algorithms, so the document labels the
 * key `PS512` because `rsa-pss-sha512` is the library's RSA
 * default (see {@link inferAlgFromKeyShape}); the label does not
 * fence the key to PSS — a verifier still accepts
 * `rsa-v1_5-sha256` (`RS256`) under the same key, because the
 * verify side keys off the signature-input `alg` and `refresh()`
 * accepts either RSA value. Before this change the entries carried
 * no `alg` at all, so a verifier that required the field — or a
 * reader auditing the published document by eye — had no algorithm
 * signal to check. The bare `exportPublicKeyJwk*` helpers still
 * emit no `alg` (they are also the snapshot-export shape, which
 * stays `alg`-free); only the published document gains it.
 *
 * Pass `{ includeUsage: true }` and every entry additionally carries
 * `use: "sig"` + `key_ops: ["verify"]` (RFC 7517 §4.2/§4.3), via the
 * exporters' `includeUsage` option — the declaration a strict
 * consumer filters on, and the one this library's own importers and
 * `JwksKeyStore.refresh()` accept for a verification key. By default
 * the document carries neither field, so existing consumers that pin
 * the bare entry shape are unaffected.
 *
 * Fail-fast, at build time: `kid` must be a non-empty string and
 * unique across the document (a duplicate would make the published
 * document ambiguous — `JwksKeyStore` lets the later entry win, so
 * the publisher must not ship one); a symmetric secret key is
 * refused outright — a JWKS publishes public keys only, and an
 * `oct` entry would hand the shared secret to every verifier; a
 * private key is refused too (pass the public half). Any key shape
 * outside the five exported families throws a configuration error.
 * The returned document never carries private material: the
 * exporters emit public JWKs only, so no entry has a `"d"` member.
 * Key order is preserved as given, but verifiers resolve by `kid`,
 * so order is irrelevant to verification — a JSON round-trip (or a
 * reordered document) still verifies.
 *
 * Serve the result with `JSON.stringify(doc)` from your
 * `/.well-known/jwks.json` route, over HTTPS (see SECURITY.md);
 * rotation is a new document with the new `kid` added (and the
 * retired `kid` removed once verifiers have re-fetched).
 *
 * @example
 * ```ts
 * import { buildJwksDocument, generateEd25519KeyPair } from "./dist/src/index.js";
 * const { publicKey } = generateEd25519KeyPair();
 * const doc = buildJwksDocument([{ key: publicKey, kid: "ed-key-1" }]);
 * // GET /.well-known/jwks.json -> JSON.stringify(doc)
 * ```
 */
export function buildJwksDocument(
  entries: readonly JwksDocumentEntry[],
  opts: BuildJwksDocumentOptions = {},
): JwksDocument {
  const includeUsage = includeUsageFrom(opts, "buildJwksDocument");
  if (!Array.isArray(entries))
    throw new Error(
      `buildJwksDocument: \`entries\` must be an array, got ${
        entries === null ? "null" : typeof entries
      }`,
    );
  const seenKids = new Set<string>();
  const keys: JwksDocumentKey[] = entries.map((entry, i) => {
    const where = `entries[${i}]`;
    if (typeof entry !== "object" || entry === null || Array.isArray(entry))
      throw new Error(
        `buildJwksDocument: ${where} must be an object with \`key\` and \`kid\`, got ${
          Array.isArray(entry)
            ? "an array"
            : entry === null
              ? "null"
              : typeof entry
        }`,
      );
    const { key, kid } = entry as JwksDocumentEntry;
    if (typeof kid !== "string" || kid.length === 0)
      throw new Error(
        `buildJwksDocument: ${where}.kid must be a non-empty string, got ${JSON.stringify(kid)}`,
      );
    if (seenKids.has(kid))
      throw new Error(
        `buildJwksDocument: duplicate kid ${JSON.stringify(kid)} at ${where} ` +
          `(kids must be unique across the document — a verifier resolves by kid alone)`,
      );
    seenKids.add(kid);
    if (typeof key !== "object" || key === null)
      throw new Error(
        `buildJwksDocument: ${where}.key must be a public KeyObject, got ${
          key === null ? "null" : typeof key
        }`,
      );
    const k = key as KeyObject;
    if (k.type === "secret")
      throw new Error(
        `buildJwksDocument: ${where} (kid ${JSON.stringify(kid)}) is a symmetric secret key — ` +
          `a JWKS publishes public keys only; publishing an "oct" entry would hand the shared secret to every verifier`,
      );
    if (k.type === "private")
      throw new Error(
        `buildJwksDocument: ${where} (kid ${JSON.stringify(kid)}) is a private key — ` +
          `pass the public KeyObject (e.g. keyPair.publicKey); a JWKS never carries private material`,
      );
    if (k.type !== "public")
      throw new Error(
        `buildJwksDocument: ${where} (kid ${JSON.stringify(kid)}) has unsupported key type ${JSON.stringify(k.type)}`,
      );
    const curve = k.asymmetricKeyDetails?.namedCurve;
    if (k.asymmetricKeyType === "ed25519")
      return { ...exportPublicKeyJwk(k, { includeUsage }), kid, alg: "EdDSA" };
    if (k.asymmetricKeyType === "ec" && curve === "prime256v1")
      return { ...exportPublicKeyJwkP256(k, { includeUsage }), kid, alg: "ES256" };
    if (k.asymmetricKeyType === "ec" && curve === "secp384r1")
      return { ...exportPublicKeyJwkP384(k, { includeUsage }), kid, alg: "ES384" };
    if (k.asymmetricKeyType === "ec" && curve === "secp521r1")
      return { ...exportPublicKeyJwkP521(k, { includeUsage }), kid, alg: "ES512" };
    if (k.asymmetricKeyType === "rsa")
      return { ...exportPublicKeyJwkRsa(k, { includeUsage }), kid, alg: "PS512" };
    throw new Error(
      `buildJwksDocument: ${where} (kid ${JSON.stringify(kid)}) is an unsupported key shape: ` +
        `${describeKey(k)} — only ed25519, P-256, P-384, P-521 and RSA public keys can be published`,
    );
  });
  return { keys };
}

/**
 * Import a private key from a JWK object (RFC 7517 / RFC 7518 /
 * RFC 8037) — the private counterpart of the `importPublicKeyJwk*`
 * helpers, for the case the key arrives as JSON instead of PEM: a
 * KMS export, a key-rotation payload, or a snapshot envelope a
 * signer hands to a fresh process. Four families are supported,
 * dispatching on `kty` (and `crv` for the curve families):
 *
 * - `OKP` / `Ed25519` — `d` + `x` (RFC 8037 §2), for `ed25519`;
 * - `EC` / `P-256` / `P-384` / `P-521` — `d` + `x` + `y`
 *   (RFC 7518 §6.2), for the three `ecdsa-p*-*` algorithms;
 * - `RSA` — `n` / `e` / `d` plus the full CRT set `p` / `q` /
 *   `dp` / `dq` / `qi` (RFC 7518 §6.3), for `rsa-pss-sha512` and
 *   `rsa-v1_5-sha256` (one RSA key serves both — the JWK carries
 *   no `alg`, as with {@link exportPublicKeyJwkRsa});
 * - `oct` — `k` (RFC 7518 §6.4), for `hmac-sha256` / `hmac-sha512`,
 *   built the same way {@link importSymmetricKeyJwk} builds it.
 *
 * Strictly validates before touching node:crypto, in the same
 * fail-fast style as the public importers: the input must be a
 * plain object carrying private material (`"d"` for the asymmetric
 * families, `"k"` for `oct`) — a public JWK passed here by mistake
 * is refused with a clear error instead of silently importing the
 * wrong half of the key. Anything malformed throws a descriptive
 * `Error` — never a verification failure, since this is key setup,
 * not signature checking.
 *
 * Key-use members are enforced, not ignored: `use`, when present,
 * must be `"sig"` (an `"enc"` key is refused — this library only
 * signs with private keys), and `key_ops`, when present, must be
 * an array containing `"sign"`. node:crypto itself ignores both
 * members, so without this check an encryption-only JWK would be
 * imported and only fail later, at first use.
 *
 * Two honest limits, documented where they bite. First, the RSA
 * shape must carry the complete CRT parameter set: node:crypto
 * refuses an RSA private JWK with only `n` / `e` / `d`, so this
 * helper refuses it too, with a named error, instead of node's
 * generic "Invalid JWK RSA key". KMS exports that omit the CRT
 * parameters must be completed (or converted to PEM) upstream.
 * Second, what import still does not check is modulus primality
 * for RSA (same caveat as {@link importPublicKeyJwkRsa}) — a
 * 2048-bit composite modulus is imported, and the 2048-bit floor
 * ({@link MIN_RSA_MODULUS_BITS}, via {@link assertRsaModulusLength})
 * is enforced, but primality is only proven when the key signs or
 * verifies a real signature.
 *
 * This helper imports secret material by design — unlike the
 * public-key importers — so callers must treat the input JWK like
 * the private key itself: only accept it over a channel already
 * trusted for the key (never a public directory), and never log
 * it. The returned `KeyObject` is a private (or, for `oct`, secret)
 * key; `exportPublicKeyJwk*` / `jwkThumbprint` stay the way to
 * derive the distributable public half.
 */
export function importPrivateKeyJwk(jwk: unknown): KeyObject {
  const fail = (why: string): never => {
    throw new Error(`importPrivateKeyJwk: invalid JWK: ${why}`);
  };
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk))
    fail(
      `expected a JWK object, got ${
        Array.isArray(jwk) ? "an array" : jwk === null ? "null" : typeof jwk
      }`,
    );
  const o = jwk as Record<string, unknown>;
  // Key-use policy, checked before the family dispatch so every
  // family gets the same refusal: this library signs with private
  // keys, so an encryption-only JWK is a configuration error here,
  // not a key this helper should ever hand back.
  if ("use" in o) {
    if (o["use"] !== "sig")
      fail(
        `unsupported "use" ${JSON.stringify(o["use"])} for a private signing key ` +
          `(only "sig" is accepted; an "enc" key cannot sign)`,
      );
  }
  if ("key_ops" in o) {
    const ops = o["key_ops"];
    if (!Array.isArray(ops) || ops.some((op) => typeof op !== "string"))
      fail(`"key_ops" must be an array of strings when present`);
    // `fail` above returns `never`, but TypeScript does not narrow
    // `ops` through a never-returning call, so the cast pins the
    // array-of-strings shape the guard just established.
    if (!(ops as string[]).includes("sign"))
      fail(
        `"key_ops" must include "sign" for a private signing key, got ${JSON.stringify(ops)}`,
      );
  }
  if (!("kty" in o)) fail(`missing "kty" parameter`);
  const kty = o["kty"];
  // The `oct` family is a secret, not an asymmetric private key, so
  // it goes through `createSecretKey` exactly the way
  // `importSymmetricKeyJwk` builds it (same canonical-`k` check,
  // same per-`alg` floor) — `createPrivateKey` rejects `oct` outright.
  if (kty === "oct") {
    if ("d" in o)
      fail(
        'unexpected "d" member: oct JWKs carry the secret in "k" only ' +
          "(a JWK with \"d\" is an asymmetric private key, not an HMAC secret)",
      );
    const k = o["k"];
    if (typeof k !== "string" || k.length === 0)
      throw new Error(
        `importPrivateKeyJwk: invalid JWK: missing or empty "k" (the base64url shared secret)`,
      );
    if (!/^[A-Za-z0-9_-]+$/.test(k))
      fail(
        `"k" must be unpadded base64url (characters A-Z a-z 0-9 - _ only, no "=" padding)`,
      );
    const bytes = Buffer.from(k, "base64url");
    if (bytes.toString("base64url") !== k)
      fail(`"k" is not canonical base64url (decodes to ${bytes.length} bytes but does not re-encode identically)`);
    const alg = o["alg"];
    let signAlg: "hmac-sha256" | "hmac-sha512" = "hmac-sha256";
    if (alg !== undefined) {
      if (alg === "HS256") signAlg = "hmac-sha256";
      else if (alg === "HS512") signAlg = "hmac-sha512";
      else
        fail(
          `unsupported "alg" ${JSON.stringify(alg)} for an oct key (supported: "HS256", "HS512")`,
        );
    }
    const key = createSecretKey(bytes);
    try {
      assertHmacSecretLength(key, signAlg);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(
        `importPrivateKeyJwk: invalid JWK: ${detail.replace(/^assertHmacSecretLength: /, "")}`,
      );
    }
    return key;
  }
  // Required member for this family: a non-empty string, else a
  // named refusal (a public JWK passed by mistake fails here, on
  // the missing "d", with the member named).
  const member = (name: string): string => {
    const value = o[name];
    if (typeof value !== "string" || value.length === 0)
      throw new Error(
        `importPrivateKeyJwk: invalid JWK: missing or empty "${name}" (a required member for this private JWK)`,
      );
    return value;
  };
  // Only the members node:crypto needs are passed through — `kid`,
  // `alg`, `use` and `key_ops` are validated above where they matter
  // and otherwise ignored, so a KMS export carrying metadata still
  // imports.
  let nodeJwk: Record<string, string>;
  if (kty === "OKP") {
    if (!("crv" in o)) fail(`missing "crv" parameter`);
    if (o["crv"] !== "Ed25519")
      fail(`expected crv "Ed25519", got ${JSON.stringify(o["crv"])}`);
    const okpX = member("x");
    const okpD = member("d");
    assertJwkFixedWidth(okpX, 32, "x", "Ed25519", fail);
    assertJwkFixedWidth(okpD, 32, "d", "Ed25519", fail);
    nodeJwk = { kty: "OKP", crv: "Ed25519", x: okpX, d: okpD };
  } else if (kty === "EC") {
    if (!("crv" in o)) fail(`missing "crv" parameter`);
    const crv = o["crv"];
    if (crv !== "P-256" && crv !== "P-384" && crv !== "P-521")
      fail(
        `unsupported crv ${JSON.stringify(crv)} (supported: "P-256", "P-384", "P-521")`,
      );
    const ecWidth = crv === "P-256" ? 32 : crv === "P-384" ? 48 : 66;
    const ecX = member("x");
    const ecY = member("y");
    const ecD = member("d");
    assertJwkFixedWidth(ecX, ecWidth, "x", crv as string, fail);
    assertJwkFixedWidth(ecY, ecWidth, "y", crv as string, fail);
    assertJwkFixedWidth(ecD, ecWidth, "d", crv as string, fail);
    nodeJwk = {
      kty: "EC",
      crv: crv as string,
      x: ecX,
      y: ecY,
      d: ecD,
    };
  } else if (kty === "RSA") {
    // The full CRT set is required: node:crypto refuses an RSA
    // private JWK with only n/e/d, so each CRT member is demanded
    // by name here instead of letting node fail generically.
    nodeJwk = {
      kty: "RSA",
      n: member("n"),
      e: member("e"),
      d: member("d"),
      p: member("p"),
      q: member("q"),
      dp: member("dp"),
      dq: member("dq"),
      qi: member("qi"),
    };
  } else {
    // A direct `throw` (rather than the `fail` helper) so the
    // compiler sees this branch as terminating and `nodeJwk` as
    // definitely assigned below.
    throw new Error(
      `importPrivateKeyJwk: invalid JWK: unsupported kty ${JSON.stringify(kty)} (supported: "OKP", "EC", "RSA", "oct")`,
    );
  }
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: nodeJwk, format: "jwk" });
  } catch (err) {
    throw new Error(
      `importPrivateKeyJwk: node:crypto rejected the JWK: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
  if (key.type !== "private")
    throw new Error(
      `importPrivateKeyJwk: node:crypto returned a non-private key for a private JWK`,
    );
  if (kty === "RSA") {
    // Same floor as the public RSA importer, enforced at import so
    // a sub-floor private key fails loudly at setup, never at first
    // sign. The guard's message already carries this function's
    // name, so strip that prefix before wrapping it (same pattern
    // as the RSA public importer).
    try {
      assertRsaModulusLength(key, "importPrivateKeyJwk");
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(
        `importPrivateKeyJwk: invalid JWK: ${detail.replace(/^importPrivateKeyJwk: /, "")}`,
      );
    }
  }
  return key;
}

/**
 * Required JWK members per `kty` for the RFC 7638 thumbprint
 * computation (RFC 7638 §3.2, with the member sets defined by
 * RFC 7517/7518 and RFC 8037/8038). Only these members — plus `kty`
 * itself — participate in the hash; every other member (`kid`, `alg`,
 * `use`, …) is ignored, so two serializations of the same key that
 * differ only in metadata produce the same thumbprint.
 */
const JWK_THUMBPRINT_REQUIRED_MEMBERS: Readonly<
  Record<string, readonly string[]>
> = {
  OKP: ["crv", "x"],
  EC: ["crv", "x", "y"],
  RSA: ["e", "n"],
};

/**
 * Compute the RFC 7638 JWK Thumbprint of a public-key JWK — a stable,
 * content-derived identifier for the key, suitable for use as a
 * `keyid` / JWKS `kid` that both sides of a key distribution derive
 * identically instead of inventing local names.
 *
 * The computation follows RFC 7638 §3 exactly: take only the required
 * members for the JWK's `kty` (OKP: `crv`/`x`; EC: `crv`/`x`/`y`;
 * RSA: `e`/`n` — plus `kty` in every case), build the JSON object
 * with those members in lexicographic order and no whitespace, hash
 * its UTF-8 octets with SHA-256, and base64url-encode the digest.
 * Member order in the input and extra members (`kid`, `alg`, `use`,
 * …) do not affect the result. The `crv` value is not restricted to
 * the curves this library imports — the thumbprint is defined for
 * any curve name; curve support stays the import helpers' concern.
 *
 * Strictly validates before hashing, in the same fail-fast style as
 * the `importPublicKeyJwk*` helpers: the input must be a plain
 * object with a known `kty` and non-empty string values for every
 * required member. JWKs carrying private material (`"d"`) are
 * refused outright — this helper identifies *public* keys, and
 * silently hashing a private JWK would encourage shipping secrets
 * around. Anything else malformed throws a descriptive `Error` —
 * never a verification failure, since this is key setup, not
 * signature checking.
 *
 * Honest limit: a thumbprint is an identifier derived from public
 * material. It is not a proof of key possession and not a signature —
 * anyone who has the public key can compute it, so it must never be
 * treated as an authentication credential by itself.
 */
export function jwkThumbprint(jwk: unknown): string {
  const fail = (why: string): never => {
    throw new Error(`jwkThumbprint: invalid JWK: ${why}`);
  };
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk))
    fail(
      `expected a JWK object, got ${
        Array.isArray(jwk) ? "an array" : jwk === null ? "null" : typeof jwk
      }`,
    );
  const o = jwk as Record<string, unknown>;
  if ("d" in o)
    fail(
      'private key material ("d") is not accepted; thumbprints here ' +
        "identify public keys only (keep private keys in PEM on the signer side)",
    );
  if (!("kty" in o)) fail(`missing "kty" parameter`);
  const kty = o["kty"];
  if (typeof kty !== "string" || !(kty in JWK_THUMBPRINT_REQUIRED_MEMBERS))
    throw new Error(
      `jwkThumbprint: invalid JWK: unsupported kty ${JSON.stringify(kty)} ` +
        `(supported: ${Object.keys(JWK_THUMBPRINT_REQUIRED_MEMBERS).join(", ")})`,
    );
  const required = JWK_THUMBPRINT_REQUIRED_MEMBERS[kty]!;
  const members: Record<string, string> = { kty };
  for (const name of required) {
    const value = o[name];
    if (typeof value !== "string" || value.length === 0)
      throw new Error(
        `jwkThumbprint: invalid JWK: missing or empty "${name}" ` +
          `(a required member for kty "${kty}")`,
      );
    members[name] = value;
  }
  // RFC 7638 §3.3: members in lexicographic order, no whitespace.
  const canonical = `{${Object.keys(members)
    .sort()
    .map((name) => `${JSON.stringify(name)}:${JSON.stringify(members[name])}`)
    .join(",")}}`;
  return createHash("sha256").update(canonical, "utf8").digest("base64url");
}

/**
 * Generate a cryptographically-secure random nonce for the `nonce`
 * option of `signRequest` (RFC 9421 §2.3), base64url-encoded.
 *
 * Why this exists instead of letting callers hand-roll one:
 * `signRequest`'s `nonce` is caller-supplied, and hand-rolled nonces
 * (`Math.random()` / `Date.now()` concatenation) are predictable — a
 * predictable nonce space makes the `NONCE_REPLAY` line of defense
 * (see `VerifyOptions.replayCache` / SECURITY.md) meaningless, because
 * an attacker can pre-claim the nonce values they intend to replay.
 * This helper draws from `node:crypto` `randomBytes` (the CSPRNG), so
 * each nonce is unpredictable.
 *
 * The output uses the base64url alphabet (`A–Z a–z 0–9 - _`), which is
 * safe inside the `signature-input` quoted-string parameter and also
 * URL-safe for logging and transport. `bytes` defaults to 16 (128 bits
 * of entropy — the standard nonce strength); it must be a positive
 * integer, anything else throws a configuration `Error` fail-fast.
 * The result is never empty, so it always passes `signRequest`'s
 * empty-nonce guard.
 *
 * @example
 * ```ts
 * const signed = signRequest(req, {
 *   keyId: "my-key",
 *   alg: "ed25519",
 *   key: privateKey,
 *   nonce: generateNonce(),
 * });
 * ```
 */
export function generateNonce(bytes = 16): string {
  if (
    typeof bytes !== "number" ||
    !Number.isInteger(bytes) ||
    bytes <= 0
  ) {
    throw new Error(
      `generateNonce: \`bytes\` must be a positive integer, got ${String(
        bytes,
      )}`,
    );
  }
  return randomBytes(bytes).toString("base64url");
}

/**
 * Options for {@link memoizeKeyResolver}.
 */
export interface MemoizeKeyResolverOptions {
  /**
   * Cache TTL in seconds for successful `keyid`→key resolutions.
   * Defaults to 300. Must be a finite number > 0.
   */
  ttlSec?: number;
  /**
   * Maximum number of cached `keyid`→key entries. Defaults to 10_000 —
   * the same bound as `ReplayCache` — so a long-lived verifier facing
   * many one-off `keyid`s (multi-tenant gateways, fast-rotating webhook
   * signers) cannot grow the cache without bound: inserting a new entry
   * into a full cache first reclaims expired entries, then evicts the
   * least recently used entry. Must be a positive integer. Wrappers
   * created before this option existed were unbounded; the default is
   * a deliberate behaviour change, bounded so high that ordinary
   * keystores never notice it.
   */
  maxEntries?: number;
  /**
   * Injected clock returning unix seconds — the same convention as
   * `ReplayCacheOptions.now` — so tests can pin time deterministically.
   * Defaults to the wall clock. Must return a finite number of seconds
   * since the epoch: a `NaN` / `Infinity` / non-number reading throws a
   * configuration `Error` before any cache state is read or changed
   * (backlog #1328) — the same contract as `ReplayCacheOptions.now`
   * and `JwksKeyStoreOptions.now`.
   */
  now?: () => number;
}

/**
 * Detached snapshot of a {@link MemoizedKeyResolver}'s cache counters,
 * produced by `stats()` — the same shape as `ReplayCacheStats`, so the
 * two cache primitives report identically.
 *
 * - `size`: entries currently cached.
 * - `hits`: lookups served from the cache (a hit refreshes recency but
 *   never extends the entry's TTL).
 * - `misses`: lookups that found no live entry — no entry, an expired
 *   entry, or an unknown `keyid` the resolver returned `undefined` for.
 * - `evictions`: entries removed by expiry reclamation or LRU pressure
 *   — an expired entry found on read, expired entries reclaimed while
 *   making room, and least-recently-used entries evicted from a full
 *   cache. `clear()` resets all four fields to zero.
 */
export interface MemoizeKeyResolverStats {
  size: number;
  hits: number;
  misses: number;
  evictions: number;
}

/**
 * A `keyid`→key resolver returned by {@link memoizeKeyResolver}: still
 * directly callable as a `VerifyOptions.keyResolver`, with cache
 * observability attached.
 *
 * - `stats()` returns a detached snapshot — mutating it never affects
 *   the cache.
 * - `clear()` empties the cache and resets every counter to zero, so a
 *   key rotation (or a test) can start from a known-empty state.
 * - Both read the injected clock through the same validated helper as
 *   lookups, so under a broken clock they throw a configuration
 *   `Error` instead of reporting stale or zero counters (backlog
 *   #1328) — the same shape as `ReplayCache`'s clock-reading `size`.
 */
export interface MemoizedKeyResolver {
  (keyId: string): KeyObject | undefined;
  stats(): MemoizeKeyResolverStats;
  clear(): void;
}

/**
 * Wrap a `keyid`→key resolver (see `VerifyOptions.keyResolver`) with an
 * in-memory TTL cache keyed by `keyid`.
 *
 * `keyResolver` is called on *every* `verifyRequest` today, so when the
 * resolver sits in front of a remote or otherwise slow keystore, high-rate
 * verification hammers the keystore once per signature. This helper is the
 * library's cache primitive so callers stop hand-rolling expiry semantics:
 *
 * - Successful resolutions (`KeyObject` returned) are cached for `ttlSec`
 *   (default 300s); repeated `verifyRequest` calls with the same `keyid`
 *   then skip the underlying resolver entirely.
 * - `undefined` (unknown `keyid`) is deliberately **not** cached — a newly
 *   rotated-in `keyid` must be discoverable on the very next verify.
 * - A throwing resolver is not cached either: the error propagates
 *   unchanged, and `verifyRequest` still converges it to `VERIFICATION_ERROR`
 *   exactly as it does for an uncached resolver.
 *
 * The cache is per-wrapper instance and process-local; deployments with
 * several verifier processes get one cache each, so `ttlSec` also bounds
 * cross-instance key staleness. Different `keyid`s have independent
 * entries; expired entries are evicted on read.
 *
 * The cache is bounded by `maxEntries` (default 10_000, matching
 * `ReplayCache`): inserting into a full cache first reclaims expired
 * entries, then evicts least-recently-used ones. A cache hit refreshes
 * an entry's recency but never extends its TTL — a hit cannot keep a
 * rotated-out key alive past its original expiry, mirroring
 * `ReplayCache`'s "hit does not renew" semantics.
 *
 * Observability: the returned resolver carries `.stats()` (a detached
 * `{ size, hits, misses, evictions }` snapshot, same shape as
 * `ReplayCacheStats`) and `.clear()` (empties the cache and resets the
 * counters), so a caller can tell whether the cache is actually working
 * and whether a stream of one-off `keyid`s is driving LRU evictions —
 * the same counters `ReplayCache` and `JwksKeyStore` already expose.
 *
 * Clock contract: the injected `now` must return a finite number of
 * unix seconds. A `NaN` / `Infinity` / non-number reading throws a
 * configuration `Error` (`memoizeKeyResolver: clock must return a
 * finite number of seconds since the epoch, got …`) before any cache
 * state is read or changed, so a failed lookup leaves the cached
 * entries and the counters exactly as they were — no `NaN`-timestamped
 * entry is ever stored, and the memoizer never silently degrades to a
 * pass-through that hammers the keystore. `stats()` and `clear()` read
 * the clock through the same helper, so they throw under a bad clock
 * instead of reporting zero.
 *
 * @example
 * ```ts
 * import { memoizeKeyResolver } from "./dist/src/index.js";
 * const store = new Map([["my-key", publicKey]]);
 * const keyResolver = memoizeKeyResolver((id) => store.get(id), {
 *   ttlSec: 300,
 * });
 * // pass `keyResolver` to every verifyRequest call
 * keyResolver.stats(); // { size, hits, misses, evictions }
 * ```
 */
export function memoizeKeyResolver(
  resolver: (keyId: string) => KeyObject | undefined,
  opts: MemoizeKeyResolverOptions = {},
): MemoizedKeyResolver {
  if (typeof resolver !== "function") {
    throw new Error("memoizeKeyResolver: `resolver` must be a function");
  }
  const {
    ttlSec = 300,
    maxEntries = 10_000,
    now = () => Math.floor(Date.now() / 1000),
  } = opts;
  if (typeof ttlSec !== "number" || !Number.isFinite(ttlSec) || ttlSec <= 0) {
    throw new Error(
      `memoizeKeyResolver: \`ttlSec\` must be a finite number > 0, got ${String(ttlSec)}`,
    );
  }
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new Error(
      `memoizeKeyResolver: \`maxEntries\` must be a positive integer, got ${String(maxEntries)}`,
    );
  }
  if (typeof now !== "function") {
    throw new Error(
      "memoizeKeyResolver: `now` must be a function returning unix seconds",
    );
  }
  // Read the injected clock, rejecting a non-finite reading before any
  // cache state is read or changed — a `NaN` reading would make every
  // `t < hit.expiresAt` comparison false, so every lookup would look
  // expired and the memoizer would silently degrade to a pass-through
  // that hammers the keystore and inflates `evictions` (backlog #1328).
  // Lookups, `stats()`, and `clear()` all read through this helper, so
  // a bad clock throws a configuration `Error` instead of reporting
  // stale or zero counters — the same shape as `ReplayCache`'s
  // `resolveNow` (backlog #1288) and `JwksKeyStore`'s `readClock`
  // (backlog #1291).
  const readClock = (): number => {
    const t = now();
    if (typeof t !== "number" || !Number.isFinite(t))
      throw new Error(
        `memoizeKeyResolver: clock must return a finite number of seconds since the epoch, got ${typeof t === "number" ? String(t) : typeof t}`,
      );
    return t;
  };
  // Insertion order = LRU order: hits re-insert their entry at the tail.
  const cache = new Map<string, { key: KeyObject; expiresAt: number }>();
  let hits = 0;
  let misses = 0;
  let evictions = 0;
  // Make room for one new entry: reclaim expired entries first, then
  // evict least recently used (head of the Map) until there is room.
  // Every entry removed here — expired or LRU — counts as an eviction.
  const makeRoom = (t: number): void => {
    if (cache.size < maxEntries) return;
    for (const [id, entry] of cache) {
      if (t >= entry.expiresAt) {
        cache.delete(id);
        evictions++;
      }
      if (cache.size < maxEntries) return;
    }
    while (cache.size >= maxEntries) {
      const oldest = cache.keys().next();
      if (oldest.done) break;
      cache.delete(oldest.value);
      evictions++;
    }
  };
  const memoized = ((keyId: string): KeyObject | undefined => {
    const t = readClock();
    const hit = cache.get(keyId);
    if (hit !== undefined) {
      if (t < hit.expiresAt) {
        // Refresh recency only — expiresAt is kept, so the hit does
        // not extend the entry's TTL.
        cache.delete(keyId);
        cache.set(keyId, hit);
        hits++;
        return hit.key;
      }
      // Expired on read: reclaim the stale entry (counts as an
      // eviction) and fall through to a miss below.
      cache.delete(keyId);
      evictions++;
    }
    misses++;
    const resolved = resolver(keyId);
    if (resolved !== undefined) {
      makeRoom(t);
      cache.set(keyId, { key: resolved, expiresAt: t + ttlSec });
    }
    return resolved;
  }) as MemoizedKeyResolver;
  memoized.stats = (): MemoizeKeyResolverStats => {
    readClock();
    return {
      size: cache.size,
      hits,
      misses,
      evictions,
    };
  };
  memoized.clear = (): void => {
    readClock();
    cache.clear();
    hits = 0;
    misses = 0;
    evictions = 0;
  };
  return memoized;
}

/**
 * Options for {@link memoizeAsyncKeyResolver} — the same three fields as
 * {@link MemoizeKeyResolverOptions}, with the same meanings and the same
 * defaults, so a caller can move a resolver from the sync verifier to
 * `verifyRequestAsync` without re-learning the options.
 */
export interface MemoizeAsyncKeyResolverOptions {
  /**
   * Cache TTL in seconds for successful `keyid`→key resolutions.
   * Defaults to 300. Must be a finite number > 0.
   */
  ttlSec?: number;
  /**
   * Maximum number of cached `keyid`→key entries. Defaults to 10_000 —
   * the same bound as `ReplayCache` and the sync memoizer — so a
   * long-lived verifier facing many one-off `keyid`s cannot grow the
   * cache without bound: inserting a new entry into a full cache first
   * reclaims expired entries, then evicts the least recently used
   * entry. Must be a positive integer.
   */
  maxEntries?: number;
  /**
   * Injected clock returning unix seconds — the same convention as
   * `ReplayCacheOptions.now` — so tests can pin time deterministically.
   * Defaults to the wall clock. Must return a finite number of seconds
   * since the epoch: a `NaN` / `Infinity` / non-number reading throws a
   * configuration `Error` before any cache state is read or changed
   * (backlog #1328) — the same contract as the sync memoizer.
   */
  now?: () => number;
}

/**
 * A `keyid`→key resolver returned by {@link memoizeAsyncKeyResolver}:
 * still directly callable as a `VerifyOptionsAsync.keyResolver` (the
 * returned function accepts the `AsyncKeyResolver` shape), with cache
 * observability attached.
 *
 * - `stats()` returns a detached snapshot — mutating it never affects
 *   the cache — in the same `{ size, hits, misses, evictions }` shape
 *   as {@link MemoizeKeyResolverStats}. A lookup that joins an
 *   in-flight resolution counts as a `miss` (it found no live cache
 *   entry), so `misses` can exceed the number of underlying resolver
 *   calls when concurrent verifies share one fetch.
 * - `clear()` empties the cache and resets every counter to zero, so a
 *   key rotation (or a test) can start from a known-empty state. A
 *   resolution already in flight when `clear()` runs is not cached on
 *   completion — the clear wins, and the next lookup re-resolves.
 * - Both read the injected clock through the same validated helper as
 *   lookups, so under a broken clock they throw a configuration
 *   `Error` instead of reporting stale or zero counters (backlog
 *   #1328).
 */
export interface MemoizedAsyncKeyResolver {
  (keyId: string): Promise<KeyObject | undefined>;
  stats(): MemoizeKeyResolverStats;
  clear(): void;
}

/**
 * Wrap an asynchronous `keyid`→key resolver (see `AsyncKeyResolver` in
 * `./verify.js` — the resolver shape of `verifyRequestAsync` /
 * `verifyResponseAsync`) with an in-memory TTL cache keyed by `keyid`.
 *
 * The sync {@link memoizeKeyResolver} cannot wrap an async resolver: a
 * returned `Promise` would be cached as if it were a `KeyObject`, or
 * fail the sync type outright. But the async entry points are exactly
 * where slow keystores hurt most — a JWKS endpoint fetched on demand,
 * a Vault, a KMS — because without a cache primitive every async
 * verification calls the keystore once per signature. This helper is
 * the async twin of the sync memoizer, with the same contract:
 *
 * - Successful resolutions (`KeyObject` returned) are cached for
 *   `ttlSec` (default 300s); repeated async verifies with the same
 *   `keyid` then skip the underlying resolver entirely.
 * - `undefined` (unknown `keyid`) is deliberately **not** cached — a
 *   newly rotated-in `keyid` must be discoverable on the very next
 *   verify.
 * - A throwing resolver, or one whose promise rejects, is not cached
 *   either: the error propagates unchanged, and `verifyRequestAsync`
 *   still converges it to `VERIFICATION_ERROR` exactly as it does for
 *   an uncached resolver.
 * - Concurrent lookups for the same `keyid` share one underlying
 *   resolution (single-flight): a burst of verifies for a key whose
 *   entry just expired issues one keystore fetch, not one per verify.
 *   Each joiner still awaits the same promise, so all of them observe
 *   the same result — including the same rejection.
 *
 * The cache is per-wrapper instance and process-local; deployments with
 * several verifier processes get one cache each, so `ttlSec` also bounds
 * cross-instance key staleness. Different `keyid`s have independent
 * entries; expired entries are evicted on read. The cache is bounded by
 * `maxEntries` (default 10_000, matching `ReplayCache` and the sync
 * memoizer): inserting into a full cache first reclaims expired
 * entries, then evicts least-recently-used ones. A cache hit refreshes
 * an entry's recency but never extends its TTL — a hit cannot keep a
 * rotated-out key alive past its original expiry. The TTL runs from
 * the moment the underlying resolution completes, not from when the
 * lookup started, so a slow keystore fetch does not eat into the
 * entry's lifetime.
 *
 * Observability: the returned resolver carries `.stats()` (a detached
 * `{ size, hits, misses, evictions }` snapshot, same shape as
 * `ReplayCacheStats`) and `.clear()` (empties the cache and resets the
 * counters), so a caller can tell whether the cache is actually
 * working and whether a stream of one-off `keyid`s is driving LRU
 * evictions — the same counters the sync memoizer, `ReplayCache`, and
 * `JwksKeyStore` already expose.
 *
 * Clock contract: the injected `now` must return a finite number of
 * unix seconds. A `NaN` / `Infinity` / non-number reading throws a
 * configuration `Error` (`memoizeAsyncKeyResolver: clock must return a
 * finite number of seconds since the epoch, got …`) before any cache
 * state is read or changed, so a failed lookup leaves the cached
 * entries and the counters exactly as they were — no `NaN`-timestamped
 * entry is ever stored, and the memoizer never silently degrades to a
 * pass-through that hammers the keystore. `stats()` and `clear()` read
 * the clock through the same helper, so they throw under a bad clock
 * instead of reporting zero. A clock that breaks while a resolution
 * is in flight rejects that lookup instead of caching under a bogus
 * timestamp.
 *
 * @example
 * ```ts
 * import { memoizeAsyncKeyResolver } from "./dist/src/index.js";
 * const keyResolver = memoizeAsyncKeyResolver(
 *   async (keyId) => jwksStore.resolve(keyId),
 *   { ttlSec: 300 },
 * );
 * // pass `keyResolver` to every verifyRequestAsync call
 * keyResolver.stats(); // { size, hits, misses, evictions }
 * ```
 */
export function memoizeAsyncKeyResolver(
  resolver: (
    keyId: string,
  ) => KeyObject | undefined | Promise<KeyObject | undefined>,
  opts: MemoizeAsyncKeyResolverOptions = {},
): MemoizedAsyncKeyResolver {
  if (typeof resolver !== "function") {
    throw new Error("memoizeAsyncKeyResolver: `resolver` must be a function");
  }
  const {
    ttlSec = 300,
    maxEntries = 10_000,
    now = () => Math.floor(Date.now() / 1000),
  } = opts;
  if (typeof ttlSec !== "number" || !Number.isFinite(ttlSec) || ttlSec <= 0) {
    throw new Error(
      `memoizeAsyncKeyResolver: \`ttlSec\` must be a finite number > 0, got ${String(ttlSec)}`,
    );
  }
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new Error(
      `memoizeAsyncKeyResolver: \`maxEntries\` must be a positive integer, got ${String(maxEntries)}`,
    );
  }
  if (typeof now !== "function") {
    throw new Error(
      "memoizeAsyncKeyResolver: `now` must be a function returning unix seconds",
    );
  }
  // Same validated clock helper as the sync memoizer (backlog #1328):
  // a non-finite reading throws before any cache state is read or
  // changed. Lookups, `stats()`, and `clear()` all read through it.
  const readClock = (): number => {
    const t = now();
    if (typeof t !== "number" || !Number.isFinite(t))
      throw new Error(
        `memoizeAsyncKeyResolver: clock must return a finite number of seconds since the epoch, got ${typeof t === "number" ? String(t) : typeof t}`,
      );
    return t;
  };
  // Insertion order = LRU order: hits re-insert their entry at the tail.
  const cache = new Map<string, { key: KeyObject; expiresAt: number }>();
  // One in-flight resolution per `keyid`: concurrent lookups join the
  // same promise instead of each calling the underlying resolver.
  const inFlight = new Map<string, Promise<KeyObject | undefined>>();
  let hits = 0;
  let misses = 0;
  let evictions = 0;
  // Bumped by `clear()` so a resolution that completes after a clear
  // does not repopulate the freshly emptied cache.
  let generation = 0;
  // Make room for one new entry: reclaim expired entries first, then
  // evict least recently used (head of the Map) until there is room.
  // Every entry removed here — expired or LRU — counts as an eviction.
  const makeRoom = (t: number): void => {
    if (cache.size < maxEntries) return;
    for (const [id, entry] of cache) {
      if (t >= entry.expiresAt) {
        cache.delete(id);
        evictions++;
      }
      if (cache.size < maxEntries) return;
    }
    while (cache.size >= maxEntries) {
      const oldest = cache.keys().next();
      if (oldest.done) break;
      cache.delete(oldest.value);
      evictions++;
    }
  };
  const memoized = ((keyId: string): Promise<KeyObject | undefined> => {
    const t = readClock();
    const hit = cache.get(keyId);
    if (hit !== undefined) {
      if (t < hit.expiresAt) {
        // Refresh recency only — expiresAt is kept, so the hit does
        // not extend the entry's TTL.
        cache.delete(keyId);
        cache.set(keyId, hit);
        hits++;
        return Promise.resolve(hit.key);
      }
      // Expired on read: reclaim the stale entry (counts as an
      // eviction) and fall through to a miss below.
      cache.delete(keyId);
      evictions++;
    }
    const pending = inFlight.get(keyId);
    if (pending !== undefined) {
      // Single-flight join: no live entry, so this lookup is a miss
      // even though no new underlying call is issued.
      misses++;
      return pending;
    }
    misses++;
    const startedGeneration = generation;
    // Await the resolver in a fresh async closure so a synchronously
    // throwing resolver rejects this promise instead of throwing out
    // of the call — `verifyRequestAsync` awaits the resolver and
    // converges a rejection to `VERIFICATION_ERROR`, exactly as for
    // an uncached resolver.
    const resolution = (async (): Promise<KeyObject | undefined> => {
      const resolved = await resolver(keyId);
      if (resolved !== undefined && startedGeneration === generation) {
        // The TTL runs from resolution time, and the clock is re-read
        // here: a clock that broke mid-flight rejects instead of
        // caching under a bogus timestamp.
        const resolvedAt = readClock();
        makeRoom(resolvedAt);
        cache.set(keyId, { key: resolved, expiresAt: resolvedAt + ttlSec });
      }
      return resolved;
    })();
    inFlight.set(keyId, resolution);
    // Drop the single-flight entry once the resolution settles, so a
    // later lookup re-resolves instead of joining a stale promise.
    // Attaching the cleanup to the returned promise itself (rather
    // than a detached `.finally`) keeps the rejection observed: every
    // caller awaits the same promise the memoizer returns.
    return resolution.then(
      (value) => {
        inFlight.delete(keyId);
        return value;
      },
      (error: unknown) => {
        inFlight.delete(keyId);
        throw error;
      },
    );
  }) as MemoizedAsyncKeyResolver;
  memoized.stats = (): MemoizeKeyResolverStats => {
    readClock();
    return {
      size: cache.size,
      hits,
      misses,
      evictions,
    };
  };
  memoized.clear = (): void => {
    readClock();
    generation++;
    cache.clear();
    hits = 0;
    misses = 0;
    evictions = 0;
  };
  return memoized;
}
