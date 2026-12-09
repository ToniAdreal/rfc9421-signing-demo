import {
  constants,
  createHmac,
  createSign,
  randomUUID,
  sign as edSign,
  type KeyObject,
} from "node:crypto";
import {
  assertObjectParam,
  buildSignatureBase,
  joinHeaderValues,
  listSignatureLabels,
  MAX_COVERED_COMPONENTS,
  signatureInputValue,
  type RequestLike,
  type SignatureParams,
} from "./components.js";
import { contentDigest, assertContentDigestAlg, contentDigestAlgOf } from "./digest.js";
import type { ContentDigestAlg } from "./digest.js";
import { algMatchesKeyShape, assertHmacSecretLength, assertRsaModulusLength, describeKey, inferAlgFromKeyShape } from "./keys.js";
import {
  assertStructuredFieldTypes,
  type StructuredFieldType,
} from "./structuredFields.js";
import {
  appendSignatureAgentMember,
  assertSignatureAgentLabel,
  assertSignatureAgentUri,
  coversSignatureAgentComponent,
} from "./signatureAgent.js";

/**
 * Longest `tag` / `nonce` / `keyid` a `signRequest` call may emit, in
 * characters (`String.length`, UTF-16 code units). All three are short
 * identifiers by nature — a tag names one application protocol, a
 * nonce is one replay token, a keyid is a lookup key — so 256 leaves
 * an order of magnitude of headroom over any realistic value, while
 * an over-long value is almost certainly a caller bug (a payload
 * pasted into a label field) and is rejected fail-fast, before the
 * signature base is built or any crypto runs.
 *
 * Sign side only, deliberately — except for `nonce`: the verifier
 * does NOT apply the `tag` / `keyid` caps. RFC 9421 sets no
 * per-field length limit on `tag` / `nonce` / `keyid`, so a validly
 * signed longer value from another implementation still verifies —
 * rejecting it would be a non-conformant interop restriction. The
 * 64 KiB `DEFAULT_MAX_SIGNATURE_INPUT_LENGTH` cap bounds total
 * `signature-input` size on the verify side instead. This asymmetry
 * is pinned by `test/signParamLimits.test.ts`: our signer refuses a
 * 257-character tag, our verifier accepts a hand-minted 300-character
 * one. `nonce` is the exception (backlog #1399): the verifier
 * rejects a nonce longer than `MAX_NONCE_LENGTH` with
 * `NONCE_TOO_LONG`, because a nonce — unlike a tag or a keyid — is
 * stored verbatim by the replay cache, so an unbounded value is a
 * memory-amplification vector the header-size cap alone does not
 * bound. A nonce at exactly 256 characters still verifies on both
 * sides.
 *
 * Contrast `MAX_COVERED_COMPONENTS` (64, in `components.ts`): that
 * cap IS symmetric — the verify-side parser refuses a longer list
 * with `MALFORMED_SIGNATURE_INPUT` — so the sign side refusing more
 * than 64 keeps the signer from minting signatures its own verifier
 * refuses.
 */
export const MAX_TAG_LENGTH = 256;
export const MAX_NONCE_LENGTH = 256;
export const MAX_KEY_ID_LENGTH = 256;

export type SignAlg =
  | "ed25519"
  | "hmac-sha256"
  | "hmac-sha512"
  | "ecdsa-p256-sha256"
  | "ecdsa-p384-sha384"
  | "ecdsa-p521-sha512"
  | "rsa-pss-sha512"
  | "rsa-v1_5-sha256";

export interface SignOptions {
  /**
   * Optional per RFC 9421 (§2.3): `keyid` is not a required parameter.
   * When omitted, no `keyid` parameter is emitted in `signature-input`
   * (the verifier returns `keyId: undefined`, and `keyResolver`/
   * `expectedKeyId` flows treat a missing `keyid` the way they already
   * do — e.g. `keyResolver` reports `KEY_RESOLUTION_FAILED`).
   * Longer than `MAX_KEY_ID_LENGTH` (256) characters is rejected with
   * a configuration error (a keyid is a short lookup key, not a
   * payload); an empty string is rejected the same way, because the
   * verifier treats an empty `keyid` exactly like a missing one, so
   * an empty `keyId` would mint a signature no key-resolution flow
   * can ever resolve. The verifier applies no such cap (see the
   * constants above for the reasoning).
   */
  keyId?: string;
  /**
   * The signature algorithm, or `"infer"` to derive it from the key's
   * shape at signing time: secret → `hmac-sha256`, ed25519 → `ed25519`,
   * P-256/P-384/P-521 → the matching `ecdsa-p*-*` algorithm, RSA →
   * `rsa-pss-sha512` — the same mapping the verify side applies under
   * `algFallback: "infer"` (shared via `keys.inferAlgFromKeyShape`).
   * The inferred value is written into `signature-input` exactly as
   * an explicit alg would be, so the wire shape — and
   * `VerifyResult.alg` on the other end — is identical to naming the
   * algorithm outright. A secret key never infers `hmac-sha512` (a
   * secret carries no signal that names the hash); name it explicitly
   * when sha-512 is wanted. An unmappable key shape is a configuration
   * error, thrown before the signature base is built. `signResponse`,
   * `addSignature`, and `addResponseSignature` inherit it through
   * `signRequest` delegation.
   */
  alg: SignAlg | "infer";
  /**
   * ed25519: a private KeyObject (see keys.generateEd25519KeyPair).
   * ecdsa-p256-sha256: a P-256 private KeyObject (see
   * keys.generateP256KeyPair); signatures are the raw r‖s concatenation
   * (each integer padded to 32 octets, 64 octets total) that RFC 9421
   * §3.3.4 defines.
   * ecdsa-p384-sha384: a P-384 private KeyObject (see
   * keys.generateP384KeyPair); signatures are the raw r‖s concatenation
   * (each integer padded to 48 octets, 96 octets total) that RFC 9421
   * §3.3.5 defines.
   * ecdsa-p521-sha512: a P-521 private KeyObject (see
   * keys.generateP521KeyPair); signatures are the raw r‖s concatenation
   * (each integer padded to 66 octets, 132 octets total) that RFC 9421
   * §3.3.6 defines.
   * rsa-pss-sha512: an RSA private KeyObject (see
   * keys.generateRsaPssKeyPair); signed with RSASSA-PSS (SHA-512, MGF1
   * with SHA-512, 64-byte salt) per RFC 9421 §3.3.1.
   * rsa-v1_5-sha256: an RSA private KeyObject (see
   * keys.generateRsaV15KeyPair — the same RSA key material as PSS);
   * signed with RSASSA-PKCS1-v1_5 (SHA-256) per RFC 9421 §3.3.2. The
   * key must be RSA with a ≥ 2048-bit modulus; anything else throws a
   * configuration error before any crypto runs.
   * hmac-sha256: a secret KeyObject of ≥ 32 bytes (see keys.secretKey).
   * hmac-sha512: a secret KeyObject of ≥ 64 bytes (RFC 2104 §3 pairs the
   * floor with the hash output length; a 32–63 byte secret is rejected on
   * both the sign and verify sides).
   *
   * A `null` key is rejected with a named configuration error
   * (`signRequest: \`key\` must be a KeyObject, got null`) rather than
   * a bare `TypeError` (backlog #1382).
   */
  key: KeyObject;
  /** Unix seconds, must be >= 0 (a negative value is rejected). Defaults to now. */
  created?: number;
  /** Unix seconds, must be >= 0 (a negative value is rejected). Optional; verifiers reject the signature after this time. */
  expires?: number;
  /**
   * Relative expiry in whole seconds from `created` (or from now when
   * `created` is omitted): `expiresInSec: 300` mints a signature whose
   * wire `expires` is exactly `created + 300`, so a caller wanting
   * "valid for five minutes" never has to compute `now + 300` by hand
   * and can never fat-finger the arithmetic. Mutually exclusive with
   * `expires` — pass an absolute expiry or a relative one, not both
   * (both set is a configuration error). Must be a positive integer:
   * 0 would mint an already-expired signature, a negative or
   * fractional value has no meaning as a duration, and `NaN` /
   * `Infinity` are rejected the same way. The wire value is still the
   * absolute `expires` parameter, so verifiers need no change — this
   * is signer-side convenience only. `signResponse`,
   * `addSignature`, and `addResponseSignature` inherit it through
   * `signRequest` delegation (`SignResponseOptions` is `SignOptions`
   * plus the attached request).
   */
  expiresInSec?: number;
  /**
   * Signature label. Defaults to "sig1". A `null` label is rejected
   * with a named configuration error rather than silently signing
   * under the default (backlog #1380).
   */
  label?: string;
  /**
   * Optional nonce (RFC 9421 §2.3): emitted as a `nonce` signature-input
   * parameter and therefore covered by the signature. The verifier
   * returns it on `VerifyResult.nonce`; tracking seen nonces to detect
   * replays is the caller's job. An empty-string nonce is rejected with
   * a configuration error (it would silently bypass replay detection).
   * Longer than `MAX_NONCE_LENGTH` (256) characters is rejected the
   * same way; the verifier rejects an over-long wire nonce with
   * `NONCE_TOO_LONG` (backlog #1399 — a nonce is stored verbatim by
   * the replay cache, unlike a tag or a keyid). Pass `autoNonce: true` instead of this
   * field to have the signer generate a fresh nonce per signature
   * (see below); the two are mutually exclusive.
   */
  nonce?: string;
  /**
   * Opt-in automatic nonce (default `false`, fully backwards
   * compatible): when `true` and no `nonce` is passed, the signer
   * generates a fresh UUID v4 (`crypto.randomUUID()`) for this
   * signature and writes it into `signature-input` exactly as an
   * explicit `nonce` would be — covered by the signature, echoed on
   * `VerifyResult.nonce`, and recorded by the verifier's replay
   * cache like any caller-supplied nonce. A caller that signs every
   * request with the same hand-written nonce (e.g. a demo constant)
   * makes the replay cache useless — every signature carries a nonce
   * the cache has already seen, so a replayed request is rejected
   * but so is every legitimate repeat; worse, a caller that reuses
   * one fixed nonce and never configures a cache gets no replay
   * protection at all while believing it does. `autoNonce` removes
   * that footgun: each signature gets a nonce no other signature
   * carries. Passing both `autoNonce: true` and an explicit `nonce`
   * is a configuration error (the two would name the same wire
   * parameter). Only the literal value `true` activates generation;
   * `false` (or omission) leaves the wire exactly as before. The
   * generated value is 36 characters, far inside `MAX_NONCE_LENGTH`.
   * `signResponse`, `addSignature`, and `addResponseSignature`
   * inherit it through `signRequest` delegation, so each appended
   * label gets its own fresh nonce too — which also keeps the
   * one-nonce-per-label contract (see the README Nonce section)
   * satisfied without the caller tracking a nonce per label.
   */
  autoNonce?: boolean;
  /**
   * Optional application tag (RFC 9421 §2.3): emitted as a `tag`
   * signature-input parameter and therefore covered by the signature.
   * The tag binds the signature to one application protocol (e.g.
   * `"payment-webhook-v1"`), so a signature minted for one protocol
   * cannot be replayed into another that happens to share a key: the
   * verifier pins its expected protocol with
   * `VerifyOptions.expectedTag` and mismatches fail with
   * `TAG_MISMATCH`. The verifier returns the wire tag on
   * `VerifyResult.tag`. An empty-string tag is rejected with a
   * configuration error (it binds nothing and is indistinguishable
   * from a signer that forgot to set one). Longer than
   * `MAX_TAG_LENGTH` (256) characters is rejected the same way; the
   * verifier applies no such cap (see the constants above for the
   * reasoning).
   */
  tag?: string;
  /**
   * Optional `Signature-Agent` member value for this label (IETF Web
   * Bot Auth draft, `draft-ietf-webbotauth-httpsig-protocol` §5.2.1):
   * the absolute `https` URI where a verifier can find this signer's
   * key material. When set, the signer emits a `Signature-Agent`
   * header carrying this label's member (`label="uri"`, a Structured
   * Fields Dictionary member) and covers it by default with
   * `signature-agent;key="<label>"` — the draft requires the member
   * to be signed as a component — unless the caller's explicit
   * `coveredComponents` already bind the field some other way. The
   * verifier echoes the member on `VerifyResult.signatureAgent`. A
   * request that already carries a `Signature-Agent` header gains
   * this label's member alongside the existing ones (multi-label
   * signing via `addSignature` works the same way, one member per
   * label). No directory is ever fetched: the URI only names where
   * keys live; resolving it is the caller's job. Must be an absolute
   * `https` URI — a relative URI, an `http` URI, or a non-string is a
   * configuration error (thrown, before any crypto runs) — and the
   * label must be a lowercase dictionary key (a label like `"Sig1"`
   * is a valid signature label but cannot be a member key, so it is
   * refused here rather than minting a header the verifier would
   * reject as malformed). Members carry no parameters: the current
   * draft removed the -00 `type` parameter (`directory` /
   * `jwks_uri` / `cimd`), and a verifier MUST ignore a member that
   * carries any — see `src/signatureAgent.ts` for the version note.
   */
  signatureAgent?: string;
  /**
   * Covered components, in order. Defaults to
   * ["@method", "@authority", "@path"] plus "content-digest" when a body
   * is present. More than `MAX_COVERED_COMPONENTS` (64) entries are
   * rejected with a configuration error — the verifier's parser
   * refuses a longer list with `MALFORMED_SIGNATURE_INPUT`, so the
   * signer must never mint one.
   */
  coveredComponents?: string[];
  /**
   * Content-Digest hash algorithm emitted when `content-digest` is
   * covered and the request has a body — bare or with a value parameter
   * (`;bs`, `;sf`, `;key="…"`, which still bind this message's header,
   * backlog #1271). A `;req` or `;tr` form does not trigger the
   * computation: it binds the associated request's field or a trailer,
   * not this message's header. Defaults to `"sha-512"`; pass
   * `"sha-256"` when the peer (e.g. a payment gateway webhook endpoint)
   * only accepts sha-256 digests. Any other value is a configuration
   * error, thrown before any crypto runs. The verifier already accepts
   * both algorithms, so a sha-256 signature round-trips through
   * `verifyRequest` unchanged.
   */
  contentDigestAlg?: ContentDigestAlg;
  /**
   * Per-field Structured Field type registry for `;sf` and `;key`
   * covered components (RFC 9421 §2.1.1): maps a header field name
   * to the one type that field's value is — `"dictionary"`,
   * `"list"`, or `"item"`. A registered field is parsed only as its
   * registered type: a Dictionary-shaped value registered as
   * `"list"` fails fast on the sign side instead of silently
   * serializing under the trial order's first match, and under
   * `;key` a field registered as a List or an Item fails fast (a
   * field registered as a Dictionary behaves as before), so the
   * registry and `;key` agree on the field's type. Field names
   * match case-insensitively (header names are case-insensitive);
   * two keys differing only by case, an empty field name, or an
   * unknown type name is a caller configuration error (throw,
   * before any crypto runs). Fields absent from the map keep the
   * default Dictionary → List → Item trial order, so omitting the
   * option is fully backwards compatible. The verifier must be
   * given the same registry for its own side (see
   * `VerifyOptions.structuredFieldTypes`) — the registry is caller
   * configuration, not wire data, so it is never emitted into
   * `signature-input`. It does not affect `;bs` components (raw
   * bytes keep their own rule), and `;sf` combined with `;bs` or
   * `;key` still fails closed.
   */
  structuredFieldTypes?: Record<string, StructuredFieldType>;
}

export interface SignedHttpRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string | Buffer | Uint8Array | undefined;
  /**
   * HTTP response status code, carried through from the signed
   * `RequestLike` when present. Only consulted when `"@status"` is
   * covered; preserved so `addSignature` can rebuild the second
   * signature base for multi-party response signing without losing it.
   */
  status?: number;
  /**
   * Associated request, carried through from the signed `RequestLike`
   * when present. Only consulted when a covered component carries
   * `;req`; preserved so a signed response can be verified (and
   * `addSignature` can rebuild a second base) without the caller
   * re-attaching the triggering request by hand.
   */
  request?: RequestLike;
  /**
   * Trailer fields, carried through from the signed `RequestLike`
   * when present. Only consulted when a covered component carries
   * `;tr`; preserved so the signed message can be verified (and
   * `addSignature` can rebuild a second base) without the caller
   * re-attaching the trailers by hand.
   */
  trailers?: Record<string, string | string[] | undefined>;
  /**
   * Explicit request-target override, carried through from the
   * signed `RequestLike` when present. Only consulted when
   * `"@request-target"` is covered; preserved so the signed message
   * can be verified (and `addSignature` can rebuild a second base)
   * without the caller re-attaching the override by hand. Without
   * this carry-through, a signature minted over an absolute-,
   * authority-, or asterisk-form target would verify against the
   * origin-form reconstruction and fail.
   */
  requestTarget?: string;
  /**
   * Covered components this signature actually covers, in signature
   * order — the wire value, not a re-derivation: it is exactly the
   * `SignOptions.coveredComponents` list (or the default set when the
   * caller omitted one) that `signRequest` wrote into
   * `signature-input`. A caller auditing "what did this signature
   * cover?" reads this field instead of parsing the header a second
   * time — the sign-side mirror of `VerifyResult.coveredComponents`
   * (#566), so the two sides can be compared item for item. Always a
   * detached copy: mutating it never affects a later signature or
   * verification. For `addSignature`, this is the appended
   * signature's own list, not the merged list of both labels.
   */
  coveredComponents?: string[];
}

function defaultCoveredComponents(hasBody: boolean): string[] {
  return hasBody
    ? ["@method", "@authority", "@path", "content-digest"]
    : ["@method", "@authority", "@path"];
}

/**
 * Canonical identity of one covered-component entry for duplicate
 * detection: the base identifier lowercased (component ids are
 * case-insensitive, RFC 9421 §2.1) with surrounding quotes stripped,
 * plus each parameter name lowercased, in listed order. Parameter
 * values are kept verbatim — Dictionary keys (`;key="a"` vs
 * `;key="b"`) and query-param names are case-sensitive, so two
 * entries differing only in a parameter value name different
 * components.
 *
 * The parameters are part of the key on purpose: a parameter
 * reroutes what the component binds, so `"@method"` and
 * `"@method";req` are distinct identifiers — the first binds this
 * message's method, the second the associated request's method
 * (RFC 9421 §2.2.7), and covering both is legitimate (pinned by
 * `test/reqComponent.test.ts`: same base, `@method` vs `@method;req`,
 * coexists). What is rejected is the same identifier twice:
 * `"@method"` + `"@method"`, or case/quoting variants of it
 * (`"@METHOD"`, `"@method";req` + `"@METHOD";REQ`), which would
 * mint a signature base with the identical line twice — a silent
 * non-standard signature the verifier rejects as
 * `MALFORMED_SIGNATURE_INPUT` (backlog #1001: the verify side
 * applies this same identity at parse time). Entries this helper
 * cannot split (malformed) fall
 * through to `buildSignatureBase`, which reports them properly;
 * the key is only used for equality, never for parsing.
 *
 * A non-string entry is rejected with a named configuration error,
 * never dereferenced: reading `.trim()` off `null` used to throw a
 * bare `TypeError`. The sign/verify entry points already refuse a
 * non-string list entry earlier, in `assertCoveredComponentsShape`,
 * so this guard only fires for a caller that imports the helper
 * directly (or for `assertNoDuplicateCoveredComponents`, which
 * assumes the list shape was checked first). (Backlog #1381.)
 */
export function coveredComponentKey(entry: unknown): string {
  if (typeof entry !== "string")
    throw new Error(
      `coveredComponentKey: "entry" must be a string, got ${entry === null ? "null" : typeof entry}`,
    );
  const input = entry.trim();
  const semi = input.indexOf(";");
  let base = (semi === -1 ? input : input.slice(0, semi)).trim().toLowerCase();
  if (base.length >= 2 && base.startsWith('"') && base.endsWith('"'))
    base = base.slice(1, -1);
  if (semi === -1) return base;
  const params = input
    .slice(semi + 1)
    .split(";")
    .map((p) => {
      const eq = p.indexOf("=");
      const name = (eq === -1 ? p : p.slice(0, eq)).trim().toLowerCase();
      return eq === -1 ? name : `${name}=${p.slice(eq + 1).trim()}`;
    })
    .join(";");
  return `${base};${params}`;
}

/**
 * Whether any covered component binds this message's own `content-digest`
 * header, so `signRequest` must compute it before building the base
 * (backlog #1271). Component ids arrive with their parameters attached
 * (`content-digest;bs`, `content-digest;sf`, `content-digest;key="sha-512"`,
 * … — see `parseComponentIds`), so the match is by base name, the part
 * before the first `;`, case-insensitively — the same base-name idiom as
 * the `requiredComponents` coverage check (backlog #1267). The value
 * parameters (`;bs`, `;sf`, `;key="…"`) only change how the header value
 * enters the signature base, so they still need the header computed;
 * `;req` and `;tr` redirect the binding to the associated request and
 * to the trailers respectively, so they never trigger the computation —
 * a `;req`/`;tr` coverage without its target keeps its existing
 * fail-fast error instead of silently minting a header the base ignores.
 * Any other parameter (`;zz`, `;name`, …) never triggers it either:
 * the parameter is not one the library knows binds this message's
 * header, so the downstream parser still reports it as unsupported
 * instead of the computation masking it with a no-body error.
 */
function coversOwnContentDigest(covered: readonly string[]): boolean {
  return covered.some((entry) => {
    const [base, ...params] = entry.toLowerCase().split(";");
    if ((base ?? "").trim() !== "content-digest") return false;
    return params.every((p) => {
      const name = p.trim().split("=")[0]?.trim();
      return name === "bs" || name === "sf" || name === "key";
    });
  });
}

/**
 * True when the covered list binds `@status`, by base name — so
 * `"@status"`, `"@STATUS"`, and `"@status";req` all count (the
 * `;req` form still names the response's own status, it only
 * reroutes the *other* components). RFC 9421 §2.2.9: "@status" MUST
 * NOT be used in a request message, so `signRequestCore` refuses
 * any list this matches when `allowStatus` is false, while
 * `signResponse` passes `allowStatus: true` through the same core.
 */
function coversStatus(covered: readonly string[]): boolean {
  return covered.some(
    (entry) => (entry.toLowerCase().split(";")[0] ?? "").trim() === "@status",
  );
}

/**
 * Fail fast on a malformed `coveredComponents` list, before the
 * signature base is built and before any crypto runs. Without this,
 * a JS caller passing a non-array (`"content-digest"`) or a
 * non-string entry (`[123]`, `[null]`) reaches
 * `covered.map((c) => c.toLowerCase())` / `coveredComponentKey`
 * and surfaces as a bare `TypeError: c.toLowerCase is not a
 * function` — a crash in library internals, not a configuration
 * error in this entry point's own words. Both entry points call
 * this first: `signRequest` directly, `signResponse` before its
 * own duplicate guard (its delegation to `signRequest` would
 * otherwise arrive too late — the response-side duplicate check
 * runs first and would throw the same bare `TypeError`).
 * `addSignature` / `addResponseSignature` inherit it through
 * `signRequest` / `signResponse`.
 */
export function assertCoveredComponentsShape(
  caller: "signRequest" | "signResponse",
  covered: unknown,
): asserts covered is string[] {
  if (!Array.isArray(covered))
    throw new Error(
      `${caller}: "coveredComponents" must be an array of component identifiers`,
    );
  for (let i = 0; i < covered.length; i++) {
    const entry = covered[i];
    if (typeof entry !== "string" || entry.length === 0)
      throw new Error(
        `${caller}: coveredComponents[${i}] must be a non-empty string, got ${typeof entry}`,
      );
  }
}

/**
 * Fail fast on a repeated covered component, before the signature
 * base is built and before any crypto runs. Without this,
 * `["@method", "@method"]` mints a base with the `@method` line
 * twice; the verifier applies the same identity at parse time and
 * rejects it as `MALFORMED_SIGNATURE_INPUT` (backlog #1001), so
 * this guard keeps the signer from minting signatures its own
 * verifier refuses. Callers must run
 * `assertCoveredComponentsShape` first: this helper assumes every
 * entry is a non-empty string and would throw a bare `TypeError`
 * on anything else. `signResponse` calls this
 * with its own name (it delegates the actual signing to
 * `signRequest`, so the message names the entry point the caller
 * used); `addSignature` / `addResponseSignature` inherit the
 * guard through `signRequest` / `signResponse`.
 */
export function assertNoDuplicateCoveredComponents(
  caller: "signRequest" | "signResponse",
  covered: string[],
): void {
  const seen = new Set<string>();
  for (const entry of covered) {
    const key = coveredComponentKey(entry);
    if (seen.has(key))
      throw new Error(
        `${caller}: coveredComponents must not repeat a component, got ${JSON.stringify(entry)} twice`,
      );
    seen.add(key);
  }
}

/**
 * The `SignOptions` field names, kept as a data list so the
 * fail-closed unknown-option check below (and the response-side
 * `SignResponseOptions` allowlist, which is this list plus
 * `"request"`) can never drift from the interface: add a field to
 * `SignOptions` and add its name here in the same commit.
 */
export const SIGN_OPTION_KEYS: readonly string[] = [
  "keyId",
  "alg",
  "key",
  "created",
  "expires",
  "expiresInSec",
  "label",
  "nonce",
  "autoNonce",
  "tag",
  "signatureAgent",
  "coveredComponents",
  "contentDigestAlg",
  "structuredFieldTypes",
];

/**
 * Fail-closed unknown-option check, shared by every sign / verify
 * entry point (backlog #1251): reject an options object carrying a
 * key the entry point never reads, before any other validation runs.
 * A misspelled freshness key (`maxSignatureAge` for
 * `maxSignatureAgeSec`, `requireNonces` for `requireNonce`) would
 * otherwise be silently ignored while the caller believes the safety
 * check is on — exactly the footgun the constructor unknown-option
 * rejection (escrow #548) guards against, except here the dropped
 * option is a security check, not ordinary configuration. `caller`
 * names the entry point in the thrown message, so the error points
 * at the function the caller actually used. The check reads only
 * the object's own enumerable keys; an option set to `undefined`
 * still counts as present (a caller that typed the key meant it).
 */
export function assertNoUnknownOptions(
  opts: object,
  allowed: readonly string[],
  caller: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(opts)) {
    if (!allowedSet.has(key))
      throw new Error(
        `invalid ${caller} options: unknown option "${key}"`,
      );
  }
}

/**
 * `created`/`expires` are Unix seconds on the wire, and the verifier's
 * `signature-input` parser rejects any non-integer timestamp as
 * MALFORMED_SIGNATURE_INPUT (it no longer silently truncates `1759.5`
 * to `1759`). Reject anything else here so the signer can never emit a
 * timestamp the verifier would refuse. Negative values are rejected too:
 * a `created` before the Unix epoch can never be fresh, so without an
 * `expires` it would verify as a signature that never expires, and an
 * `expires` before the epoch is expired at birth in disguise (the
 * `expires < created` check alone cannot catch `created: -5,
 * expires: -5`, which it passes as equal).
 */
function assertTimestamp(name: "created" | "expires", value: number): void {
  if (!Number.isInteger(value))
    throw new Error(
      `signRequest: "${name}" must be an integer number of Unix seconds, got ${value}`,
    );
  if (value < 0)
    throw new Error(
      `signRequest: "${name}" must be a non-negative integer number of Unix seconds, got ${value}`,
    );
}

/**
 * The label becomes a dictionary member key in the `signature-input` /
 * `signature` headers. `listSignatureLabels` splits members on top-level
 * commas and matches keys against a token shape, so a label containing a
 * comma or a space would emit a header the verifier's own multi-label path
 * (`verifyAllLabels`) reports as MALFORMED_SIGNATURE_INPUT. Reject anything
 * that is not a token the library can parse back.
 *
 * The shape is the RFC 8941 token shape used by RFC 9421 dictionaries,
 * minus `:` `/` and a leading `*`: this library's dictionary parser
 * (`listSignatureLabels`) cannot split members whose keys contain those
 * characters, so accepting them here would mint signatures
 * `verifyAllLabels` cannot read back. Labels like `sig1`, `merchant-1`,
 * or `gateway.key_sig` are accepted.
 *
 * `caller` names the entry point in the thrown message, so a malformed
 * label is attributed to the function the caller actually used:
 * `signRequest` (the default, also inherited by `signResponse` through
 * delegation), or the append entry points `addSignature` /
 * `addResponseSignature`, which check the shape themselves before
 * delegating so the error never names the inner `signRequest`.
 *
 * A non-string label is rejected with the same named token error,
 * never coerced: `LABEL_TOKEN_RE.test(null)` would coerce `null` to
 * the string `"null"`, which matches the token shape, so without the
 * type check a caller passing `null` (typically an unassigned
 * variable) would silently sign under the default `sig1` label.
 * (Backlog #1380.)
 */
const LABEL_TOKEN_RE = /^[A-Za-z][A-Za-z0-9!#$%&'*+\-.^_`|~]*$/;
export function assertLabelShape(
  label: unknown,
  caller: "signRequest" | "addSignature" | "addResponseSignature" = "signRequest",
): asserts label is string {
  if (typeof label !== "string" || !LABEL_TOKEN_RE.test(label))
    throw new Error(
      `${caller}: "label" must be an RFC 9421 token (start with a letter, then letters, digits, or one of !#$%&'*+-.^_\`|~ — no commas, spaces, colons, or slashes), got "${label}"`,
    );
}

/**
 * Fail fast on an over-long sign-side identifier (see
 * `MAX_TAG_LENGTH` / `MAX_NONCE_LENGTH` / `MAX_KEY_ID_LENGTH`).
 * The name in the message is the `SignOptions` field name.
 *
 * A non-string value is rejected with a named configuration error
 * first, never dereferenced: reading `.length` off `null` would throw
 * a bare `TypeError` (`Cannot read properties of null`). The wording
 * follows the length error below, with the field named.
 * (Backlog #1380.)
 */
function assertSignParamLength(
  name: "tag" | "nonce" | "keyId",
  value: unknown,
  max: number,
): asserts value is string {
  if (typeof value !== "string")
    throw new Error(
      `signRequest: "${name}" must be a string, got ${value === null ? "null" : typeof value}`,
    );
  if (value.length > max)
    throw new Error(
      `signRequest: "${name}" must be at most ${max} characters, got ${value.length}`,
    );
}

/**
 * Whether `alg` names an algorithm this library implements (the
 * `SignAlg` union). Algorithm names are matched exactly — no case
 * folding: a wire or caller value of `"ED25519"` is not `"ed25519"`
 * and is unsupported, the same verdict the verify side reaches for a
 * miscased wire `alg` (`UNSUPPORTED_ALG`). Kept next to the dispatch
 * chain below so the three listings (union, guard, dispatch) drift
 * together, never apart.
 */
function isSupportedAlg(alg: string): alg is SignAlg {
  return (
    alg === "ed25519" ||
    alg === "hmac-sha256" ||
    alg === "hmac-sha512" ||
    alg === "ecdsa-p256-sha256" ||
    alg === "ecdsa-p384-sha384" ||
    alg === "ecdsa-p521-sha512" ||
    alg === "rsa-pss-sha512" ||
    alg === "rsa-v1_5-sha256"
  );
}

/**
 * Sign an HTTP request per RFC 9421. Returns a copy of the request with
 * `Signature-Input`, `Signature` (and `Content-Digest` when the body is
 * covered) headers attached. The input request is not mutated.
 *
 * This is the shared signing core behind `signRequest` and
 * `signResponse`: `allowStatus` is `false` for requests and `true`
 * for responses. Not re-exported from the package index — callers
 * sign requests with `signRequest` and responses with `signResponse`;
 * `addSignature` / `addResponseSignature` inherit the same split
 * through them.
 *
 * Fail-fast configuration errors (thrown, not embedded in the signature):
 * - `coveredComponents: []` signs nothing, so it is rejected;
 * - a covered component listed twice (same identifier after
 *   lowercasing the base and parameter names, parameters included —
 *   `"@method"` + `"@method"`, or `"@method";req` + `"@METHOD";REQ`)
 *   is rejected: it would mint a base with the identical line twice,
 *   a silent non-standard signature the verifier also rejects as
 *   `MALFORMED_SIGNATURE_INPUT` (backlog #1001). `"@method"` +
 *   `"@method";req` is NOT a
 *   duplicate — `;req` reroutes the component to the associated
 *   request, so the two bind different values;
 * - `"@status"` covered in a request signature is rejected
 *   (RFC 9421 §2.2.9: "@status" MUST NOT be used in a request
 *   message) — matched by base name, so `"@STATUS"` and
 *   `"@status";req` are refused the same way. Only the response-side
 *   entry point (`signResponse`, `allowStatus: true`) may mint a
 *   signature covering it; `addSignature` inherits the refusal
 *   through `signRequest`;
 * - `created` / `expires` must be non-negative finite integers (Unix
 *   seconds) — the verifier's `signature-input` parser only recognizes
 *   integer values, so a fractional timestamp would silently diverge
 *   between signer and verifier, and a negative one is before the Unix
 *   epoch (a negative `created` with no `expires` would verify as a
 *   signature that never expires);
 * - `expires < created` would mint a signature that is already expired, so
 *   it is rejected (`expires === created` is allowed);
 * - `expiresInSec` is the relative form of `expires` (wire `expires` =
 *   `created + expiresInSec`): it must be a positive integer
 *   (0 / negative / fractional / NaN / Infinity are rejected), and it is
 *   mutually exclusive with `expires` — setting both is a configuration
 *   error, because the two would name the same wire parameter;
 * - `nonce: ""` would be emitted yet bypass the replay cache, so it is
 *   rejected;
 * - `autoNonce: true` together with an explicit `nonce` is rejected:
 *   the two would name the same wire parameter, so the signer refuses
 *   to guess which one wins (the same mutual-exclusion shape as
 *   `expires` / `expiresInSec` above);
 * - `tag: ""` would bind the signature to no application protocol, so
 *   it is rejected;
 * - `signatureAgent` must be an absolute `https` URI (a relative URI,
 *   an `http` URI, or a non-string is rejected), and the label must be
 *   a lowercase dictionary key — a member keyed by any other label
 *   shape cannot be read back as a Structured Fields Dictionary. When
 *   set, the signer emits the member into the `Signature-Agent`
 *   header and covers it with `signature-agent;key="<label>"` by
 *   default (unless the caller's covered list already binds the
 *   field); a list already at the 64-component cap refuses the append
 *   rather than minting an unverifiable signature.
 * - `tag` / `nonce` / `keyid` longer than 256 characters
 *   (`MAX_TAG_LENGTH` / `MAX_NONCE_LENGTH` / `MAX_KEY_ID_LENGTH`)
 *   are rejected: all three are short identifiers by nature, and an
 *   over-long value is almost certainly a caller bug. Sign side only —
 *   the verifier applies no per-field cap (RFC 9421 sets none), so a
 *   validly signed longer value from another implementation still
 *   verifies; see the constants above;
 * - more than 64 covered components (`MAX_COVERED_COMPONENTS`, the
 *   same bound the verify-side parser applies) is rejected: the
 *   verifier refuses a longer list with `MALFORMED_SIGNATURE_INPUT`,
 *   so minting one would produce a signature this library itself
 *   cannot verify;
 * - `label` must be an RFC 9421 token the verifier can parse back: commas
 *   and spaces would corrupt the `signature-input` dictionary (the label
 *   is the member key `verifyAllLabels` splits on), and `:`/`/`/leading
 *   `*` are refused because `listSignatureLabels` cannot split members
 *   whose keys contain them.
 * - `contentDigestAlg` must be `"sha-512"` or `"sha-256"` — anything else
 *   would emit a digest the verifier cannot name.
 * - `alg` must name an algorithm this library implements and match
 *   the shape of `key` (ed25519 needs an Ed25519 key, `hmac-*` a secret
 *   key, each `ecdsa-p*-*` the EC key on the matching curve, `rsa-*` an
 *   RSA key) — checked here, before the signature base is built and
 *   before any crypto runs, so a swapped key or alg is a clear
 *   configuration error instead of a cryptic node:crypto complaint.
 *   An unknown `alg` (including the classic downgrade value `"none"`)
 *   is rejected first, as `unsupported alg`, so it is never misreported
 *   as a key mismatch — no key of any shape can sign `"none"`.
 *   `alg: "infer"` instead derives the algorithm from the key's shape
 *   (secret → `hmac-sha256`, ed25519 → `ed25519`, P-256/P-384/P-521 →
 *   the matching `ecdsa-p*-*`, RSA → `rsa-pss-sha512`) and writes the
 *   inferred value into `signature-input`; an unmappable key shape is
 *   a configuration error in its own words.
 *   `signResponse`, `addSignature`, and `addResponseSignature` inherit
 *   these checks through `signRequest` — except the `@status` guard
 *   above, which `signResponse` deliberately bypasses (`allowStatus:
 *   true`) because a response is exactly where `@status` belongs.
 */
export function signRequestCore(
  req: RequestLike,
  opts: SignOptions,
  allowStatus: boolean,
): SignedHttpRequest {
  assertNoUnknownOptions(opts, SIGN_OPTION_KEYS, "signRequest");
  // Only `undefined` falls back to "sig1": `??` would also swallow a
  // `null` label and sign silently under the default, so `null` is
  // passed through for `assertLabelShape` to reject with a named
  // error. (Backlog #1380.)
  const label = opts.label === undefined ? "sig1" : opts.label;
  assertLabelShape(label);
  // A `Signature-Agent` member is keyed by the label, so the label
  // must be a dictionary key and the value an absolute https URI —
  // both fail fast here, before the base is built and before any
  // crypto runs, so a bad member can never reach the wire.
  // `addSignature` repeats these checks in its own name before
  // delegating; `signResponse` inherits this core wording, like every
  // other fail-fast in this function.
  if (opts.signatureAgent !== undefined) {
    assertSignatureAgentLabel(label, "signRequest");
    assertSignatureAgentUri(opts.signatureAgent, "signRequest");
  }
  // A `null` key is a caller mistake, not a missing key: without this
  // guard the alg/key-shape checks below would reject it in a helper's
  // words (`algMatchesKeyShape: expected a KeyObject, got null`) — or,
  // for an explicit alg, the key would reach the crypto dispatch —
  // instead of this entry point rejecting it in its own words. The
  // guard runs before any key use, so a `null` key never reaches the
  // signature base. `signResponse` inherits it through delegation.
  // (Backlog #1382.)
  if (opts.key === null)
    throw new Error(
      "signRequest: `key` must be a KeyObject, got null",
    );
  const created = opts.created ?? Math.floor(Date.now() / 1000);
  assertTimestamp("created", created);
  // `expires` and `expiresInSec` name the same wire parameter two
  // ways — absolute vs relative — so accepting both would leave the
  // signer guessing which one wins. Refuse the combination outright
  // (checked before either value is used, so the input request is
  // left untouched).
  if (opts.expires !== undefined && opts.expiresInSec !== undefined)
    throw new Error(
      'signRequest: "expires" and "expiresInSec" are mutually exclusive; pass an absolute expiry or a relative one, not both',
    );
  // A relative expiry is a duration, so it must be a positive whole
  // number of seconds: 0 would mint a signature expired at birth,
  // a negative or fractional value has no meaning, and NaN/Infinity
  // are not durations at all. Validated here, before the base is
  // built, so a bad value can never reach the wire.
  if (opts.expiresInSec !== undefined) {
    if (!Number.isInteger(opts.expiresInSec) || opts.expiresInSec <= 0)
      throw new Error(
        `signRequest: "expiresInSec" must be a positive integer number of seconds, got ${opts.expiresInSec}`,
      );
  }
  // The wire parameter is always absolute: a relative expiry is
  // resolved against `created` (explicit or defaulted to now) right
  // here, so everything downstream — the base, the params, the
  // verifier — sees the same absolute `expires` either way.
  const expires =
    opts.expiresInSec !== undefined
      ? created + opts.expiresInSec
      : opts.expires;
  if (expires !== undefined) {
    assertTimestamp("expires", expires);
    if (expires < created)
      throw new Error(
        `signRequest: "expires" (${expires}) must not be earlier than "created" (${created}); the signature would be expired at birth`,
      );
  }
  // `autoNonce` and an explicit `nonce` name the same wire parameter
  // two ways — generated vs caller-supplied — so accepting both would
  // leave the signer guessing which one wins. Refuse the combination
  // outright (checked before either value is used, so the input
  // request is left untouched). Only the literal `true` counts: a
  // non-boolean value never silently activates generation.
  if (opts.autoNonce === true && opts.nonce !== undefined)
    throw new Error(
      'signRequest: "nonce" and "autoNonce" are mutually exclusive; pass an explicit nonce or autoNonce: true, not both',
    );
  // The nonce that actually goes on the wire: a fresh UUID v4 when the
  // caller opted into automatic generation, the caller's own value
  // otherwise. The generated value is 36 characters, far inside
  // MAX_NONCE_LENGTH, and is covered by the signature exactly like an
  // explicit nonce — the verifier echoes it on VerifyResult.nonce and
  // the replay cache records it.
  const nonce = opts.autoNonce === true ? randomUUID() : opts.nonce;
  // An empty-string nonce would be emitted into signature-input yet
  // silently bypass the verify-side replay cache (which skips empty
  // nonces) — fail fast rather than minting a signature that looks
  // replay-protected but isn't.
  if (opts.nonce !== undefined && opts.nonce === "")
    throw new Error(
      'signRequest: "nonce" must not be an empty string; the replay cache skips empty nonces, so this would bypass replay protection',
    );
  // An empty-string tag binds the signature to no application protocol
  // at all — fail fast rather than minting a signature that looks
  // protocol-bound but isn't.
  if (opts.tag !== undefined && opts.tag === "")
    throw new Error(
      'signRequest: "tag" must not be an empty string; an empty tag binds the signature to no application protocol',
    );
  // An empty-string keyId would be emitted as `keyid=""` yet the
  // verifier treats an empty keyid exactly like a missing one
  // (keyResolver reports KEY_RESOLUTION_FAILED, expectedKeyId reports
  // KEYID_MISMATCH) — fail fast rather than minting a signature no
  // key-resolution flow can ever resolve.
  if (opts.keyId !== undefined && opts.keyId === "")
    throw new Error(
      'signRequest: "keyId" must not be an empty string; an empty keyid cannot be resolved',
    );
  // Over-long identifiers fail fast for the same reason as the empty
  // checks above: tag/nonce/keyid are short identifiers, and a value
  // past 256 characters is almost certainly a caller bug. Checked
  // here, before the base is built, so the input request is left
  // untouched. Sign side only — the verifier applies no per-field cap
  // (see MAX_TAG_LENGTH).
  if (opts.keyId !== undefined)
    assertSignParamLength("keyId", opts.keyId, MAX_KEY_ID_LENGTH);
  if (nonce !== undefined)
    assertSignParamLength("nonce", nonce, MAX_NONCE_LENGTH);
  if (opts.tag !== undefined)
    assertSignParamLength("tag", opts.tag, MAX_TAG_LENGTH);
  // `undefined` means "use the default list"; an explicit `null`
  // is a caller mistake, not a request for the default — it must
  // reach the shape guard below instead of being swallowed by `??`.
  let covered =
    opts.coveredComponents === undefined
      ? defaultCoveredComponents(req.body !== undefined)
      : opts.coveredComponents;
  // Shape first: a non-array or a non-string entry would otherwise
  // crash `covered.map((c) => c.toLowerCase())` below (or the
  // duplicate guard) with a bare TypeError instead of a
  // configuration error in this entry point's own words. Runs
  // before the empty-list, length, and duplicate checks so a
  // malformed list is never misreported as one of those.
  assertCoveredComponentsShape("signRequest", covered);
  if (covered.length === 0)
    throw new Error(
      'signRequest: "coveredComponents" must cover at least one component; an empty list would sign nothing',
    );
  // The verify-side parser refuses a longer list with
  // MALFORMED_SIGNATURE_INPUT (see MAX_COVERED_COMPONENTS), so
  // minting one would produce a signature this library itself
  // cannot verify — refuse it here, in the same words, before the
  // base is built.
  if (covered.length > MAX_COVERED_COMPONENTS)
    throw new Error(
      `signRequest: too many covered components: ${covered.length} (max ${MAX_COVERED_COMPONENTS})`,
    );
  assertNoDuplicateCoveredComponents("signRequest", covered);
  // A `Signature-Agent` member MUST be signed as a component (Web Bot
  // Auth draft §5.2.1), so the signer appends the member selection
  // `signature-agent;key="<label>"` to the covered list — unless the
  // caller's explicit list already binds the field (bare, `;sf`, or
  // another member selection), in which case the caller's choice
  // stands. (Covered components are unquoted field names in this
  // library's API — `content-type`, not `"content-type"` — the
  // serializer quotes the field name when it writes the
  // `signature-input` header, where the component reads
  // `"signature-agent";key="<label>"`.) The append runs after the
  // shape / empty / length / duplicate checks above, so a
  // caller-supplied list is still validated on its own terms first; a
  // list already at the 64-component cap cannot grow, and the signer
  // refuses rather than minting a signature its own verifier would
  // reject as MALFORMED_SIGNATURE_INPUT. The reassignment (never a
  // push) keeps the caller's options array unmutated when `covered`
  // aliases it.
  if (
    opts.signatureAgent !== undefined &&
    !coversSignatureAgentComponent(covered)
  ) {
    if (covered.length >= MAX_COVERED_COMPONENTS)
      throw new Error(
        `signRequest: "signatureAgent" requires covering "signature-agent";key="${label}" but the covered list is already at the ${MAX_COVERED_COMPONENTS}-component limit`,
      );
    covered = [...covered, `signature-agent;key="${label}"`];
  }
  // RFC 9421 §2.2.9: "@status" MUST NOT be used in a request
  // message. A request-side signature covering it would mint exactly
  // the forbidden shape, so refuse it here — before the base is
  // built and before any crypto runs — in this entry point's own
  // words. The response side passes `allowStatus: true` into this
  // same core; `addSignature` inherits the refusal through the
  // public `signRequest` wrapper below.
  if (!allowStatus && coversStatus(covered))
    throw new Error(
      'signRequest: "@status" must not be covered in a request signature (RFC 9421 §2.2.9: "@status" MUST NOT be used in a request message); sign the response with signResponse instead',
    );
  const digestAlg = opts.contentDigestAlg ?? "sha-512";
  assertContentDigestAlg(digestAlg);
  assertStructuredFieldTypes(opts.structuredFieldTypes, "signRequest");
  // Fail fast on an alg/key mismatch before the signature base is
  // built or any crypto runs: without this, an RSA key paired with
  // `alg: "ed25519"` (or any other swapped pair) surfaces as a
  // cryptic node:crypto error that says nothing about which of the
  // two is wrong. The shape predicate is shared with the verify
  // side (`keys.algMatchesKeyShape`), so the two sides can never
  // disagree about which alg goes with which key.
  //
  // `alg: "infer"` resolves the algorithm from the key's shape first,
  // through the shared `keys.inferAlgFromKeyShape` mapping — the same
  // mapping the verify side applies under `algFallback: "infer"`.
  // The inferred value is what goes into `signature-input` and the
  // crypto dispatch below, so the wire shape is identical to naming
  // the algorithm outright. An unmappable key shape is a configuration
  // error in this entry point's own words, thrown here, before the
  // base is built.
  //
  // An unknown `alg` is rejected before the shape check, in its own
  // words: the predicate returns false for every unknown value, so
  // without this guard `alg: "none"` would be misreported as
  // "incompatible with the key" — and the `unsupported alg` branch at
  // the end of the crypto dispatch below could never be reached by an
  // unknown value. That branch stays as the exhaustiveness guard (see
  // below): it is unreachable today, and exists so a future algorithm
  // added to `SignAlg` without a dispatch branch fails loudly instead
  // of proceeding with an unassigned signature — and so TypeScript's
  // definite-assignment analysis holds.
  let alg: SignAlg;
  if (opts.alg === "infer") {
    try {
      alg = inferAlgFromKeyShape(opts.key);
    } catch {
      throw new Error(
        `signRequest: alg "infer" cannot infer an algorithm for ${describeKey(opts.key)} — supported key shapes are secret keys (hmac-sha256), ed25519 keys, P-256 (prime256v1) EC keys, P-384 (secp384r1) EC keys, P-521 (secp521r1) EC keys, and RSA keys (rsa-pss-sha512)`,
      );
    }
  } else {
    alg = opts.alg;
  }
  if (!isSupportedAlg(alg))
    throw new Error(`signRequest: unsupported alg "${opts.alg}"`);
  if (!algMatchesKeyShape(alg, opts.key))
    throw new Error(
      `signRequest: alg "${alg}" is incompatible with the key (${describeKey(opts.key)}) — pass a key of the matching type for the algorithm`,
    );

  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined) continue;
    headers[k] = Array.isArray(v) ? joinHeaderValues(v) : v;
  }
  if (coversOwnContentDigest(covered)) {
    if (req.body === undefined)
      throw new Error('content-digest is covered but the request has no body');
    headers["content-digest"] = contentDigest(req.body, digestAlg);
  }
  if (opts.signatureAgent !== undefined) {
    // The member is emitted here, before the signature base is built,
    // so the `signature-agent;key="<label>"` component (appended to
    // `covered` above, or supplied by the caller) resolves against the
    // value that actually goes on the wire. An existing header — the
    // multi-label case, where an earlier `signRequest` already put
    // another label's member here — gains this label's member
    // alongside it; a same-label member or a non-dictionary value is
    // a configuration error (see `appendSignatureAgentMember`). The
    // header is (re)set under the lowercase name, dropping any
    // differently-cased twin, so the record never carries two keys
    // for one field.
    const existingKey = Object.keys(headers).find(
      (k) => k.toLowerCase() === "signature-agent",
    );
    const existingValue =
      existingKey === undefined ? undefined : headers[existingKey];
    if (existingKey !== undefined) delete headers[existingKey];
    headers["signature-agent"] = appendSignatureAgentMember(
      existingValue,
      label,
      opts.signatureAgent,
      "signRequest",
    );
  }

  // `keyid` is an optional RFC 9421 parameter: only emit it when the caller
  // supplies one, so the wire shape is identical to what a keyid-less
  // signer would produce.
  const params: SignatureParams = { created, alg };
  if (opts.keyId !== undefined) params.keyid = opts.keyId;
  if (expires !== undefined) params.expires = expires;
  if (nonce !== undefined) params.nonce = nonce;
  if (opts.tag !== undefined) params.tag = opts.tag;

  const signingInput: RequestLike = {
    method: req.method,
    url: req.url,
    headers,
    body: req.body,
    status: req.status,
    request: req.request,
    trailers: req.trailers,
    // Carried through so a covered "@request-target" signs the
    // caller's explicit override, not the origin-form reconstruction:
    // dropping it here would mint a signature the verifier (seeing
    // the override) could never match.
    requestTarget: req.requestTarget,
  };
  const base = buildSignatureBase(covered, signingInput, params, {
    ...(opts.structuredFieldTypes !== undefined
      ? { structuredFieldTypes: opts.structuredFieldTypes }
      : {}),
  });

  let sig: Buffer;
  if (alg === "ed25519") {
    sig = edSign(null, Buffer.from(base, "utf8"), opts.key);
  } else if (alg === "ecdsa-p256-sha256") {
    // RFC 9421 §3.3.4: the signature value is the raw concatenation of
    // the ECDSA integers r and s, each padded to 32 octets (64 octets
    // total) — NOT the DER encoding node:crypto emits by default.
    // `dsaEncoding: "ieee-p1363"` selects exactly that raw form, and
    // verifyRequest consumes it with the same option. There is no DER
    // fallback on either side: DER signatures minted by earlier
    // versions of this library are rejected (see CHANGELOG).
    sig = createSign("sha256")
      .update(base, "utf8")
      .sign({ key: opts.key, dsaEncoding: "ieee-p1363" });
  } else if (alg === "ecdsa-p384-sha384") {
    // RFC 9421 §3.3.5: the signature value is the raw concatenation of
    // the ECDSA integers r and s, each padded to 48 octets (96 octets
    // total) — NOT the DER encoding node:crypto emits by default.
    // `dsaEncoding: "ieee-p1363"` selects exactly that raw form, and
    // verifyRequest consumes it with the same option. The limb width is
    // the only difference from the P-256 branch above (32 octets), and
    // the two widths are pinned separately on both sides so a P-256
    // signature can never be re-read as P-384 or vice versa.
    sig = createSign("sha384")
      .update(base, "utf8")
      .sign({ key: opts.key, dsaEncoding: "ieee-p1363" });
  } else if (alg === "ecdsa-p521-sha512") {
    // RFC 9421 §3.3.6: the signature value is the raw concatenation of
    // the ECDSA integers r and s, each padded to 66 octets (132 octets
    // total) — NOT the DER encoding node:crypto emits by default.
    // `dsaEncoding: "ieee-p1363"` selects exactly that raw form, and
    // verifyRequest consumes it with the same option. The limb width is
    // the only difference from the P-384 branch above (48 octets), and
    // the three EC widths are pinned separately on both sides so a
    // signature from one curve can never be re-read as another's.
    sig = createSign("sha512")
      .update(base, "utf8")
      .sign({ key: opts.key, dsaEncoding: "ieee-p1363" });
  } else if (alg === "rsa-v1_5-sha256") {
    // RFC 9421 §3.3.2: RSASSA-PKCS1-v1_5 with SHA-256. v1.5 padding is
    // deterministic — the same base and key always produce the same
    // signature bytes (unlike PSS). The key-shape/modulus check runs
    // first so a non-RSA key or a sub-2048-bit modulus is a clear
    // configuration error rather than a node:crypto complaint.
    assertRsaModulusLength(opts.key, 'signRequest: alg "rsa-v1_5-sha256"');
    sig = createSign("sha256")
      .update(base, "utf8")
      .sign({ key: opts.key, padding: constants.RSA_PKCS1_PADDING });
  } else if (alg === "rsa-pss-sha512") {
    // RFC 9421 §3.3.1: RSASSA-PSS-SIGN with SHA-512, MGF1 with SHA-512,
    // and a fixed 64-byte salt. PSS is probabilistic — the same base
    // signs to a different byte string every time, so verifiers must
    // re-verify, never re-sign-and-compare.
    // The key-shape/modulus check runs first, exactly as in the
    // rsa-v1_5-sha256 branch above: a non-RSA key or a sub-2048-bit
    // modulus is a clear configuration error rather than a node:crypto
    // complaint. Without it a 1024-bit key fails inside createSign
    // with a raw OpenSSL "data too large for key size" (SHA-512 +
    // 64-byte salt does not fit a 128-byte modulus), while a 1536-bit
    // key silently mints a sub-floor signature the verifier would
    // also accept — a 1024-bit RSA PSS signature is not "as trusted
    // as" a 2048-bit one.
    assertRsaModulusLength(opts.key, 'signRequest: alg "rsa-pss-sha512"');
    sig = createSign("sha512")
      .update(base, "utf8")
      .sign({
        key: opts.key,
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: 64,
      });
  } else if (alg === "hmac-sha256") {
    // Fail fast on weak secrets: a short key must never silently mint
    // signatures the verifier would also (correctly) refuse to check.
    assertHmacSecretLength(opts.key);
    sig = createHmac("sha256", opts.key).update(base, "utf8").digest();
  } else if (alg === "hmac-sha512") {
    // SHA-512 twin of the hmac-sha256 branch above. The floor is paired
    // with the algorithm (RFC 2104 §3: the key SHOULD be at least as long
    // as the hash output; sha-512 → 64 bytes), so a secret that is only
    // adequate for hmac-sha256 is rejected here on both sides.
    assertHmacSecretLength(opts.key, "hmac-sha512");
    sig = createHmac("sha512", opts.key).update(base, "utf8").digest();
  } else {
    // Exhaustiveness guard, unreachable today: the `isSupportedAlg`
    // check above rejects every unknown value before the base is built,
    // and the branches above cover all eight `SignAlg` members. Kept
    // (rather than deleted) so a future algorithm added to the union
    // without a branch here fails loudly instead of proceeding with an
    // unassigned signature — and so TypeScript accepts `sig` as
    // definitely assigned.
    throw new Error(`unsupported alg "${alg}"`);
  }

  headers["signature-input"] = signatureInputValue(label, covered, params);
  headers["signature"] = `${label}=:${sig.toString("base64")}:`;

  return {
    method: req.method,
    url: req.url,
    headers,
    body: req.body,
    ...(req.status !== undefined ? { status: req.status } : {}),
    ...(req.request !== undefined ? { request: req.request } : {}),
    ...(req.trailers !== undefined ? { trailers: req.trailers } : {}),
    ...(req.requestTarget !== undefined
      ? { requestTarget: req.requestTarget }
      : {}),
    // Detached copy of the list actually written to signature-input:
    // the caller must not be able to rewrite the signer's record of
    // what was covered by mutating the returned array, and the
    // returned array must not alias the caller's options array.
    coveredComponents: [...covered],
  };
}

/**
 * Sign an HTTP request per RFC 9421. The request-side entry point
 * over `signRequestCore` (`allowStatus: false`): covering `"@status"`
 * is refused here, because RFC 9421 §2.2.9 forbids it in a request
 * message — sign the response with `signResponse` instead. The full
 * fail-fast contract lives on `signRequestCore` above.
 *
 * A `null` / non-object `req` or `opts` is a caller bug and throws a
 * named `Error` (`signRequest: req/opts must be an object`) here,
 * before any option check runs — `assertNoUnknownOptions` would
 * otherwise dereference a `null` `opts` into a bare `TypeError`.
 */
export function signRequest(
  req: RequestLike,
  opts: SignOptions,
): SignedHttpRequest {
  assertObjectParam("signRequest", "req", req);
  assertObjectParam("signRequest", "opts", opts);
  // The signing core copies `req.headers` with `Object.entries`
  // before any component resolution touches `getHeader`, so a `null`
  // headers map needs its own guard here — otherwise it would still
  // escape as a bare `TypeError` (backlog #1344).
  assertObjectParam("signRequest", "headers", req.headers);
  return signRequestCore(req, opts, false);
}

/**
 * Append a second party's signature to an already-signed request,
 * producing a genuine multi-label RFC 9421 §2.4 dictionary — the
 * sign-side twin of `verifyAllLabels`. The canonical use case is
 * multi-party payment flows: a merchant signs with its own key (e.g.
 * ed25519), then a payment gateway appends its own signature (e.g. hmac)
 * without touching the merchant's entries.
 *
 * The second signature base is built over the original message content
 * (the existing `signature-input` / `signature` headers are stripped
 * before signing), so both parties sign the same request components.
 * Parameters, covered components, key id, and nonce are taken from
 * `opts` exactly as `signRequest` would apply them; `opts.label` names
 * the appended entry (defaults to `"sig1"` like `signRequest`).
 *
 * One Content-Digest header constraint: a request carries a single
 * `content-digest` header, and every label's signature base covers the
 * wire value. If the existing request already has one, the second
 * signature is built with the same digest algorithm — the algorithm of
 * the existing header wins over `opts.contentDigestAlg` (an explicitly
 * contradictory choice is a configuration error), and an existing header
 * whose digest algorithm this library cannot emit is a configuration
 * error too. Without this, the appended signature's base would cover a
 * value that is never on the wire and `verifyAllLabels` would reject it.
 *
 * Fail-fast configuration errors (thrown, never embedded):
 * - the input has no `signature-input`/`signature` headers (nothing to
 *   append to — call `signRequest` first);
 * - the existing `signature-input` header is malformed;
 * - `opts.label` is empty, not an RFC 9421 token, or already present in
 *   the request (RFC 9421 dictionary labels must be unique). A malformed
 *   label is rejected here, naming `addSignature`, before any crypto
 *   runs — the delegated `signRequest` never sees it.
 *
 * The input request is not mutated; a new `SignedHttpRequest` is
 * returned.
 *
 * A `null` / non-object `signedReq` or `opts` is a caller bug and throws
 * a named `Error` (`addSignature: signedReq/opts must be an object`)
 * here, before any option check runs — `assertNoUnknownOptions` would
 * otherwise dereference a `null` `opts` into a bare `TypeError`, and
 * the header scan below would dereference a `null` message the same
 * way. The headers map carries its own guard for the same reason: the
 * scan copies it with `Object.entries` before anything else touches
 * it. (Backlog #1353, same `assertObjectParam` as the #1344 entry
 * points.)
 */
export function addSignature(
  signedReq: SignedHttpRequest,
  opts: SignOptions,
): SignedHttpRequest {
  assertObjectParam("addSignature", "signedReq", signedReq);
  assertObjectParam("addSignature", "opts", opts);
  assertObjectParam("addSignature", "headers", signedReq.headers);
  assertNoUnknownOptions(opts, SIGN_OPTION_KEYS, "addSignature");
  // Only `undefined` falls back to "sig1" (see `signRequestCore`):
  // a `null` label must reach `assertLabelShape` and be rejected with
  // a named error, not silently sign under the default. The empty
  // check only runs on strings, so a non-string label never throws a
  // bare `TypeError` reading `.length`. (Backlog #1380.)
  const label = opts.label === undefined ? "sig1" : opts.label;
  if (typeof label === "string" && label.length === 0)
    throw new Error('addSignature: "label" must be a non-empty string');
  assertLabelShape(label, "addSignature");
  // Name this entry point in the error, like the label check above:
  // the delegated `signRequest` would otherwise report the same
  // problem in its own name, after the existing-signature scan.
  if (opts.signatureAgent !== undefined) {
    assertSignatureAgentLabel(label, "addSignature");
    assertSignatureAgentUri(opts.signatureAgent, "addSignature");
  }

  let existingInput: string | undefined;
  let existingSig: string | undefined;
  for (const [k, v] of Object.entries(signedReq.headers)) {
    const lower = k.toLowerCase();
    if (lower === "signature-input") existingInput = v;
    else if (lower === "signature") existingSig = v;
  }
  if (existingInput === undefined || existingSig === undefined)
    throw new Error(
      "addSignature: the request has no signature-input/signature headers; sign it with signRequest first",
    );

  let labels: string[];
  try {
    labels = listSignatureLabels(existingInput);
  } catch (e) {
    throw new Error(
      `addSignature: existing signature-input header is malformed (${(e as Error).message})`,
    );
  }
  if (labels.includes(label))
    throw new Error(
      `addSignature: label "${label}" is already present; every signature must use a distinct label`,
    );

  // Strip the signature dictionaries so the second base is computed over
  // the original message content, exactly as the first signature was.
  // Covered components are honored from the stripped set, so a caller
  // explicitly covering "signature-input"/"signature" signs the original
  // request minus its own (not yet appended) entry — dictionaries are
  // never re-signed after the fact.
  const unsignedHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(signedReq.headers)) {
    const lower = k.toLowerCase();
    if (lower === "signature-input" || lower === "signature") continue;
    unsignedHeaders[k] = v;
  }
  // Pin the digest algorithm to the existing Content-Digest header, if
  // any: the second signature's base must cover the value that stays on
  // the wire (see the JSDoc above).
  let digestAlg = opts.contentDigestAlg;
  const existingDigest = Object.entries(unsignedHeaders).find(
    ([k]) => k.toLowerCase() === "content-digest",
  )?.[1];
  if (existingDigest !== undefined) {
    const wireAlg = contentDigestAlgOf(existingDigest);
    if (wireAlg === undefined)
      throw new Error(
        `addSignature: the request carries a content-digest header with a digest algorithm this library cannot emit (${JSON.stringify(existingDigest.slice(0, existingDigest.indexOf("="))) || JSON.stringify(existingDigest)}); the second signature cannot cover it`,
      );
    if (digestAlg !== undefined && digestAlg !== wireAlg)
      throw new Error(
        `addSignature: the request already carries a content-digest header emitted with "${wireAlg}"; contentDigestAlg "${digestAlg}" would build the second signature base over a different value than the wire one`,
      );
    digestAlg = wireAlg;
  }
  const fresh = signRequest(
    {
      method: signedReq.method,
      url: signedReq.url,
      headers: unsignedHeaders,
      body: signedReq.body,
      ...(signedReq.status !== undefined
        ? { status: signedReq.status }
        : {}),
      ...(signedReq.request !== undefined
        ? { request: signedReq.request }
        : {}),
      ...(signedReq.trailers !== undefined
        ? { trailers: signedReq.trailers }
        : {}),
      ...(signedReq.requestTarget !== undefined
        ? { requestTarget: signedReq.requestTarget }
        : {}),
    },
    { ...opts, ...(digestAlg !== undefined ? { contentDigestAlg: digestAlg } : {}) },
  );

  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(signedReq.headers)) {
    const lower = k.toLowerCase();
    if (lower === "signature-input" || lower === "signature") continue;
    out[k] = v;
  }
  out["signature-input"] = `${existingInput}, ${fresh.headers["signature-input"]}`;
  out["signature"] = `${existingSig}, ${fresh.headers["signature"]}`;
  if (
    fresh.headers["content-digest"] !== undefined &&
    out["content-digest"] === undefined
  )
    out["content-digest"] = fresh.headers["content-digest"];
  // The appended signature's `Signature-Agent` member (if any)
  // replaces the original header wholesale: `fresh` carries the merged
  // dictionary (both labels' members), while `out` still holds the
  // first label's member alone. Any differently-cased twin is dropped
  // first, so the record never carries two keys for one field. When
  // the appended label carries no member, the original header stands
  // untouched.
  if (fresh.headers["signature-agent"] !== undefined) {
    for (const k of Object.keys(out))
      if (k.toLowerCase() === "signature-agent") delete out[k];
    out["signature-agent"] = fresh.headers["signature-agent"];
  }

  return {
    method: signedReq.method,
    url: signedReq.url,
    headers: out,
    body: signedReq.body,
    ...(signedReq.status !== undefined ? { status: signedReq.status } : {}),
    ...(signedReq.request !== undefined ? { request: signedReq.request } : {}),
    ...(signedReq.trailers !== undefined ? { trailers: signedReq.trailers } : {}),
    ...(signedReq.requestTarget !== undefined
      ? { requestTarget: signedReq.requestTarget }
      : {}),
    // The appended signature's own covered list (from `fresh`), not a
    // merge with the first signature's: each label's audit record
    // stays attributable to the party that minted it.
    ...(fresh.coveredComponents !== undefined
      ? { coveredComponents: [...fresh.coveredComponents] }
      : {}),
  };
}
