/**
 * Covered-component resolution, signature-base construction, and
 * Signature-Input parsing for a practical subset of RFC 9421
 * (HTTP Message Signatures).
 *
 * Covered components supported: @method, @scheme, @authority, @path, @query,
 * @query-param, @status, @target-uri, @request-target, @created, @expires,
 * plus any HTTP header field name.
 * Any of them may carry the RFC 9421 §2.4 `;req` component parameter
 * (e.g. `"@method";req`), which resolves the component against the
 * associated request (`RequestLike.request`) instead of the message
 * being signed — the mechanism that binds a response signature to the
 * request that triggered it. Header field components may also carry
 * the §2.1.2 `;bs` (byte sequence) parameter: the field value enters
 * the signature base as its raw bytes serialized `:base64:`, with no
 * whitespace normalization, so values that differ only in trailing
 * whitespace or other bytes a plain string join would erase are
 * distinguished. `;bs` and `;req` may combine (in either order; the
 * canonical wire form is `;req;bs`). `;bs` on a derived component
 * (`"@method";bs`, …) is rejected on both sides. Header field
 * components may also carry the §2.1.1 `;sf` (strict serialization)
 * parameter: the field value is parsed as an HTTP Structured Field
 * (RFC 9651) and re-serialized with the strict rules of RFC 9651 §4
 * before entering the signature base, so insignificant wire
 * whitespace canonicalizes identically on both sides (see
 * structuredFields.ts for the supported types and the honest
 * type-selection rule). A caller that knows a field's type pins it
 * with the per-field registry (`ResolveComponentOptions.
 * structuredFieldTypes`, via `SignOptions`/`VerifyOptions`): a
 * registered field is parsed only as its registered type, and a
 * value that only parses as another type fails closed. `;sf` combines with `;req` (canonical wire
 * form `;req;sf`) but is incompatible with `;bs` — `;bs` binds the
 * raw field bytes while `;sf` binds the parsed value, so the pair
 * fails closed on both sides, as does `;sf` on a derived component.
 * Header field components may also carry the §2.1.1 `;key="…"`
 * parameter: the field value is parsed as a Dictionary Structured
 * Field and only the named member enters the signature base, as its
 * strict member serialization (Item or Inner List, without the key
 * itself) — other members are deliberately NOT bound, so they may
 * change without breaking the signature. A field the caller
 * registered as a List or an Item (see `ResolveComponentOptions.
 * structuredFieldTypes`) fails closed under `;key` — the registry
 * and `;key` agree on the field's type, so a List-registered field
 * is never silently parsed as a Dictionary; a Dictionary-registered
 * or unregistered field behaves as before. `;key` combines with `;req`
 * (canonical wire form `;req;key="…"`) but not with `;bs` or `;sf`:
 * `;bs` binds the raw field bytes and `;sf` re-serializes the whole
 * field, while `;key` already applies the strict serialization to
 * the selected member alone, so both pairs fail closed, as does
 * `;key` on a derived component. Header field components may also
 * carry the §2.1.4 `;tr` (trailer) parameter: the field value is
 * taken from the message's trailers (`RequestLike.trailers`) instead
 * of its headers, reusing the same multi-value join / normalization
 * as header fields. Without `;tr`, trailers never participate — a
 * header and a trailer with the same field name are independent.
 * `;tr` is orthogonal to the value transforms: it combines with
 * `;req` (the trailer is then read from the associated request;
 * canonical wire form `;req;tr`), with `;bs`, with `;sf`, and with
 * `;key` (each still subject to its own incompatibilities: `;bs`
 * with `;sf`/`;key` still fail closed). `;tr` on a derived component
 * (`"@method";tr`, …) is rejected on both sides, since derived
 * components have no field value in either headers or trailers.
 * A covered `;tr` field with no matching trailer fails fast on the
 * sign side and fails closed on the verify side — never an empty
 * string. The §2.2.8 `@query-param` derived component binds ONE named
 * query parameter instead of the whole query string: it REQUIRES the
 * `;name="<param>"` component parameter, whose value is the parameter's
 * name in its percent-encoded form. The query is parsed as
 * `application/x-www-form-urlencoded` (percent-decoding, `+` as space);
 * the component value is the parameter's decoded value re-encoded with
 * the RFC's percent-encode-after-encoding process (UTF-8 bytes, only
 * the unreserved characters `A-Z a-z 0-9 - . _ ~` left literal), so
 * differently-spelled encodings of the same value (`%20` vs `+`)
 * canonicalize identically while other parameters may be added,
 * removed, or reordered freely. A named parameter with an empty value
 * (with or without `=`) has the empty string as its component value; a
 * named parameter that does not occur is an error on both sides, and
 * a name that occurs more than once MUST NOT be covered (RFC 9421
 * §2.2.8) — cover `@query` instead. `;name` combines with `;req`
 * (canonical wire form `;req;name="…"`) and with nothing else.
 * The §2.2.5 `@request-target` derived component binds the request
 * target in its origin form: the path plus, when present, `?` and the
 * query — exactly the part that appears in an HTTP/1.1 request line.
 * It is reconstructed from `RequestLike.url` as `pathname + search`,
 * so it never contains the scheme or authority and a URL fragment
 * never participates. That distinguishes it from `@target-uri` (the
 * full absolute URI, scheme and authority included) and from `@path`
 * (the path alone, query excluded): a signature covering only
 * `@request-target` is unaffected by a scheme/authority change, and
 * one covering it is broken by any path or query change. A caller
 * that needs a non-origin form — the absolute-form, authority-form,
 * or asterisk-form request target of §2.2.5, as a proxy or gateway
 * sees it on the request line — sets `RequestLike.requestTarget`
 * explicitly, and that exact string becomes the component value
 * instead of the reconstruction (an empty string is a caller
 * configuration error, fail-fast on the sign side). `fromNodeRequest`
 * never sets it: the adapter only ever sees the origin form, so an
 * override is always the caller's explicit choice. Like the other
 * derived components it combines with `;req` and with nothing else.
 * Other component parameters are not supported and fail
 * closed.
 * Signature algorithms are handled by sign.ts / verify.ts; this module
 * only deals with the canonical bytes that get signed.
 */

import {
  canonicalizeStructuredFieldValue,
  canonicalizeStructuredFieldValueAs,
  lookupStructuredFieldType,
  serializeDictionaryMemberValue,
  type StructuredFieldType,
} from "./structuredFields.js";

export type { StructuredFieldType } from "./structuredFields.js";

/**
 * Options for component resolution that are not part of the wire
 * signature parameters. `structuredFieldTypes` is the per-field
 * type registry (see `SignOptions.structuredFieldTypes`): a
 * registered field is parsed only as its registered type, while
 * unregistered fields keep the Dictionary → List → Item trial order.
 * It affects `;sf` and `;key` components: `;sf` parses the field as
 * its registered type, and `;key` selects one Dictionary member —
 * a field registered as a List or an Item fails closed under `;key`
 * (a field registered as a Dictionary behaves as before). `;bs`
 * binds raw bytes, so a registry entry for a field covered with
 * `;bs` changes nothing, and `;sf` combined with `;bs`/`;key`
 * still fails closed before any serialization runs.
 */
export interface ResolveComponentOptions {
  structuredFieldTypes?: Record<string, StructuredFieldType>;
}

export interface RequestLike {
  method: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
  /**
   * Trailer fields of the message (RFC 9110 §6.5), with the same shape
   * as `headers`. Only consulted when a covered field component
   * carries the RFC 9421 §2.1.4 `;tr` parameter: such a component
   * resolves against `trailers`, never `headers`. Plain (non-`;tr`)
   * components never consult this field.
   */
  trailers?: Record<string, string | string[] | undefined> | undefined;
  body?: string | Buffer | Uint8Array | undefined;
  /**
   * HTTP response status code. Only consulted when `"@status"` is covered
   * (RFC 9421 §2.2.8) — signing/verifying responses, e.g. webhook
   * callbacks or signed API responses. Plain request flows leave it unset.
   */
  status?: number | undefined;
  /**
   * The request that triggered this message, when this message is a
   * response. Only consulted when a covered component carries the
   * RFC 9421 §2.4 `;req` parameter (e.g. `"@method";req`): such a
   * component resolves against this associated request instead of the
   * response itself, binding the response signature to that request so
   * the response cannot be transplanted onto a different request.
   * Plain request flows leave it unset.
   */
  request?: RequestLike | undefined;
  /**
   * Explicit request-target override for the RFC 9421 §2.2.5
   * `@request-target` derived component. Only consulted when
   * `"@request-target"` is covered: when set, this exact string is
   * the component value — the absolute-form URI, the authority-form
   * (`host[:port]`), or the asterisk-form (`*`) as it appeared on
   * the request line — instead of the origin-form reconstruction
   * from `url`. When unset, the origin-form reconstruction applies
   * unchanged. An empty string is a caller configuration error
   * (fail-fast on the sign side, `SIGNATURE_BASE_BUILD_FAILED` on
   * the verify side), never a silent empty component value. This
   * field is never set by `fromNodeRequest`: only the caller sets
   * it, explicitly. `url` stays required — it remains the fallback
   * for the origin form and the source of the other derived
   * components — so an override is an addition, not a replacement
   * for the URL carrier.
   */
  requestTarget?: string | undefined;
}

export interface SignatureParams {
  created?: number;
  expires?: number;
  keyid?: string;
  alg?: string;
  nonce?: string;
  tag?: string;
}

function quoteString(s: string): string {
  return `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function unquoteString(s: string): string {
  return s.replace(/\\(.)/g, "$1");
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Combine the values of a multi-value header field into its canonical
 * single string: each element is trimmed of surrounding whitespace and
 * the elements are joined with ", " (RFC 9421 §2.5 field-value
 * combination, with optional whitespace around each element discarded).
 *
 * This is the ONE place that combination happens. The signer
 * (`signRequest`), the verifier (`getHeader`), and the Node adapter
 * (`fromNodeRequest`) all call this helper, so the same logical header
 * can never canonicalize to different bytes on different paths — before
 * it was shared, the signer joined without trimming while the verifier
 * trimmed, and a value like `["  a  ", "b "]` signed as `"a ,  b"` but
 * verified as `"a, b"`, failing its own round-trip with
 * SIGNATURE_MISMATCH.
 *
 * Warning — multi-value `set-cookie` is ambiguous when covered bare
 * (RFC 9421 §2.1, §7.5.6): a `Set-Cookie` value itself contains commas
 * (`Expires=Wed, 21 Oct …`), so once two cookies are joined with ", "
 * the result cannot be split back into the original cookies — two
 * different cookie splittings produce the identical signature base,
 * and a verifier cannot tell them apart. Cover `set-cookie` only when
 * it carries a single value. `;bs` does not remove the split ambiguity
 * either: it binds the exact joined bytes (see `getHeaderRaw`), so a
 * tampered cookie still fails verification, but two splittings of the
 * same joined string still produce the identical `;bs` base.
 *
 * A `null` / non-array argument, or any non-string element, is a
 * caller bug and throws a named `Error` (via the shared
 * `assertStringArrayParam`) here, before `.map` / `.trim` run — a
 * `null` used to escape as a bare `TypeError`. (Backlog #1385.)
 */
export function joinHeaderValues(values: string[]): string {
  assertStringArrayParam("joinHeaderValues", "values", values);
  return values.map((x) => x.trim()).join(", ");
}

/**
 * Shared shape guard for the public entry points: a `null`, non-object,
 * or array argument is a caller bug, and it must fail as a plain named
 * `Error` (`"<fn>: <param> must be an object"`) instead of a bare
 * `TypeError` from the first dereference (`reading 'headers'`,
 * `reading 'body'`, `reading 'status'`, …). The guard runs first —
 * before `assertNoUnknownOptions` and every other option check —
 * because those checks dereference `opts` themselves
 * (`Object.keys(opts)`), so a `null` options object would otherwise
 * still escape as a bare `TypeError`. Arrays are rejected too: an
 * array is an object by `typeof`, but never a valid request, response,
 * options record, or headers map. (Backlog #1344.)
 */
export function assertObjectParam(
  caller: string,
  param: string,
  value: unknown,
): void {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error(`${caller}: ${param} must be an object`);
}

/**
 * Shared shape guard for the public entry points that take a raw field
 * value or label: a `null` or non-string argument is a caller bug, and
 * it must fail as a plain named `Error` (`"<fn>: "<param>" must be a
 * string, got <typeof>"`) instead of a bare `TypeError` from the first
 * dereference (`reading 'length'` in `listSignatureLabels`, `reading
 * 'replace'` in `escapeRegExp` for `parseSignatureInput` / the
 * misleading `"not present"` a `null` field value used to produce there
 * via `RegExp.exec` coercing it to `"null"`). The wording follows the
 * `contentDigest` / `digest` `"body" must be a string, a Buffer, or a
 * Uint8Array, got …` family, with `null` named explicitly instead of
 * reporting `typeof null` (`"object"`). (Backlog #1354.)
 */
export function assertStringParam(
  caller: string,
  param: string,
  value: unknown,
): asserts value is string {
  if (typeof value !== "string")
    throw new Error(
      `${caller}: "${param}" must be a string, got ${value === null ? "null" : typeof value}`,
    );
}

/**
 * Shared shape guard for the public entry points that take a list of
 * strings (covered components, header values): a `null` / non-array
 * argument, or any non-string element, is a caller bug, and it must
 * fail as a plain named `Error` instead of a bare `TypeError` from
 * the first dereference (`reading 'map'` on the list,
 * `reading 'trim'` on an element). The wording follows
 * `assertStringParam`, with the offending element named by index
 * (`"<fn>: "values[0]" must be a string, got null"`). (Backlog
 * #1385.)
 */
export function assertStringArrayParam(
  caller: string,
  param: string,
  value: unknown,
): asserts value is string[] {
  if (!Array.isArray(value))
    throw new Error(
      `${caller}: "${param}" must be an array of strings, got ${value === null ? "null" : typeof value}`,
    );
  value.forEach((entry, i) =>
    assertStringParam(caller, `${param}[${i}]`, entry),
  );
}

/**
 * Case-insensitive header lookup. Multi-value headers are joined with
 * ", " per RFC 9421 §2.5 (see `joinHeaderValues` — including its
 * warning: a multi-value `set-cookie` covered bare is ambiguous,
 * because `Expires` commas make the joined string unsplittable).
 *
 * A `null` / non-string `name` is a caller bug and throws a named
 * `Error` (via the shared `assertStringParam`) here, before
 * `toLowerCase` runs — a `null` used to escape as a bare `TypeError`.
 * (Backlog #1385.)
 */
export function getHeader(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | undefined {
  assertObjectParam("getHeader", "headers", headers);
  assertStringParam("getHeader", "name", name);
  const want = name.toLowerCase();
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase() === want) {
      const v = headers[k];
      if (v === undefined) return undefined;
      return Array.isArray(v) ? joinHeaderValues(v) : v;
    }
  }
  return undefined;
}

/**
 * Raw header lookup for `;bs`: the field value exactly as given, with
 * NO trimming or normalization. Multi-value fields are joined with
 * ", " between the raw (untrimmed) elements — the same separator the
 * canonical combination uses, but without discarding per-element
 * whitespace, which is precisely the information `;bs` exists to bind.
 *
 * That join is also `;bs`'s limit for multi-value `set-cookie`: the
 * base64 binds the exact joined bytes, so tampering with a cookie is
 * still detected, but two different splittings of the same cookies
 * still produce the identical `;bs` base — `;bs` cannot tell them
 * apart either (see `joinHeaderValues`). Only a single-valued
 * `set-cookie` is unambiguous to cover.
 *
 * A `null` / non-string `name` is a caller bug and throws a named
 * `Error` (via the shared `assertStringParam`) here, before
 * `toLowerCase` runs — a `null` used to escape as a bare `TypeError`.
 * (Backlog #1385.)
 */
export function getHeaderRaw(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | undefined {
  assertObjectParam("getHeaderRaw", "headers", headers);
  assertStringParam("getHeaderRaw", "name", name);
  const want = name.toLowerCase();
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase() === want) {
      const v = headers[k];
      if (v === undefined) return undefined;
      return Array.isArray(v) ? v.join(", ") : v;
    }
  }
  return undefined;
}

function normalizeFieldValue(value: string): string {
  // RFC 9421 §2.5: strip leading/trailing whitespace, unfold obs-fold.
  return value.replace(/^[ \t]+|[ \t]+$/g, "").replace(/\r\n[ \t]+/g, " ");
}

interface ComponentIdParts {
  /** Bare component name, lowercased (e.g. `@method`, `content-digest`). */
  base: string;
  /** True when the identifier carries the RFC 9421 §2.4 `;req` parameter. */
  req: boolean;
  /** True when the identifier carries the RFC 9421 §2.1.2 `;bs` parameter. */
  bs: boolean;
  /** True when the identifier carries the RFC 9421 §2.1.1 `;sf` parameter. */
  sf: boolean;
  /** True when the identifier carries the RFC 9421 §2.1.4 `;tr` parameter. */
  tr: boolean;
  /**
   * The Dictionary member name carried by the RFC 9421 §2.1.1
   * `;key="…"` parameter, or `undefined` when the parameter is absent.
   */
  key?: string | undefined;
  /**
   * The percent-encoded query-parameter name carried by the RFC 9421
   * §2.2.8 `;name="…"` parameter of `@query-param`, or `undefined`
   * when the parameter is absent. Only valid on `@query-param`,
   * where it is REQUIRED.
   */
  name?: string | undefined;
}

/** A Dictionary key (RFC 8941 §3.1.3): lowercase letter or `*`, then key chars. */
const DICTIONARY_KEY_RE = /^[a-z*][a-z0-9_\-.*]*$/;

interface RawParam {
  name: string;
  /** Unquoted value text, or `undefined` for a bare (valueless) parameter. */
  value?: string | undefined;
  /** True when the value arrived as a quoted string (`;key="a"`). */
  quoted: boolean;
}

/**
 * Split a covered component identifier into its bare name and its
 * component parameters. The bare (valueless) parameters `;req`,
 * `;bs`, `;sf`, and `;tr` are supported, each at most once, in any
 * order, as
 * are the valued parameters `;key="<name>"` (whose value must be a
 * quoted string naming a Dictionary key) and `;name="<param>"` (whose
 * value must be a quoted, non-empty, printable-ASCII string holding
 * the percent-encoded name of a query parameter; only valid on —
 * and required by — the `@query-param` derived component). Any other parameter
 * (a valued `;req=…`/`;bs=…`/`;sf=…`/`;tr=…`, a valueless,
 * unquoted, or non-key `;key` value, or a duplicate) is a hard
 * error — silently ignoring an unknown parameter would build a
 * different signature base than the signer intended, so this fails
 * closed on both sides. Incompatible pairs are likewise hard errors:
 * `;bs` with `;sf` (RFC 9421 §2.1: raw field bytes vs. parsed field
 * value) and `;key` with either of them (`;key` selects one member
 * and already serializes it strictly, so a whole-field `;sf` or a
 * raw-bytes `;bs` cannot also apply). `;tr` introduces no new
 * incompatibility: it only selects trailers as the field source, so
 * it combines with `;req`, `;bs`, `;sf`, and `;key` (subject to the
 * pairs above). `;name` introduces its own incompatibilities: it
 * selects one query parameter of the request target, so it cannot
 * combine with the field-value parameters `;bs`/`;sf`/`;key`/`;tr`,
 * and `@query-param` without `;name` names nothing at all, so the
 * pair (component, parameter) is validated together here.
 */
function parseComponentId(raw: string): ComponentIdParts {
  const input = raw.trim();
  const semi = input.indexOf(";");
  const base = (semi === -1 ? input : input.slice(0, semi)).trim().toLowerCase();
  const params: RawParam[] = [];
  let i = semi;
  while (i !== -1 && i < input.length) {
    // Invariant: input[i] is the ";" opening the next parameter.
    i++;
    while (input[i] === " " || input[i] === "\t") i++;
    const nameMatch = /^[A-Za-z][A-Za-z0-9_-]*/.exec(input.slice(i));
    if (!nameMatch)
      throw new Error(
        `malformed component parameter on component "${base}" at offset ${i}`,
      );
    const name = nameMatch[0].toLowerCase();
    i += nameMatch[0].length;
    while (input[i] === " " || input[i] === "\t") i++;
    let value: string | undefined;
    let quoted = false;
    if (input[i] === "=") {
      i++;
      while (input[i] === " " || input[i] === "\t") i++;
      if (input[i] === '"') {
        quoted = true;
        i++;
        let out = "";
        let closed = false;
        while (i < input.length) {
          const c = input[i];
          if (c === "\\" && i + 1 < input.length) {
            out += input[i + 1];
            i += 2;
          } else if (c === '"') {
            closed = true;
            i++;
            break;
          } else {
            out += c;
            i++;
          }
        }
        if (!closed)
          throw new Error(
            `unterminated string value for component parameter ";${name}" on component "${base}"`,
          );
        value = out;
      } else {
        const start = i;
        while (i < input.length && input[i] !== ";" && input[i] !== " " && input[i] !== "\t") i++;
        value = input.slice(start, i);
      }
    }
    params.push({ name, value, quoted });
    while (input[i] === " " || input[i] === "\t") i++;
    if (i < input.length && input[i] !== ";")
      throw new Error(
        `malformed component parameter ";${name}" on component "${base}" at offset ${i}`,
      );
  }
  for (const p of params) {
    if (p.name !== "req" && p.name !== "bs" && p.name !== "sf" && p.name !== "key" && p.name !== "tr" && p.name !== "name")
      throw new Error(
        `unsupported component parameter ";${p.name}" on component "${base}": only ";req", ";bs", ";sf", ";key", ";tr" and ";name" are supported`,
      );
    if (p.name !== "key" && p.name !== "name" && p.value !== undefined)
      throw new Error(
        `component parameter ";${p.name}" on component "${base}" does not take a value`,
      );
  }
  const names = params.map((p) => p.name);
  if (new Set(names).size !== names.length)
    throw new Error(
      `duplicate component parameter on component "${base}": ";req", ";bs", ";sf", ";key", ";tr" and ";name" may each appear at most once`,
    );
  const keyParam = params.find((p) => p.name === "key");
  let key: string | undefined;
  if (keyParam !== undefined) {
    if (keyParam.value === undefined || !keyParam.quoted)
      throw new Error(
        `component parameter ";key" on component "${base}" requires a quoted string value: write it as ;key="<name>"`,
      );
    if (!DICTIONARY_KEY_RE.test(keyParam.value))
      throw new Error(
        `invalid ";key" value "${keyParam.value}" on component "${base}": not a valid Dictionary key`,
      );
    key = keyParam.value;
  }
  const has = (n: string) => names.includes(n);
  if (has("bs") && has("sf"))
    throw new Error(
      `component parameters ";bs" and ";sf" are not compatible on component "${base}": ";bs" binds the raw field bytes, ";sf" binds the parsed Structured Field value`,
    );
  if (key !== undefined && has("bs"))
    throw new Error(
      `component parameters ";key" and ";bs" are not compatible on component "${base}": ";key" binds one parsed Dictionary member, ";bs" binds the raw field bytes`,
    );
  if (key !== undefined && has("sf"))
    throw new Error(
      `component parameters ";key" and ";sf" are not compatible on component "${base}": ";key" already serializes the selected Dictionary member with the strict rules, so a whole-field ";sf" cannot also apply`,
    );
  const nameParam = params.find((p) => p.name === "name");
  let name: string | undefined;
  if (nameParam !== undefined) {
    if (nameParam.value === undefined || !nameParam.quoted)
      throw new Error(
        `component parameter ";name" on component "${base}" requires a quoted string value: write it as ;name="<param>"`,
      );
    // The ;name value holds the parameter name in its percent-encoded
    // form (RFC 9421 §2.2.8), which is printable ASCII with no spaces:
    // a raw space or non-ASCII byte would be a decoded name smuggled
    // into the identifier, and an empty value names nothing.
    if (!/^[\x21-\x7e]+$/.test(nameParam.value))
      throw new Error(
        `invalid ";name" value "${nameParam.value}" on component "${base}": not a non-empty percent-encoded query parameter name`,
      );
    name = nameParam.value;
    if (base !== "@query-param")
      throw new Error(
        `component parameter ";name" is only supported on the "@query-param" derived component, not on component "${base}"`,
      );
    for (const other of ["bs", "sf", "key", "tr"] as const) {
      if (has(other))
        throw new Error(
          `component parameters ";name" and ";${other}" are not compatible on component "${base}": ";name" selects one query parameter of the request target, ";${other}" transforms an HTTP field value`,
        );
    }
  }
  if (base === "@query-param" && name === undefined)
    throw new Error(
      `derived component "@query-param" requires the ";name" component parameter: write it as "@query-param";name="<param>"`,
    );
  return {
    base,
    req: has("req"),
    bs: has("bs"),
    sf: has("sf"),
    tr: has("tr"),
    key,
    name,
  };
}

/**
 * Canonical wire form of one component identifier: `"base"`, optionally
 * followed by `;req`, `;tr`, `;name="…"`, `;key="…"`, `;bs`, then `;sf` (canonical
 * order, regardless of the order the caller wrote them in — so
 * `;req` always precedes `;tr`, e.g. `;req;tr`; `;key` never
 * co-occurs with `;bs`/`;sf` and `;bs`/`;sf` never co-occur — those
 * pairs are rejected by `parseComponentId`).
 */
function serializeComponentId(raw: string): string {
  const { base, req, bs, sf, key, tr, name } = parseComponentId(raw);
  return `${quoteString(base)}${req ? ";req" : ""}${tr ? ";tr" : ""}${name !== undefined ? `;name=${quoteString(name)}` : ""}${key !== undefined ? `;key=${quoteString(key)}` : ""}${bs ? ";bs" : ""}${sf ? ";sf" : ""}`;
}

/** Characters RFC 3986 calls unreserved; everything else is percent-encoded. */
const QUERY_UNRESERVED_RE = /^[A-Za-z0-9\-._~]$/;

/**
 * The "percent-encode after encoding" step of RFC 9421 §2.2.8: the
 * string is encoded as UTF-8 and every byte that is not an unreserved
 * ASCII character is percent-encoded with uppercase hex. A space
 * therefore becomes `%20` (never `+`), and a decoded `+` — which the
 * form parser reads as a space — re-encodes to `%20` as well, so the
 * two spellings of the same value canonicalize identically.
 */
function percentEncodeAfterEncoding(s: string): string {
  let out = "";
  for (const b of new TextEncoder().encode(s)) {
    const ch = String.fromCharCode(b);
    out += QUERY_UNRESERVED_RE.test(ch)
      ? ch
      : `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
  }
  return out;
}

/**
 * Resolve the RFC 9421 §2.2.8 `@query-param` component value for the
 * parameter whose percent-encoded name is `encodedName`: parse the
 * target URL's query as `application/x-www-form-urlencoded`
 * (`URLSearchParams`: percent-decoding, `+` as space, a parameter
 * without `=` has the empty string as its value), match on the
 * re-encoded name, and return the re-encoded value. A name that does
 * not occur is an error, and so is a name that occurs more than once
 * — the RFC states such a parameter MUST NOT be included as a
 * `@query-param` component (cover `@query` instead); neither case is
 * ever silently signed as an empty or first-wins value.
 */
function resolveQueryParamValue(target: RequestLike, encodedName: string): string {
  const url = new URL(target.url);
  const rawQuery = url.search.startsWith("?") ? url.search.slice(1) : url.search;
  const matches = [...new URLSearchParams(rawQuery).entries()].filter(
    ([n]) => percentEncodeAfterEncoding(n) === encodedName,
  );
  if (matches.length === 0)
    throw new Error(
      `covered query parameter "${encodedName}" does not occur in the request target's query string`,
    );
  if (matches.length > 1)
    throw new Error(
      `covered query parameter "${encodedName}" occurs ${matches.length} times in the request target's query string: a repeated parameter must not be covered with "@query-param" (RFC 9421 §2.2.8) — cover "@query" instead`,
    );
  // Length is exactly 1 here: 0 and >1 both threw above, so the single
  // match is present; the guard only satisfies noUncheckedIndexedAccess.
  const only = matches[0];
  if (only === undefined) throw new Error("unreachable");
  return percentEncodeAfterEncoding(only[1]);
}

/**
 * Resolve one covered component identifier to its canonical string value.
 *
 * A `null` / non-string `id` or a `null` / non-object `req` is a caller
 * bug and throws a named `Error` (via the shared `assertStringParam` /
 * `assertObjectParam`) here, before `parseComponentId` / the header
 * lookup dereference them — a `null` used to escape as a bare
 * `TypeError`. `params` is deliberately NOT guarded: only `@created` /
 * `@expires` read it, so a `null` `params` is the pre-existing
 * tolerated semantic for components that do not read it (e.g.
 * `@method` still resolves), and is not tightened here. (Backlog
 * #1385.)
 */
export function resolveComponent(
  id: string,
  req: RequestLike,
  params: SignatureParams,
  options?: ResolveComponentOptions,
): string {
  assertStringParam("resolveComponent", "id", id);
  assertObjectParam("resolveComponent", "req", req);
  const { base: cid, req: isReq, bs: isBs, sf: isSf, key: dictKey, tr: isTr, name: queryParamName } = parseComponentId(id);
  // RFC 9421 §2.4: a `;req` component resolves against the associated
  // request, not the message carrying the signature. Without an
  // associated request there is nothing to bind to — fail fast on the
  // sign side; on the verify side buildSignatureBase's throw converges
  // to SIGNATURE_BASE_BUILD_FAILED.
  if (isReq && req.request === undefined)
    throw new Error(
      `"${cid}";req is covered but no associated request was given (set RequestLike.request)`,
    );
  const target: RequestLike = isReq ? (req.request as RequestLike) : req;
  // RFC 9421 §2.1.4: `;tr` selects the message's trailers as the field
  // source instead of its headers. Derived components have no field
  // value in either place, so `;tr` on one is a hard error on both
  // sides, like `;bs`/`;sf`/`;key`. With `;req`, the trailers are
  // those of the associated request (target already resolved above).
  if (isTr && cid.startsWith("@"))
    throw new Error(
      `unsupported component parameter ";tr" on derived component "${cid}": ";tr" is only supported on header field components`,
    );
  const fieldSource: Record<string, string | string[] | undefined> = isTr
    ? (target.trailers ?? {})
    : target.headers;
  const fieldKind = isTr ? "trailer" : "header";
  // RFC 9421 §2.1.2: `;bs` serializes a *field value* as a byte
  // sequence. Derived components have no field value — their values
  // are already canonical strings — so `;bs` on one is a hard error
  // on both sides (sign: throw; verify: SIGNATURE_BASE_BUILD_FAILED
  // via buildSignatureBase), never silently ignored.
  if (isBs) {
    if (cid.startsWith("@"))
      throw new Error(
        `unsupported component parameter ";bs" on derived component "${cid}": ";bs" is only supported on header field components`,
      );
    const raw = getHeaderRaw(fieldSource, cid);
    if (raw === undefined)
      throw new Error(`covered ${fieldKind} field "${cid}" is missing from the request`);
    return `:${Buffer.from(raw, "utf8").toString("base64")}:`;
  }
  // RFC 9421 §2.1.1: `;sf` re-serializes a *field value* with the
  // strict Structured Field rules. As with `;bs`, a derived component
  // has no field value to parse, so `;sf` on one is a hard error on
  // both sides. A field value that is not a valid Structured Field
  // fails closed the same way — never silently signed as-is.
  if (isSf) {
    if (cid.startsWith("@"))
      throw new Error(
        `unsupported component parameter ";sf" on derived component "${cid}": ";sf" is only supported on header field components`,
      );
    const v = getHeader(fieldSource, cid);
    if (v === undefined)
      throw new Error(`covered ${fieldKind} field "${cid}" is missing from the request`);
    try {
      const registered = lookupStructuredFieldType(
        options?.structuredFieldTypes,
        cid,
      );
      if (registered !== undefined) {
        return canonicalizeStructuredFieldValueAs(
          normalizeFieldValue(v),
          registered,
        );
      }
      return canonicalizeStructuredFieldValue(normalizeFieldValue(v));
    } catch (err) {
      throw new Error(
        `covered ${fieldKind} field "${cid}" cannot be serialized with ";sf": ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
  // RFC 9421 §2.1.1: `;key` selects one member of a Dictionary
  // field value. A derived component has no field value to select
  // from, so `;key` on one is a hard error on both sides, like
  // `;bs`/`;sf`. The selected member is serialized strictly WITHOUT
  // its key (a missing member or a non-Dictionary value fails closed
  // — never an empty string, which would let distinct field values
  // collide onto one signature base).
  if (dictKey !== undefined) {
    if (cid.startsWith("@"))
      throw new Error(
        `unsupported component parameter ";key" on derived component "${cid}": ";key" is only supported on header field components`,
      );
    const v = getHeader(fieldSource, cid);
    if (v === undefined)
      throw new Error(`covered ${fieldKind} field "${cid}" is missing from the request`);
    try {
      // A field the caller registered as a List or an Item is not a
      // Dictionary, so `;key` — which selects one Dictionary member —
      // fails closed and names the registered type, instead of
      // silently parsing the value as a Dictionary. A field
      // registered as a Dictionary behaves exactly as before, and an
      // unregistered field keeps the Dictionary parse. The registry
      // is the same one `;sf` consults, so the two parameters agree
      // on what type a field is.
      const registered = lookupStructuredFieldType(
        options?.structuredFieldTypes,
        cid,
      );
      if (registered !== undefined && registered !== "dictionary") {
        throw new Error(
          `field "${cid}" is registered as a "${registered}" Structured Field, and ";key" only selects a member of a Dictionary`,
        );
      }
      return serializeDictionaryMemberValue(normalizeFieldValue(v), dictKey);
    } catch (err) {
      throw new Error(
        `covered ${fieldKind} field "${cid}" cannot be serialized with ";key=\"${dictKey}\"": ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
  const url = new URL(target.url);
  switch (cid) {
    case "@method":
      return target.method.toUpperCase();
    case "@scheme":
      return url.protocol.replace(/:$/, "").toLowerCase();
    case "@authority":
      return url.host.toLowerCase();
    case "@path":
      return url.pathname || "/";
    case "@query":
      // RFC 9421 §2.2.7: the query component of the request target,
      // including the leading "?". When the query string is absent
      // from the request message, the component value is the leading
      // "?" character alone — not the empty string. WHATWG URL
      // reports both "no query" and a bare trailing "?" as
      // search === "", and both take "?" under the RFC.
      return url.search === "" ? "?" : url.search;
    case "@query-param":
      // RFC 9421 §2.2.8: one named query parameter, addressed by the
      // REQUIRED ;name parameter (parseComponentId has already
      // rejected a missing or malformed one, so this is defensive).
      if (queryParamName === undefined)
        throw new Error(
          'derived component "@query-param" requires the ";name" component parameter',
        );
      return resolveQueryParamValue(target, queryParamName);
    case "@target-uri":
      return target.url;
    case "@request-target":
      // RFC 9421 §2.2.5: the request target in origin form — the
      // path and, when present, the query (url.search already carries
      // its leading "?", and is empty when there is no query, so no
      // trailing "?" is ever produced). Scheme, authority, and any
      // fragment are not part of it. An explicit `requestTarget`
      // override wins over the reconstruction: a proxy/gateway caller
      // signs the request-line target it actually saw (absolute-,
      // authority-, or asterisk-form). The override is checked here,
      // against the resolved target, so `;req` resolves against the
      // associated request's override, like every other component.
      // A non-string or empty override is a caller configuration
      // error — sign: throw; verify: SIGNATURE_BASE_BUILD_FAILED —
      // never a silent empty component value that distinct targets
      // could collide onto.
      if (target.requestTarget !== undefined) {
        if (
          typeof target.requestTarget !== "string" ||
          target.requestTarget.length === 0
        )
          throw new Error(
            '"@request-target" is covered but RequestLike.requestTarget must be a non-empty string',
          );
        return target.requestTarget;
      }
      return (url.pathname || "/") + url.search;
    case "@created":
      if (params.created === undefined)
        throw new Error('"@created" is covered but no created parameter was given');
      return String(params.created);
    case "@expires":
      if (params.expires === undefined)
        throw new Error('"@expires" is covered but no expires parameter was given');
      return String(params.expires);
    case "@status":
      // RFC 9421 §2.2.9: the status code of the response. There is no
      // sensible default — a covered @status with no status to bind is a
      // caller configuration error, same fail-fast style as @created/@expires.
      if (target.status === undefined)
        throw new Error('"@status" is covered but no status was given');
      return String(target.status);
    default: {
      const v = getHeader(fieldSource, cid);
      if (v === undefined)
        throw new Error(`covered ${fieldKind} field "${cid}" is missing from the request`);
      return normalizeFieldValue(v);
    }
  }
}

/**
 * Serialize the inner-list of covered components plus its parameters.
 *
 * A `null` / non-object `params` or a `null` / non-array `componentIds`
 * (or any non-string element) is a caller bug and throws a named
 * `Error` (via the shared `assertObjectParam` /
 * `assertStringArrayParam`) here, before `.map` / `params.created`
 * dereference them — a `null` used to escape as a bare `TypeError`.
 * (Backlog #1385.)
 */
export function serializeSignatureParams(
  componentIds: string[],
  params: SignatureParams,
): string {
  assertObjectParam("serializeSignatureParams", "params", params);
  assertStringArrayParam(
    "serializeSignatureParams",
    "componentIds",
    componentIds,
  );
  const items = componentIds.map((c) => serializeComponentId(c)).join(" ");
  let out = `(${items})`;
  if (params.created !== undefined) out += `;created=${params.created}`;
  if (params.expires !== undefined) out += `;expires=${params.expires}`;
  if (params.keyid !== undefined) out += `;keyid=${quoteString(params.keyid)}`;
  if (params.alg !== undefined) out += `;alg=${quoteString(params.alg)}`;
  if (params.nonce !== undefined) out += `;nonce=${quoteString(params.nonce)}`;
  if (params.tag !== undefined) out += `;tag=${quoteString(params.tag)}`;
  return out;
}

/**
 * Full `Signature-Input` field value for one signature label.
 *
 * A `null` / non-string `label` is a caller bug and throws a named
 * `Error` (via the shared `assertStringParam`) here, before the
 * template literal coerces it — a `null` label used to be silently
 * cast into a `"null=(…)"` field value, the same silent-accept shape
 * backlog #1380 removed from the sign-option `label`. The
 * `componentIds` / `params` guards live in `serializeSignatureParams`,
 * which this function delegates to. (Backlog #1385.)
 */
export function signatureInputValue(
  label: string,
  componentIds: string[],
  params: SignatureParams,
): string {
  assertStringParam("signatureInputValue", "label", label);
  return `${label}=${serializeSignatureParams(componentIds, params)}`;
}

/**
 * Build the exact byte string that gets signed (RFC 9421 §2.5):
 * one `"id": value` line per covered component, then the
 * `"@signature-params"` line.
 *
 * A `null` / non-array `componentIds` (or any non-string element), a
 * `null` / non-object `req`, or a `null` / non-object `params` is a
 * caller bug and throws a named `Error` (via the shared
 * `assertStringArrayParam` / `assertObjectParam`) here, before
 * `.map` / the header lookup / `params.created` dereference them —
 * a `null` used to escape as a bare `TypeError`. (Backlog #1385.)
 */
export function buildSignatureBase(
  componentIds: string[],
  req: RequestLike,
  params: SignatureParams,
  options?: ResolveComponentOptions,
): string {
  assertStringArrayParam("buildSignatureBase", "componentIds", componentIds);
  assertObjectParam("buildSignatureBase", "req", req);
  assertObjectParam("buildSignatureBase", "params", params);
  const lines = componentIds.map((id) => {
    const value = resolveComponent(id, req, params, options);
    return `${serializeComponentId(id)}: ${value}`;
  });
  lines.push(`"@signature-params": ${serializeSignatureParams(componentIds, params)}`);
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Parsing (verifier side)
// ---------------------------------------------------------------------------

export interface ParsedSignatureInput {
  label: string;
  componentIds: string[];
  params: SignatureParams;
}

/**
 * Hard cap on covered components per signature (see
 * `parseComponentIds`): a list longer than this is rejected as
 * `MALFORMED_SIGNATURE_INPUT`. RFC 9421 sets no limit, so this is a
 * local fail-closed bound on parser and base-builder work per label
 * (the 64 KiB header cap alone would still admit thousands of tiny
 * entries). Calibrated generously: this library's own fixtures cover
 * at most seven components, and a realistic multi-party signature
 * covers a handful — 64 leaves roughly an order of magnitude of
 * headroom while keeping the per-label component loop bounded.
 */
export const MAX_COVERED_COMPONENTS = 64;

/**
 * Parse the inside of a covered-components inner list, preserving any
 * component parameters that follow a quoted identifier (the old
 * quoted-strings-only scan silently swallowed a `;req` suffix, which
 * rebuilt a different signature base than the signer signed). Each id
 * keeps the suffix it carried on the wire (name lowercased, value
 * as-is); `serializeComponentId` canonicalizes a supported
 * `;req`/`;bs` suffix (`;req` before `;bs`) when the base is
 * rebuilt, and unsupported parameters are preserved verbatim in
 * the stored form so `resolveComponent` can reject them
 * fail-closed instead of ignoring them. (Wording covers `;sf`,
 * `;tr`, `;name="…"`, and
 * `;key="…"` the same way: a supported suffix is canonicalized on
 * rebuild, with the `;key`/`;name` string value preserved as-is.)
 *
 * Two entries are duplicates when they are the same identifier after
 * the normalization above (base lowercased, parameter names
 * lowercased, parameters in listed order, values verbatim) — the
 * exact twin of the sign side's `coveredComponentKey` (see
 * `src/sign.ts`), so the verifier never rejects a signature the
 * signer could mint, and never accepts one the signer refuses. A
 * parameter reroutes what the component binds, so `"@method"` and
 * `"@method";req` are different components (the second binds the
 * associated request's method); parameter order variants
 * (`";req;bs"` vs `";bs;req"`) are distinct entries here, exactly as
 * on the sign side — `serializeComponentId` still canonicalizes
 * their order when the base is rebuilt. A duplicate, or a list
 * longer than `MAX_COVERED_COMPONENTS`, is a hard parse error;
 * `verifyRequest` converges it to `MALFORMED_SIGNATURE_INPUT`
 * before any crypto runs, so a duplicated line can never make the
 * signature base ambiguous about what was signed.
 */
function parseComponentIds(inner: string): string[] {
  const ids: string[] = [];
  // Same identity as the sign side's `coveredComponentKey`: the
  // stored id already is base-lowercased with parameter names
  // lowercased in listed order, so the stored string itself is the
  // duplicate key — no second normalization pass to drift.
  const seen = new Set<string>();
  let i = 0;
  while (i < inner.length) {
    while (i < inner.length && /\s/.test(inner[i] ?? "")) i++;
    if (i >= inner.length) break;
    if (inner[i] !== '"')
      throw new Error(
        `malformed covered component at offset ${i}: expected a quoted string`,
      );
    let j = i + 1;
    let raw = "";
    let closed = false;
    while (j < inner.length) {
      const c = inner[j];
      if (c === "\\" && j + 1 < inner.length) {
        raw += inner[j + 1];
        j += 2;
      } else if (c === '"') {
        closed = true;
        j++;
        break;
      } else {
        raw += c;
        j++;
      }
    }
    if (!closed)
      throw new Error("malformed covered component: unterminated quoted string");
    let suffix = "";
    // Component parameters: `;name` or `;name=value` sequences directly
    // following the quoted identifier (RFC 9421 §2.4 / RFC 8941 §3.1.2).
    while (j < inner.length && inner[j] === ";") {
      const pm = /^;([A-Za-z][A-Za-z0-9_-]*)(?:=("(?:[^"\\]|\\.)*"|[^\s;]+))?/.exec(
        inner.slice(j),
      );
      if (!pm)
        throw new Error(
          `malformed component parameter at offset ${j} in covered components`,
        );
      suffix += `;${pm[1]!.toLowerCase()}${pm[2] !== undefined ? `=${pm[2]}` : ""}`;
      j += pm[0].length;
    }
    const id = raw.toLowerCase() + suffix;
    if (seen.has(id))
      throw new Error(`duplicate covered component "${id}"`);
    seen.add(id);
    ids.push(id);
    if (ids.length > MAX_COVERED_COMPONENTS)
      throw new Error(
        `too many covered components: ${ids.length} (max ${MAX_COVERED_COMPONENTS})`,
      );
    i = j;
  }
  return ids;
}

/**
 * Known signature parameters and the wire shape each one requires
 * (RFC 9421 §2.4): `created`/`expires` are bare integers (Unix seconds);
 * `keyid`/`alg`/`nonce`/`tag` are quoted strings. Any other parameter is
 * unknown and ignored per §2.4 — but it must still be a well-formed
 * `;name=value` pair, so a malformed segment cannot hide behind an
 * unknown name.
 */
const INTEGER_SIGNATURE_PARAMS: ReadonlySet<string> = new Set([
  "created",
  "expires",
]);
const STRING_SIGNATURE_PARAMS: ReadonlySet<string> = new Set([
  "keyid",
  "alg",
  "nonce",
  "tag",
]);

function parseParamList(segment: string): SignatureParams {
  const params: SignatureParams = {};
  // A repeated parameter is ambiguous authenticated input: a verifier must
  // not silently let the later value win (signature ambiguity /
  // malleability). Every parsed parameter name is recorded; the second
  // occurrence — case variants included ("Created" vs "created", names are
  // matched case-insensitively per RFC 9421 §2.4) — is a hard parse error
  // that verifyRequest converges to MALFORMED_SIGNATURE_INPUT.
  const seen = new Set<string>();
  // Anchored scan: the old global-regex loop only recognized well-formed
  // values and silently skipped the rest, so `created=1700000000.5` was
  // truncated to `created: 1700000000`, `created=abc` / `keyid=123`
  // vanished, and trailing garbage after the last parameter was ignored.
  // Every character of the segment must now be accounted for by a
  // `;name=value` pair (or surrounding whitespace); anything else is a
  // hard parse error, raised before any crypto runs.
  let i = 0;
  const n = segment.length;
  const skipWs = (): void => {
    while (i < n && /\s/.test(segment[i] ?? "")) i++;
  };
  while (true) {
    skipWs();
    if (i >= n) break;
    if (segment[i] !== ";")
      throw new Error(
        `malformed signature-input parameter at offset ${i}: expected ";"`,
      );
    i++; // consume ";"
    skipWs();
    const nameMatch = /^[A-Za-z][A-Za-z0-9_-]*/.exec(segment.slice(i));
    if (!nameMatch)
      throw new Error(
        `malformed signature-input parameter at offset ${i}: expected a parameter name`,
      );
    const key = nameMatch[0].toLowerCase();
    i += nameMatch[0].length;
    skipWs();
    if (i >= n || segment[i] !== "=")
      throw new Error(
        `malformed signature-input parameter ";${key}": expected "="`,
      );
    i++; // consume "="
    skipWs();
    if (i >= n)
      throw new Error(
        `malformed signature-input parameter ";${key}": missing value`,
      );
    if (seen.has(key))
      throw new Error(`duplicate signature-input parameter ";${key}"`);
    seen.add(key);
    if (INTEGER_SIGNATURE_PARAMS.has(key)) {
      const intMatch = /^-?\d+/.exec(segment.slice(i));
      if (!intMatch)
        throw new Error(
          `malformed signature-input parameter ";${key}": expected a bare integer`,
        );
      const after = segment[i + intMatch[0].length];
      if (after !== undefined && !/[\s;,]/.test(after))
        throw new Error(
          `malformed signature-input parameter ";${key}": integer value must not be followed by "${after}"`,
        );
      const value = parseInt(intMatch[0], 10);
      if (key === "created") params.created = value;
      else params.expires = value;
      i += intMatch[0].length;
    } else if (STRING_SIGNATURE_PARAMS.has(key)) {
      if (segment[i] !== '"')
        throw new Error(
          `malformed signature-input parameter ";${key}": expected a quoted string`,
        );
      const strMatch = /^"((?:[^"\\]|\\.)*)"/.exec(segment.slice(i));
      if (!strMatch)
        throw new Error(
          `malformed signature-input parameter ";${key}": unterminated quoted string`,
        );
      const s = unquoteString(strMatch[1]!);
      if (key === "keyid") params.keyid = s;
      else if (key === "alg") params.alg = s;
      else if (key === "nonce") params.nonce = s;
      else params.tag = s;
      i += strMatch[0].length;
    } else {
      // Unknown parameter: ignored per RFC 9421 §2.4, but its value must
      // still be consumed as one well-formed token so nothing is skipped.
      if (segment[i] === '"') {
        const strMatch = /^"((?:[^"\\]|\\.)*)"/.exec(segment.slice(i));
        if (!strMatch)
          throw new Error(
            `malformed signature-input parameter ";${key}": unterminated quoted string`,
          );
        i += strMatch[0].length;
      } else {
        const tokMatch = /^[^\s;,]+/.exec(segment.slice(i));
        if (!tokMatch)
          throw new Error(
            `malformed signature-input parameter ";${key}": missing value`,
          );
        i += tokMatch[0].length;
      }
    }
  }
  return params;
}

/** Parse one signature's covered components + parameters from Signature-Input.
 *
 * A `null` / non-string `fieldValue` or `label` is a caller bug and throws
 * a named `Error` (`"parseSignatureInput: "<param>" must be a string"`,
 * via the shared `assertStringParam`) here, before `escapeRegExp` /
 * `RegExp.exec` run — `escapeRegExp(null)` used to escape as a bare
 * `TypeError`, and a `null` field value used to be coerced to `"null"`
 * and misreported as `"not present"`. (Backlog #1354.)
 */
export function parseSignatureInput(
  fieldValue: string,
  label: string,
): ParsedSignatureInput {
  assertStringParam("parseSignatureInput", "fieldValue", fieldValue);
  assertStringParam("parseSignatureInput", "label", label);
  const labelRe = new RegExp(`(?:^|,)\\s*${escapeRegExp(label)}\\s*=`);
  const m = labelRe.exec(fieldValue);
  if (!m) throw new Error(`signature "${label}" not present in Signature-Input`);
  const rest = fieldValue.slice(m.index + m[0].length).trimStart();
  if (!rest.startsWith("("))
    throw new Error("malformed Signature-Input: expected inner list");
  // Find the inner list's closing paren with a quote-aware scan: the
  // first ")" outside a quoted string. A naive `rest.indexOf(")")`
  // stops at a ")" inside a quoted value — e.g. `;name="a)b"` (a
  // `parseComponentId`-legal percent-encoded query parameter name, or
  // a header field name such as `"x-a)b"`) — truncating the list so
  // the caller sees a wrong component id (or an "unterminated
  // string" downstream) instead of the components that were signed.
  // Backslash escapes are skipped exactly as `listSignatureLabels`
  // and `parseComponentIds` do, so an escaped quote never ends the
  // string early either.
  let close = -1;
  let inString = false;
  for (let i = 1; i < rest.length; i++) {
    const c = rest[i];
    if (inString) {
      if (c === "\\") i++; // skip escaped character
      else if (c === '"') inString = false;
    } else if (c === '"') {
      inString = true;
    } else if (c === ")") {
      close = i;
      break;
    }
  }
  if (close === -1)
    throw new Error("malformed Signature-Input: unterminated inner list");
  const componentIds = parseComponentIds(rest.slice(1, close));
  const after = rest.slice(close + 1);
  // Parameters run until the next top-level comma (start of another signature).
  const nextSig = after.search(/,(?=(?:[^"]*"[^"]*")*[^"]*$)/);
  const segment = nextSig === -1 ? after : after.slice(0, nextSig);
  return { label, componentIds, params: parseParamList(segment) };
}

/**
 * Extract the raw signature bytes for `label` from a Signature field value.
 *
 * A `null` / non-string `fieldValue` or `label` is a caller bug and
 * throws a named `Error` (via the shared `assertStringParam`) here,
 * before `escapeRegExp` / `RegExp.exec` run — a `null` field value
 * used to be coerced to `"null"` and misreported as `"not present"`,
 * and a `null` label used to escape as a bare `TypeError`. Same
 * wording as the sibling parsers `parseSignatureInput` /
 * `listSignatureLabels` (backlog #1354). (Backlog #1385.)
 */
export function parseSignatureField(fieldValue: string, label: string): Buffer {
  assertStringParam("parseSignatureField", "fieldValue", fieldValue);
  assertStringParam("parseSignatureField", "label", label);
  const re = new RegExp(
    `(?:^|,)\\s*${escapeRegExp(label)}\\s*=:([A-Za-z0-9+/=]+):`,
  );
  const m = re.exec(fieldValue);
  if (!m) throw new Error(`signature "${label}" not present in Signature field`);
  return Buffer.from(m[1]!, "base64");
}

/**
 * List every signature label present in a `Signature-Input` field value,
 * in wire order. Splits on top-level commas: commas inside the
 * parenthesized component list or inside quoted strings do not count.
 * Duplicate labels are returned once (first occurrence wins), matching
 * `parseSignatureInput`'s first-match behavior.
 *
 * Throws on a member that is not `label=(...)…` shaped.
 *
 * A `null` / non-string `fieldValue` is a caller bug and throws a named
 * `Error` (`"listSignatureLabels: "fieldValue" must be a string"`, via
 * the shared `assertStringParam`) here, before the scan reads
 * `fieldValue.length` — a `null` used to escape as a bare `TypeError`.
 * (Backlog #1354.)
 */
export function listSignatureLabels(fieldValue: string): string[] {
  assertStringParam("listSignatureLabels", "fieldValue", fieldValue);
  const members: string[] = [];
  let depth = 0;
  let inString = false;
  let start = 0;
  for (let i = 0; i < fieldValue.length; i++) {
    const c = fieldValue[i];
    if (inString) {
      if (c === "\\") i++; // skip escaped character
      else if (c === '"') inString = false;
    } else if (c === '"') {
      inString = true;
    } else if (c === "(") {
      depth++;
    } else if (c === ")") {
      if (depth > 0) depth--;
    } else if (c === "," && depth === 0) {
      members.push(fieldValue.slice(start, i));
      start = i + 1;
    }
  }
  members.push(fieldValue.slice(start));
  const labels: string[] = [];
  for (const member of members) {
    const m =
      /^\s*([A-Za-z][A-Za-z0-9!#$%&'*+\-.^_`|~]*)\s*=/.exec(member);
    if (!m)
      throw new Error(`malformed Signature-Input member: "${member.trim()}"`);
    if (!labels.includes(m[1]!)) labels.push(m[1]!);
  }
  return labels;
}
