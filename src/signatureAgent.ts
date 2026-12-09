/**
 * The `Signature-Agent` header field of the IETF Web Bot Auth draft
 * (`draft-ietf-webbotauth-httpsig-protocol`): the in-band pointer to
 * where a verifier can find the signer's key material, carried as a
 * Structured Fields Dictionary (RFC 9651) whose member key is the
 * signature label and whose member value is an `https` URI.
 *
 * This module owns the header's wire shape on both sides — the signer
 * builds it (`signRequest` with `SignOptions.signatureAgent`), the
 * verifier reads it back (`VerifyResult.signatureAgent`) — so the
 * two sides can never disagree about what a member is.
 *
 * Draft version, read 2026-12-09 from the draft's own site
 * (`https://webbotauth.github.io/draft-ietf-webbotauth-httpsig-protocol/draft-ietf-webbotauth-httpsig-protocol.txt`,
 * dated 8 December 2026, the "latest" revision): §5.2.1 defines the
 * field as a Dictionary whose member values MUST be String Items
 * containing an absolute URI whose scheme MUST be `https`. Dictionary
 * members MUST NOT carry parameters — a verifier MUST ignore a member
 * that carries any — and signers MUST send the dictionary form. The
 * earlier bare-String form (a single quoted URI, no member key) is
 * legacy: a verifier MAY accept it and treat it as a dictionary with
 * a single member whose key is the label of the signature covering
 * it. The member keyed to a signature label MUST be signed as a
 * component (`"signature-agent";key="<label>"`).
 *
 * Version drift, recorded honestly because the backlog item this
 * implements (#1639) was written against the -00 draft: -00 carried
 * a `type` parameter on each member (`directory` by default,
 * `jwks_uri`, `cimd`) naming how the URI resolves to keys. Revision
 * -01 (29 October 2026) removed those value types — every member
 * value is now a URL fetched directly as a JWK Set (§5.5), with the
 * well-known directory URI as the special case — and the current
 * revision keeps that removal (members MUST NOT carry parameters).
 * This library therefore implements the current draft: the signer
 * emits no `type` parameter, and the verifier ignores a member that
 * carries one (returning `signatureAgent: undefined` for it, as if
 * the member were absent) instead of echoing it. A caller that needs
 * -00 interop can still mint a parameterized member by setting the
 * header by hand and covering it explicitly — the `;key` component
 * resolution serializes the member with its parameters, so such a
 * signature verifies — but the member is never attributed.
 *
 * Deliberately NOT here: directory fetching. The member value only
 * names where key material lives; resolving it (fetching the URL as
 * a JWK Set, SSRF controls, caching) is the caller's job, exactly as
 * the draft's §5.5 describes it. This library verifies the signature
 * against a key the caller supplies; it never fetches a URL from the
 * header on its own.
 *
 * Attribution is NOT decided here either: `extractSignatureAgent`
 * reports what is on the wire, and `verifyWithKey` attributes it on
 * a successful result only when the signature covers the member
 * (`isSignatureAgentCovered`, draft §5.2.2) — a member the signature
 * never bound is never reported as the signer's agent.
 */

import { getHeader } from "./components.js";
import {
  canonicalizeStructuredFieldValueAs,
  parseDictionaryEntries,
} from "./structuredFields.js";

/** The header field name, lowercase (header names are case-insensitive). */
export const SIGNATURE_AGENT_HEADER = "signature-agent";

/**
 * The `Signature-Agent` member parsed for one signature label, as the
 * verifier reports it. `value` is the member string as sent on the
 * wire — the `https` URI — or `undefined` when the header is absent,
 * the label has no member, or the member is ignored (it carries
 * parameters, which the draft says a verifier MUST ignore). It is
 * also `undefined` when the member is present but not a string, or
 * the header is malformed as a whole — in both cases
 * `invalidReason` names the problem instead. `value` is echoed even
 * when the URI is invalid (a non-`https` scheme, a relative URI):
 * like `VerifyResult.nonce` / `tag`, it is the wire claim, so a
 * caller auditing a rejection sees what was rejected.
 */
export interface ParsedSignatureAgent {
  value: string | undefined;
  invalidReason: string | undefined;
}

/**
 * A Dictionary key (RFC 8941 §3.1.3): lowercase letter or `*`, then
 * key characters. A signature label used as a `Signature-Agent`
 * member key must match this — the label token shape `signRequest`
 * accepts is wider (uppercase letters, more punctuation), so a label
 * like `"Sig1"` is a valid signature label but cannot be a dictionary
 * member key, and the signer refuses to mint a `Signature-Agent`
 * member for it rather than emitting a header its own verifier would
 * reject as malformed.
 */
const DICTIONARY_KEY_RE = /^[a-z*][a-z0-9_\-.*]*$/;

/** Whether `s` parses as an absolute URI whose scheme is `https`. */
export function isHttpsUri(s: string): boolean {
  try {
    return new URL(s).protocol === "https:";
  } catch {
    return false;
  }
}

/**
 * Fail fast on a caller-supplied `signatureAgent` value that is not
 * an `https` URI: a non-string, an empty string, a relative URI, or
 * any other scheme is a configuration error (thrown, never embedded),
 * in the entry point's own words. `new URL` without a base requires
 * an absolute URI, so a relative value fails here rather than
 * minting a member no verifier could resolve.
 */
export function assertSignatureAgentUri(
  value: unknown,
  caller: "signRequest" | "addSignature" | "addResponseSignature",
): asserts value is string {
  if (typeof value !== "string" || !isHttpsUri(value))
    throw new Error(
      `${caller}: "signatureAgent" must be an absolute https URI, got ${typeof value === "string" ? JSON.stringify(value) : value === null ? "null" : typeof value}`,
    );
}

/**
 * Fail fast when a signature label cannot be a `Signature-Agent`
 * dictionary member key: the label token shape is wider than a
 * dictionary key (uppercase letters, more punctuation), so a label
 * like `"Sig1"` would mint a header no Structured Fields parser can
 * read back as a dictionary. Only checked when `signatureAgent` is
 * set — a label that never becomes a member key is unaffected.
 */
export function assertSignatureAgentLabel(
  label: string,
  caller: "signRequest" | "addSignature" | "addResponseSignature",
): void {
  if (!DICTIONARY_KEY_RE.test(label))
    throw new Error(
      `${caller}: "label" ${JSON.stringify(label)} cannot be a "Signature-Agent" dictionary member key (member keys are lowercase RFC 8941 keys); pick a lowercase label when signing with "signatureAgent"`,
    );
}

/** Serialize one `Signature-Agent` member: `label="uri"`. */
export function serializeSignatureAgentMember(
  label: string,
  uri: string,
): string {
  return `${label}="${uri.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/**
 * Whether any entry of a covered-components list binds the
 * `signature-agent` field, by base name (case-insensitive) — the
 * bare field, a `;key="<label>"` member selection, or any other
 * parameter form. The signer appends its own `;key` coverage only
 * when nothing here binds the field already, so a caller that
 * covers the field its own way is never second-guessed. A
 * surrounding pair of double quotes on the base name is stripped
 * before comparing: this library's API takes unquoted field names
 * (`content-type`), but a caller that writes the serialized wire
 * form (`"signature-agent";key="sig1"`) still means this field, and
 * must not end up with a duplicate append on top of it (the base
 * builder rejects the quoted form with its own error either way).
 */
export function coversSignatureAgentComponent(
  covered: readonly string[],
): boolean {
  return covered.some((entry) => {
    const base = (entry.toLowerCase().split(";")[0] ?? "").trim();
    const unquoted =
      base.length >= 2 && base.startsWith('"') && base.endsWith('"')
        ? base.slice(1, -1)
        : base;
    return unquoted === "signature-agent";
  });
}

/**
 * Whether this signature's covered components bind the
 * `Signature-Agent` member for `label` — the draft's §5.2.2 rule
 * ("A verifier MUST NOT attribute a signature to a member that
 * signature does not cover"), decided on the covered-component list
 * alone. A bare `signature-agent` entry (no parameters) binds the
 * whole field value, member included; a `;key="<label>"` selection
 * binds exactly that member; a `;key="<other>"` selection binds
 * only the other label's member. Any other parameter form (`;sf`,
 * `;bs`, `;req`, …) binds the field's serialization or another
 * message, not this label's agent member — so it neither attributes
 * nor polices the member. (An `;sf`-covered header is the
 * pre-existing case: the Date / Display String round-trip tests
 * cover `signature-agent;sf` to bind a serialization, and that
 * must never turn into an agent-grammar rejection.)
 * The base name is matched case-insensitively, with an optional
 * surrounding pair of double quotes stripped (this library's API
 * takes unquoted field names, but a caller may write the serialized
 * wire form). The `key` value itself is compared case-sensitively:
 * dictionary keys are lowercase by construction, and a member for
 * `"Sig1"` is a different member from one for `"sig1"`.
 */
export function isSignatureAgentCovered(
  covered: readonly string[],
  label: string,
): boolean {
  return covered.some((entry) => {
    const segments = entry.split(";");
    const baseRaw = (segments[0] ?? "").trim();
    const base =
      baseRaw.length >= 2 &&
      baseRaw.startsWith('"') &&
      baseRaw.endsWith('"')
        ? baseRaw.slice(1, -1)
        : baseRaw;
    if (base.toLowerCase() !== "signature-agent") return false;
    let sawParameter = false;
    for (const segment of segments.slice(1)) {
      sawParameter = true;
      const eq = segment.indexOf("=");
      const name =
        eq === -1 ? segment.trim() : segment.slice(0, eq).trim();
      if (name.toLowerCase() !== "key") continue;
      const rawValue =
        eq === -1 ? "" : segment.slice(eq + 1).trim();
      const value =
        rawValue.length >= 2 &&
        rawValue.startsWith('"') &&
        rawValue.endsWith('"')
          ? rawValue.slice(1, -1)
          : rawValue;
      return value === label;
    }
    // No parameters at all: the bare field is bound, member
    // included. Any other parameter form (`;sf`, `;bs`, `;req`, …)
    // binds the field's serialization or another message, not this
    // label's agent member.
    return !sawParameter;
  });
}

/**
 * Merge one member into an existing `Signature-Agent` header value,
 * or create the header when there is none: the dictionary form,
 * members joined with `", "`. A label that already has a member is a
 * caller configuration error (one member per label), as is an
 * existing value that is not a Dictionary at all — the legacy bare
 * string form cannot gain a second member, so a caller mixing the
 * two forms must pick the dictionary form. The input is never
 * mutated; the merged value is returned.
 */
export function appendSignatureAgentMember(
  existing: string | undefined,
  label: string,
  uri: string,
  caller: "signRequest" | "addSignature" | "addResponseSignature",
): string {
  const member = serializeSignatureAgentMember(label, uri);
  if (existing === undefined) return member;
  let entries;
  try {
    entries = parseDictionaryEntries(existing);
  } catch (e) {
    throw new Error(
      `${caller}: the request already carries a "signature-agent" header that is not a Dictionary Structured Field (${(e as Error).message}); a second member cannot be appended to it — send the dictionary form`,
    );
  }
  if (entries.some((entry) => entry.key === label))
    throw new Error(
      `${caller}: "signature-agent" already carries a member for label "${label}"; each label has at most one member`,
    );
  return `${existing}, ${member}`;
}

/**
 * Decode a Structured Field String serialization — the quoted form
 * `serializeBareItem` produces — back to its value, honoring the
 * `\"` and `\\` escapes. Returns `undefined` when the serialization
 * is not a quoted string at all (a Token, an Integer, `?1`, …), so
 * the caller can tell "not a string" apart from "an empty string".
 */
function decodeSfString(serialized: string): string | undefined {
  if (!serialized.startsWith('"')) return undefined;
  let out = "";
  let i = 1;
  while (i < serialized.length) {
    const c = serialized[i];
    if (c === "\\" && i + 1 < serialized.length) {
      out += serialized[i + 1];
      i += 2;
    } else if (c === '"') {
      return out;
    } else {
      out += c;
      i++;
    }
  }
  return undefined;
}

/**
 * Read the `Signature-Agent` member for one signature label out of a
 * request's headers, per the draft's §5.2.1.
 *
 * - No header, or no member for the label → absent
 *   (`value: undefined`, no `invalidReason`).
 * - Dictionary member with parameters → ignored, exactly as the
 *   draft requires (`value: undefined`, no `invalidReason`): the
 *   member is treated as if it were absent, and verification
 *   proceeds.
 * - Dictionary member whose value is not a String Item, a header
 *   that parses as neither a Dictionary nor a bare String, or a
 *   member string that is not an absolute `https` URI → invalid
 *   (`invalidReason` set; `value` carries the raw member string when
 *   one was found, so the rejection is auditable).
 * - Legacy bare-String form (`"https://…"` as the whole field value)
 *   → accepted and treated as a dictionary with a single member
 *   keyed by this label, exactly as the draft allows; parameters on
 *   the legacy string are ignored, mirroring the dictionary rule.
 *
 * Other labels' members never affect this label's result: each
 * label is validated against its own member only. This function never
 * throws for a malformed header — malformedness is reported through
 * `invalidReason`, so `verifyRequest` can converge it to
 * `INVALID_SIGNATURE_AGENT` instead of breaking its never-throws
 * contract. A `null` / non-object headers map still throws the
 * shared `getHeader` shape error, exactly as any other header read
 * would.
 */
export function extractSignatureAgent(
  headers: Record<string, string | string[] | undefined>,
  label: string,
): ParsedSignatureAgent {
  const raw = getHeader(headers, SIGNATURE_AGENT_HEADER);
  if (raw === undefined) return { value: undefined, invalidReason: undefined };
  const trimmed = raw.replace(/^[ \t]+|[ \t]+$/g, "");
  if (trimmed.length === 0)
    return {
      value: undefined,
      invalidReason:
        '"signature-agent" header is present but empty: not a valid Dictionary or bare String',
    };
  // The two wire forms are distinguishable on sight (draft §5.2.1):
  // a String Item begins with a double quote, a Dictionary member
  // key does not.
  if (trimmed.startsWith('"')) {
    let strict: string;
    try {
      strict = canonicalizeStructuredFieldValueAs(trimmed, "item");
    } catch (e) {
      return {
        value: undefined,
        invalidReason: `"signature-agent" header is not a valid bare String: ${(e as Error).message}`,
      };
    }
    const decoded = decodeSfString(strict);
    if (decoded === undefined)
      return {
        value: undefined,
        invalidReason:
          '"signature-agent" header is not a bare String Item: the legacy form must be a quoted URI string',
      };
    if (!isHttpsUri(decoded))
      return {
        value: decoded,
        invalidReason: `"signature-agent" member for label "${label}" is not an absolute https URI: ${JSON.stringify(decoded)}`,
      };
    return { value: decoded, invalidReason: undefined };
  }
  let entries;
  try {
    entries = parseDictionaryEntries(trimmed);
  } catch (e) {
    return {
      value: undefined,
      invalidReason: `"signature-agent" header is not a valid Dictionary Structured Field: ${(e as Error).message}`,
    };
  }
  const entry = entries.find((e) => e.key === label);
  if (entry === undefined) return { value: undefined, invalidReason: undefined };
  // Members carrying parameters are ignored, not rejected (draft
  // §5.2.1: "A verifier MUST ignore a member that carries
  // parameters") — this is also what makes the -00 `type` parameter
  // a no-op on the verify side (see the module header).
  if (entry.params.length > 0) return { value: undefined, invalidReason: undefined };
  const decoded = decodeSfString(entry.value);
  if (decoded === undefined)
    return {
      value: undefined,
      invalidReason: `"signature-agent" member for label "${label}" is not a String Item: member values must be https URIs`,
    };
  if (!isHttpsUri(decoded))
    return {
      value: decoded,
      invalidReason: `"signature-agent" member for label "${label}" is not an absolute https URI: ${JSON.stringify(decoded)}`,
    };
  return { value: decoded, invalidReason: undefined };
}
