/**
 * Minimal RFC 9651 (HTTP Structured Fields) parser and strict
 * serializer, used only for the RFC 9421 §2.1.1 `;sf` component
 * parameter: a covered header field's value is parsed as a Structured
 * Field and re-serialized with the formal serialization rules of
 * RFC 9651 §4, so insignificant whitespace and formatting differences
 * in the wire value canonicalize to identical signature-base bytes on
 * the signer and the verifier.
 *
 * Scope (honest): this implements the RFC 9651 data types — Integer,
 * Decimal, String, Token, Byte Sequence, Boolean, Date, and Display
 * String, plus Parameters, Inner Lists, Lists, and Dictionaries.
 * A value that parses as none of the types fails closed, as does any
 * value that violates the strict parsing rules of RFC 9651 §4.2
 * (e.g. a Decimal Date, an uppercase percent-escape in a Display
 * String, or percent-encoded bytes that are not valid UTF-8).
 *
 * Type selection: RFC 9421 requires the application to know the
 * field's Structured Field type, but the `;sf` flag itself does not
 * carry it. By default `canonicalizeStructuredFieldValue` tries
 * Dictionary, then List, then Item, accepting the first type that
 * consumes the entire value. For values whose type is unambiguous —
 * the Dictionary/List/Item shapes gateways actually sign — every
 * candidate type that parses at all serializes to the same strict
 * bytes (a lone Token, Integer, String, Date, or Display String
 * parses identically as a one-member List and as an Item; a bare
 * Dictionary key and a List Token coincide), so the precedence cannot
 * change the result for well-typed values. A value that is not a
 * valid Structured Field of any type is a hard error on both sides.
 *
 * A caller that DOES know a field's type pins it with a per-field
 * type registry (`SignOptions.structuredFieldTypes` /
 * `VerifyOptions.structuredFieldTypes`, see components.ts): a
 * registered field is parsed ONLY as its registered type, so a value
 * that the trial order would have rescued via an earlier type
 * (e.g. a Dictionary-shaped value registered as a List) fails
 * closed instead of silently serializing under the wrong type.
 * Unregistered fields keep the trial order above, unchanged.
 */

type SfBareItem =
  | { kind: "int"; text: string }
  | { kind: "dec"; neg: boolean; intPart: string; fracPart: string }
  | { kind: "string"; value: string }
  | { kind: "token"; value: string }
  | { kind: "bytes"; base64: string }
  | { kind: "bool"; value: boolean }
  | { kind: "date"; text: string }
  | { kind: "display-string"; value: string };

/** A parameter value, or `null` for a bare `;name` flag (Boolean true). */
type SfParamValue = SfBareItem | null;
type SfParams = Array<[string, SfParamValue]>;

interface SfItem {
  type: "item";
  bare: SfBareItem;
  params: SfParams;
}

interface SfInnerList {
  type: "inner-list";
  items: SfItem[];
  params: SfParams;
}

type SfListMember = SfItem | SfInnerList;

interface SfDictEntry {
  key: string;
  member: SfListMember;
}

const KEY_START = /[a-z*]/;
const KEY_CHAR = /[a-z0-9_\-.*]/;
const TOKEN_START = /[A-Za-z*]/;
const TOKEN_CHAR = /[A-Za-z0-9!#$%&'*+\-.^_`|~/:]/;

class SfParser {
  private pos = 0;

  constructor(private readonly input: string) {}

  get atEnd(): boolean {
    return this.pos >= this.input.length;
  }

  private peek(): string | undefined {
    return this.input[this.pos];
  }

  private fail(detail: string): Error {
    return new Error(`${detail} (at offset ${this.pos})`);
  }

  skipOws(): void {
    while (!this.atEnd && (this.input[this.pos] === " " || this.input[this.pos] === "\t")) {
      this.pos++;
    }
  }

  /** Parse a Dictionary/List key or a parameter name (RFC 8941 §3.1.2 / §3.1.3). */
  parseKey(): string {
    const start = this.pos;
    const first = this.peek();
    if (first === undefined || !KEY_START.test(first)) {
      throw this.fail("expected a key (lowercase letter or \"*\")");
    }
    this.pos++;
    while (!this.atEnd && KEY_CHAR.test(this.input[this.pos] ?? "")) this.pos++;
    return this.input.slice(start, this.pos);
  }

  private parseIntegerOrDecimal(): SfBareItem {
    let neg = false;
    if (this.peek() === "-") {
      neg = true;
      this.pos++;
    }
    const intStart = this.pos;
    while (!this.atEnd && /[0-9]/.test(this.input[this.pos] ?? "")) this.pos++;
    const intDigits = this.input.slice(intStart, this.pos);
    if (intDigits.length === 0) throw this.fail("expected digits in a number");
    if (this.peek() === ".") {
      if (intDigits.length > 12) {
        throw this.fail("decimal integer part exceeds 12 digits");
      }
      this.pos++;
      const fracStart = this.pos;
      while (!this.atEnd && /[0-9]/.test(this.input[this.pos] ?? "")) this.pos++;
      const fracDigits = this.input.slice(fracStart, this.pos);
      if (fracDigits.length < 1 || fracDigits.length > 3) {
        throw this.fail("decimal fractional part must have 1 to 3 digits");
      }
      return { kind: "dec", neg, intPart: intDigits, fracPart: fracDigits };
    }
    if (intDigits.length > 15) {
      throw this.fail("integer exceeds 15 digits");
    }
    const value = Number(intDigits);
    return { kind: "int", text: String(neg ? -value : value) };
  }

  private parseString(): SfBareItem {
    this.pos++; // opening DQUOTE
    let out = "";
    for (;;) {
      const c = this.peek();
      if (c === undefined) throw this.fail("unterminated string");
      if (c === '"') {
        this.pos++;
        return { kind: "string", value: out };
      }
      if (c === "\\") {
        const next = this.input[this.pos + 1];
        if (next !== '"' && next !== "\\") {
          throw this.fail('invalid escape in string (only \\" and \\\\ are allowed)');
        }
        out += next;
        this.pos += 2;
        continue;
      }
      const code = c.charCodeAt(0);
      if (code < 0x20 || code === 0x7f) {
        throw this.fail("control character in string");
      }
      out += c;
      this.pos++;
    }
  }

  private parseToken(): SfBareItem {
    const start = this.pos;
    const first = this.peek();
    if (first === undefined || !TOKEN_START.test(first)) {
      throw this.fail("expected a token");
    }
    this.pos++;
    while (!this.atEnd && TOKEN_CHAR.test(this.input[this.pos] ?? "")) this.pos++;
    return { kind: "token", value: this.input.slice(start, this.pos) };
  }

  private parseByteSequence(): SfBareItem {
    this.pos++; // opening ":"
    const start = this.pos;
    while (!this.atEnd && this.input[this.pos] !== ":") this.pos++;
    if (this.atEnd) throw this.fail("unterminated byte sequence");
    const raw = this.input.slice(start, this.pos);
    this.pos++; // closing ":"
    if (raw.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(raw)) {
      throw this.fail("invalid base64 in byte sequence");
    }
    // Re-encode so the strict output is the canonical base64 of the bytes.
    return { kind: "bytes", base64: Buffer.from(raw, "base64").toString("base64") };
  }

  private parseBoolean(): SfBareItem {
    const c = this.input[this.pos + 1];
    if (c !== "0" && c !== "1") throw this.fail('boolean must be "?0" or "?1"');
    this.pos += 2;
    return { kind: "bool", value: c === "1" };
  }

  /**
   * Parse a Date (RFC 9651 §3.3.7 / §4.2.9): `@` followed by an
   * Integer. A Date is a (possibly negative) delta in seconds from
   * 1970-01-01T00:00:00Z, so a leading `-` is valid and the
   * 15-digit Integer bound applies; a Decimal (`@1.5`) fails closed.
   * The canonical text reuses the Integer normalization (leading
   * zeros dropped, `-0` becomes `0`).
   */
  private parseDate(): SfBareItem {
    this.pos++; // "@"
    const parsed = this.parseIntegerOrDecimal();
    if (parsed.kind !== "int") {
      throw this.fail("date must be an integer number of seconds, not a decimal");
    }
    return { kind: "date", text: parsed.text };
  }

  /**
   * Parse a Display String (RFC 9651 §3.3.8 / §4.2.10): `%` followed
   * by a DQUOTE-delimited run in which non-ASCII content travels as
   * percent-encoded UTF-8 bytes. Strictness, per the algorithm:
   * raw control or non-ASCII characters fail; a `%` escape needs
   * exactly two following characters in `0-9`/`a-f` (lowercase hex
   * ONLY — uppercase `%C3` fails); the accumulated bytes must decode
   * as strict UTF-8 when the closing DQUOTE is reached. There are no
   * backslash escapes in Display Strings: a `\` is a literal byte,
   * so `%"a\"b"` ends the string at the `"` after the backslash and
   * the trailing `b"` fails at the top level.
   */
  private parseDisplayString(): SfBareItem {
    this.pos++; // "%"
    if (this.peek() !== '"') {
      throw this.fail('display string must start with %"');
    }
    this.pos++; // opening DQUOTE
    const bytes: number[] = [];
    for (;;) {
      const c = this.peek();
      if (c === undefined) throw this.fail("unterminated display string");
      const code = c.charCodeAt(0);
      if (code < 0x20 || code >= 0x7f) {
        throw this.fail("control or non-ASCII character in display string (non-ASCII must be percent-encoded)");
      }
      if (c === "%") {
        const h1 = this.input[this.pos + 1];
        const h2 = this.input[this.pos + 2];
        if (
          h1 === undefined ||
          h2 === undefined ||
          !/[0-9a-f]/.test(h1) ||
          !/[0-9a-f]/.test(h2)
        ) {
          throw this.fail("invalid percent-escape in display string (expected two lowercase hex digits)");
        }
        bytes.push(parseInt(h1 + h2, 16));
        this.pos += 3;
        continue;
      }
      if (c === '"') {
        this.pos++;
        try {
          const value = new TextDecoder("utf-8", { fatal: true }).decode(
            new Uint8Array(bytes),
          );
          return { kind: "display-string", value };
        } catch {
          throw this.fail("display string percent-encoded bytes are not valid UTF-8");
        }
      }
      bytes.push(code);
      this.pos++;
    }
  }

  parseBareItem(): SfBareItem {
    const c = this.peek();
    if (c === undefined) throw this.fail("expected a value");
    if (c === "-" || /[0-9]/.test(c)) return this.parseIntegerOrDecimal();
    if (c === '"') return this.parseString();
    if (c === "?") return this.parseBoolean();
    if (c === ":") return this.parseByteSequence();
    if (c === "@") return this.parseDate();
    if (c === "%") return this.parseDisplayString();
    if (TOKEN_START.test(c)) return this.parseToken();
    throw this.fail(`unexpected character "${c}"`);
  }

  parseParams(): SfParams {
    const params: SfParams = [];
    while (this.peek() === ";") {
      this.pos++;
      // RFC 8941 parsing discards optional whitespace after ";".
      while (this.peek() === " ") this.pos++;
      const name = this.parseKey();
      let value: SfParamValue = null;
      if (this.peek() === "=") {
        this.pos++;
        value = this.parseBareItem();
      }
      params.push([name, value]);
    }
    return params;
  }

  parseItem(): SfItem {
    const bare = this.parseBareItem();
    const params = this.parseParams();
    return { type: "item", bare, params };
  }

  parseInnerList(): SfInnerList {
    this.pos++; // "("
    const items: SfItem[] = [];
    for (;;) {
      this.skipOws();
      if (this.peek() === ")") {
        this.pos++;
        break;
      }
      if (this.atEnd) throw this.fail("unterminated inner list");
      items.push(this.parseItem());
      const next = this.peek();
      if (next !== " " && next !== "\t" && next !== ")") {
        throw this.fail("inner-list items must be separated by whitespace");
      }
    }
    return { type: "inner-list", items, params: this.parseParams() };
  }

  private parseListMember(): SfListMember {
    return this.peek() === "(" ? this.parseInnerList() : this.parseItem();
  }

  /** Parse a full List; the caller checks that the input is fully consumed. */
  parseList(): SfListMember[] {
    const members: SfListMember[] = [this.parseListMember()];
    for (;;) {
      this.skipOws();
      if (this.atEnd) return members;
      if (this.peek() !== ",") throw this.fail('expected "," between list members');
      this.pos++;
      this.skipOws();
      if (this.atEnd) throw this.fail("trailing comma in list");
      members.push(this.parseListMember());
    }
  }

  /** Parse a full Dictionary; the caller checks full consumption. */
  parseDictionary(): SfDictEntry[] {
    const entries: SfDictEntry[] = [];
    for (;;) {
      const key = this.parseKey();
      let member: SfListMember;
      if (this.peek() === "=") {
        this.pos++;
        member = this.parseListMember();
      } else {
        // Bare key: the member is Boolean true carrying any parameters.
        member = { type: "item", bare: { kind: "bool", value: true }, params: this.parseParams() };
      }
      entries.push({ key, member });
      this.skipOws();
      if (this.atEnd) return entries;
      if (this.peek() !== ",") throw this.fail('expected "," between dictionary members');
      this.pos++;
      this.skipOws();
      if (this.atEnd) throw this.fail("trailing comma in dictionary");
    }
  }
}

// ---------------------------------------------------------------------------
// Strict serialization (RFC 9651 §4)
// ---------------------------------------------------------------------------

/**
 * Serialize a Display String (RFC 9651 §4.1.11): UTF-8 encode the
 * decoded value, then percent-encode `%`, DQUOTE, and every byte
 * outside printable ASCII (`%x00-1f`, `%x7f-ff`) with lowercase hex;
 * all other bytes travel literally. A backslash is NOT escaped — it
 * is a printable ASCII byte, so it round-trips raw. Lone surrogates
 * are not Unicode scalar values and fail serialization.
 */
function serializeDisplayString(value: string): string {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
        continue;
      }
      throw new Error("display string contains a lone surrogate");
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error("display string contains a lone surrogate");
    }
  }
  const bytes = Buffer.from(value, "utf8");
  let out = '%"';
  for (const b of bytes) {
    if (b === 0x25 || b === 0x22 || b < 0x20 || b >= 0x7f) {
      out += `%${b.toString(16).padStart(2, "0")}`;
    } else {
      out += String.fromCharCode(b);
    }
  }
  return `${out}"`;
}

function serializeBareItem(bare: SfBareItem): string {
  switch (bare.kind) {
    case "int":
      return bare.text;
    case "dec":
      return `${bare.neg ? "-" : ""}${Number(bare.intPart)}.${bare.fracPart.padEnd(3, "0")}`;
    case "string":
      return `"${bare.value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
    case "token":
      return bare.value;
    case "bytes":
      return `:${bare.base64}:`;
    case "bool":
      return bare.value ? "?1" : "?0";
    case "date":
      return `@${bare.text}`;
    case "display-string":
      return serializeDisplayString(bare.value);
  }
}

function serializeParams(params: SfParams): string {
  return params
    .map(([name, value]) => `;${name}${value === null ? "" : `=${serializeBareItem(value)}`}`)
    .join("");
}

function serializeMember(member: SfListMember): string {
  if (member.type === "inner-list") {
    const inner = member.items.map(serializeMember).join(" ");
    return `(${inner})${serializeParams(member.params)}`;
  }
  return `${serializeBareItem(member.bare)}${serializeParams(member.params)}`;
}

function serializeDictionary(entries: SfDictEntry[]): string {
  return entries
    .map(({ key, member }) => {
      // A bare key (Boolean-true member) serializes as just the key,
      // plus its parameters when it carries any (RFC 8941 §4.1.2).
      if (member.type === "item" && member.bare.kind === "bool" && member.bare.value) {
        return `${key}${serializeParams(member.params)}`;
      }
      return `${key}=${serializeMember(member)}`;
    })
    .join(", ");
}

/**
 * One member of a parsed Dictionary Structured Field, in a shape a
 * caller can inspect without re-parsing: the member key, the strict
 * serialization of its bare value (parameters excluded — a String
 * member serializes as its quoted form, a bare key as `?1`, an Inner
 * List as `(...)`), and the parameter names it carries, in wire
 * order. Duplicate keys are not rejected here: like
 * `serializeDictionaryMemberValue`, the first member with a key wins
 * when a caller looks one up — a duplicate-key dictionary is
 * malformed per RFC 9651, but this helper reports what is on the
 * wire rather than failing the whole field for it.
 *
 * Throws a descriptive `Error` when `value` is empty or is not a
 * valid Dictionary. A non-string `value` is rejected with a named
 * error up front.
 */
export interface ParsedDictionaryEntry {
  key: string;
  /** Strict serialization of the member's bare value, parameters excluded. */
  value: string;
  /** Parameter names carried by the member, in wire order (empty when none). */
  params: string[];
}

export function parseDictionaryEntries(value: string): ParsedDictionaryEntry[] {
  assertStructuredFieldValueString("parseDictionaryEntries", value);
  const input = value.replace(/^[ \t]+|[ \t]+$/g, "");
  if (input.length === 0) {
    throw new Error("empty value is not a valid Dictionary Structured Field");
  }
  const p = new SfParser(input);
  let entries: SfDictEntry[];
  try {
    entries = p.parseDictionary();
    p.skipOws();
    if (!p.atEnd) throw new Error("trailing characters after dictionary");
  } catch (err) {
    throw new Error(
      `not a valid Dictionary Structured Field value: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return entries.map(({ key, member }) => ({
    key,
    value:
      member.type === "inner-list"
        ? `(${member.items.map(serializeMember).join(" ")})`
        : serializeBareItem(member.bare),
    params: member.params.map(([name]) => name),
  }));
}

/**
 * Parse `value` as an HTTP Structured Field and return its strict
 * (canonical) serialization per RFC 9651 §4 — the component value a
 * `;sf` covered component contributes to the signature base.
 *
 * Throws a descriptive `Error` when the value is empty or is not a
 * valid Structured Field of any supported type; see the module header
 * for the Dictionary → List → Item selection rule and its limits.
 * A non-string `value` is rejected with a named error up front.
 */

/**
 * Reject a non-string Structured Field value with a named configuration
 * error (`"<fn>: \"value\" must be a string, got …"`, `null` named
 * explicitly) instead of a bare `TypeError` from the first dereference
 * (`reading 'replace'`). The wording follows the `contentDigest` /
 * `digest` `"body" must be a string, a Buffer, or a Uint8Array, got …` family, and
 * matches the shared `assertStringParam` in components.ts — which this
 * module cannot import, because components.ts imports this module.
 * (Backlog #1379.)
 */
function assertStructuredFieldValueString(
  caller: string,
  value: unknown,
): asserts value is string {
  if (typeof value !== "string") {
    throw new Error(
      `${caller}: "value" must be a string, got ${value === null ? "null" : typeof value}`,
    );
  }
}

/**
 * Parse `value` as a Dictionary Structured Field and return the strict
 * serialization of the single member named `key` — the component value
 * a RFC 9421 §2.1.1 `;key="…"` covered component contributes to the
 * signature base. Per RFC 9421 §2.1.2.1.2 the member value is
 * serialized as an Item or Inner List (RFC 8941 §4.1.2) WITHOUT the
 * Dictionary key itself, so a bare key (a Boolean-true member)
 * serializes as `?1`, parameters stay attached to the member value,
 * and members other than `key` contribute nothing.
 *
 * Throws a descriptive `Error` when the value is not a Dictionary or
 * the named member is absent — the caller (sign/verify) fails closed
 * rather than signing an empty or whole-field value by mistake.
 * A non-string `value` is rejected with a named error up front.
 */
export function serializeDictionaryMemberValue(value: string, key: string): string {
  assertStructuredFieldValueString(
    "serializeDictionaryMemberValue",
    value,
  );
  const input = value.replace(/^[ \t]+|[ \t]+$/g, "");
  if (input.length === 0) {
    throw new Error("empty value is not a valid Dictionary Structured Field");
  }
  const p = new SfParser(input);
  let entries: SfDictEntry[];
  try {
    entries = p.parseDictionary();
    p.skipOws();
    if (!p.atEnd) throw new Error("trailing characters after dictionary");
  } catch (err) {
    throw new Error(
      `not a valid Dictionary Structured Field value: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const entry = entries.find((e) => e.key === key);
  if (entry === undefined) {
    throw new Error(`dictionary member "${key}" is not present in the field value`);
  }
  return serializeMember(entry.member);
}

/** A field's RFC 9651 Structured Field type, as pinned by a type registry. */
export type StructuredFieldType = "dictionary" | "list" | "item";

const STRUCTURED_FIELD_TYPES: ReadonlySet<string> = new Set([
  "dictionary",
  "list",
  "item",
]);

function parseDictionaryValue(input: string): string {
  const p = new SfParser(input);
  const dict = p.parseDictionary();
  p.skipOws();
  if (!p.atEnd) throw new Error("trailing characters after dictionary");
  return serializeDictionary(dict);
}

function parseListValue(input: string): string {
  const p = new SfParser(input);
  const list = p.parseList();
  p.skipOws();
  if (!p.atEnd) throw new Error("trailing characters after list");
  return list.map(serializeMember).join(", ");
}

function parseItemValue(input: string): string {
  const p = new SfParser(input);
  const item = p.parseItem();
  p.skipOws();
  if (!p.atEnd) throw new Error("trailing characters after item");
  return serializeMember(item);
}

/**
 * Parse `value` as exactly one Structured Field type and return its
 * strict serialization — the registry path. Unlike the trial order,
 * no other type is attempted: a value that only parses as a different
 * type is a hard error, so a gateway that knows a field is a List
 * never silently signs it as a Dictionary.
 *
 * Throws a descriptive `Error` when `type` is not a supported type,
 * when the value is empty, or when it does not parse as `type`.
 * A non-string `value` is rejected with a named error up front.
 */
export function canonicalizeStructuredFieldValueAs(
  value: string,
  type: StructuredFieldType,
): string {
  assertStructuredFieldValueString(
    "canonicalizeStructuredFieldValueAs",
    value,
  );
  const input = value.replace(/^[ \t]+|[ \t]+$/g, "");
  if (input.length === 0) {
    throw new Error("empty value is not a valid Structured Field");
  }
  const label =
    type === "dictionary" ? "Dictionary" : type === "list" ? "List" : "Item";
  try {
    if (type === "dictionary") return parseDictionaryValue(input);
    if (type === "list") return parseListValue(input);
    if (type === "item") return parseItemValue(input);
    throw new Error(
      `invalid Structured Field type ${JSON.stringify(type)}: expected "dictionary" | "list" | "item"`,
    );
  } catch (err) {
    if (
      err instanceof Error &&
      err.message.startsWith("invalid Structured Field type")
    ) {
      throw err;
    }
    throw new Error(
      `not a valid ${label} Structured Field value: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

export function canonicalizeStructuredFieldValue(value: string): string {
  assertStructuredFieldValueString(
    "canonicalizeStructuredFieldValue",
    value,
  );
  const input = value.replace(/^[ \t]+|[ \t]+$/g, "");
  if (input.length === 0) {
    throw new Error("empty value is not a valid Structured Field");
  }
  const attempts: Array<() => string> = [
    () => parseDictionaryValue(input),
    () => parseListValue(input),
    () => parseItemValue(input),
  ];
  let firstError: Error | undefined;
  for (const attempt of attempts) {
    try {
      return attempt();
    } catch (err) {
      firstError ??= err instanceof Error ? err : new Error(String(err));
    }
  }
  throw new Error(
    `not a valid Structured Field value: ${firstError?.message ?? "parse failed"}`,
  );
}

/**
 * Validate a per-field type registry (`field name → type`) as a
 * caller configuration error: the registry must be an object, every
 * field name must be a non-empty string, every type must be one of
 * `"dictionary" | "list" | "item"`, and two keys that differ only by
 * case (header field names are case-insensitive) must not map the
 * same field to two types. `undefined` (no registry) is valid.
 * `context` names the caller (e.g. `"signRequest"`), matching the
 * library's other configuration-error wording.
 */
export function assertStructuredFieldTypes(
  registry: Record<string, StructuredFieldType> | undefined,
  context: string,
): void {
  if (registry === undefined) return;
  if (
    typeof registry !== "object" ||
    registry === null ||
    Array.isArray(registry)
  ) {
    throw new Error(
      `${context}: \`structuredFieldTypes\` must be a field-name → type object, got ${registry === null ? "null" : Array.isArray(registry) ? "an array" : typeof registry}`,
    );
  }
  const seen = new Set<string>();
  for (const [field, type] of Object.entries(registry)) {
    if (typeof field !== "string" || field.length === 0) {
      throw new Error(
        `${context}: \`structuredFieldTypes\` field names must be non-empty strings`,
      );
    }
    const lowered = field.toLowerCase();
    if (seen.has(lowered)) {
      throw new Error(
        `${context}: \`structuredFieldTypes\` maps field "${field}" twice (field names are case-insensitive)`,
      );
    }
    seen.add(lowered);
    if (typeof type !== "string" || !STRUCTURED_FIELD_TYPES.has(type)) {
      throw new Error(
        `${context}: \`structuredFieldTypes["${field}"]\` must be "dictionary" | "list" | "item", got ${typeof type === "string" ? JSON.stringify(type) : typeof type}`,
      );
    }
  }
}

/**
 * Look up one field's registered type, case-insensitively (header
 * field names are case-insensitive). Returns `undefined` for an
 * unregistered field. A registered entry with an invalid type throws
 * rather than falling back to the trial order, so a direct
 * `buildSignatureBase` caller that skips the sign/verify asserts
 * still fails closed instead of silently ignoring its own registry.
 *
 * A `null` / non-object registry or a non-string field name is a
 * caller bug and throws a named `Error` here, before `Object.entries`
 * / `toLowerCase` dereference it — a `null` used to escape as a bare
 * `TypeError` (`Cannot convert undefined or null to object` /
 * `reading 'toLowerCase'`), and a non-object registry such as `42`
 * used to be silently treated as "no registry" (`undefined`). The
 * registry wording follows `assertStructuredFieldTypes` (with this
 * function's name as the prefix) and the field wording follows the
 * shared `assertStringParam` in components.ts — which this module
 * cannot import, because components.ts imports this module. The
 * sign/verify entry points already refuse a `null` registry through
 * `assertStructuredFieldTypes` before they reach this lookup, so this
 * guard only fires for a caller that imports the helper (or
 * `buildSignatureBase` / `resolveComponent`) directly. (Backlog
 * #1391.)
 */
export function lookupStructuredFieldType(
  registry: Record<string, StructuredFieldType> | undefined,
  field: string,
): StructuredFieldType | undefined {
  if (registry === undefined) return undefined;
  if (
    typeof registry !== "object" ||
    registry === null ||
    Array.isArray(registry)
  ) {
    throw new Error(
      `lookupStructuredFieldType: \`structuredFieldTypes\` must be a field-name → type object, got ${registry === null ? "null" : Array.isArray(registry) ? "an array" : typeof registry}`,
    );
  }
  if (typeof field !== "string") {
    throw new Error(
      `lookupStructuredFieldType: "field" must be a string, got ${field === null ? "null" : typeof field}`,
    );
  }
  const want = field.toLowerCase();
  for (const [name, type] of Object.entries(registry)) {
    if (name.toLowerCase() === want) {
      if (typeof type !== "string" || !STRUCTURED_FIELD_TYPES.has(type)) {
        throw new Error(
          `structuredFieldTypes: field "${name}" must be "dictionary" | "list" | "item", got ${typeof type === "string" ? JSON.stringify(type) : typeof type}`,
        );
      }
      return type;
    }
  }
  return undefined;
}
