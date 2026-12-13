import test from "node:test";
import assert from "node:assert/strict";
import {
  parseDictionaryEntries,
  type ParsedDictionaryEntry,
} from "../src/structuredFields.js";

// Direct pins for `parseDictionaryEntries` (backlog #1730), the
// Dictionary Structured Field splitter the Signature-Agent paths are
// built on (`extractSignatureAgent` / `appendSignatureAgentMember` in
// src/signatureAgent.ts). The helper is not part of the public export
// surface, so this file imports it from `src/structuredFields.ts`
// directly — the same direct-import pattern `assertDigestAlg.test.ts`
// uses. Until now it was only reached indirectly through the
// Signature-Agent verify path; its own contract — strict member
// serializations, parameter names in wire order, bare-key handling,
// and the named refusal messages — had no direct pin.

function entriesError(value: unknown): string {
  try {
    parseDictionaryEntries(value as string);
  } catch (err) {
    assert.ok(err instanceof Error, `expected an Error, got ${String(err)}`);
    return err.message;
  }
  assert.fail(`parseDictionaryEntries(${JSON.stringify(value)}) did not throw`);
}

test("parseDictionaryEntries reports key, strict value, and params per member in wire order", () => {
  const entries: ParsedDictionaryEntry[] = parseDictionaryEntries(
    'sig1="https://agent.example", count=42, ratio=1.5, flag, token=abc',
  );
  assert.deepEqual(entries, [
    // A String member serializes as its quoted form.
    { key: "sig1", value: '"https://agent.example"', params: [] },
    { key: "count", value: "42", params: [] },
    // Decimals serialize with exactly three fractional digits.
    { key: "ratio", value: "1.500", params: [] },
    // A bare key is a Boolean-true member and serializes as `?1`.
    { key: "flag", value: "?1", params: [] },
    { key: "token", value: "abc", params: [] },
  ]);
});

test("parseDictionaryEntries lists parameter names in wire order, values excluded", () => {
  // Three parameters in a deliberate non-alphabetical wire order: a
  // reversed or sorted `params` array fails this pin. Parameter
  // values appear neither in `params` (names only) nor in `value`
  // (parameters excluded), which is what lets a caller apply rules
  // like "ignore a Signature-Agent member that carries parameters"
  // from `params.length` alone.
  assert.deepEqual(parseDictionaryEntries('a=1;z=2;y;x="s"'), [
    { key: "a", value: "1", params: ["z", "y", "x"] },
  ]);
  assert.deepEqual(
    parseDictionaryEntries(
      'sig1="https://agent.example", sig2="https://other.example";type=web-bot',
    ),
    [
      { key: "sig1", value: '"https://agent.example"', params: [] },
      { key: "sig2", value: '"https://other.example"', params: ["type"] },
    ],
  );
});

test("parseDictionaryEntries handles bare-key members, with and without parameters", () => {
  assert.deepEqual(parseDictionaryEntries("flag"), [
    { key: "flag", value: "?1", params: [] },
  ]);
  assert.deepEqual(parseDictionaryEntries("flag;v=1;w"), [
    { key: "flag", value: "?1", params: ["v", "w"] },
  ]);
  // A lone token-shaped value is a one-member Dictionary whose member
  // is a bare key — the shape distinction the Signature-Agent legacy
  // bare-String form relies on (a quoted string is NOT a dictionary,
  // pinned below).
  assert.deepEqual(parseDictionaryEntries("abc"), [
    { key: "abc", value: "?1", params: [] },
  ]);
});

test("parseDictionaryEntries serializes inner lists strictly, item params inside, list params outside", () => {
  assert.deepEqual(
    parseDictionaryEntries('a=(1 2;inner=3 "x");outer=9, b=(), c=();x=1'),
    [
      // The inner items keep their own parameters inside the value;
      // the list's own parameter lands in `params`.
      { key: "a", value: '(1 2;inner=3 "x")', params: ["outer"] },
      { key: "b", value: "()", params: [] },
      { key: "c", value: "()", params: ["x"] },
    ],
  );
});

test("parseDictionaryEntries returns the strict serialization of every bare-item kind", () => {
  assert.deepEqual(
    parseDictionaryEntries(
      'i=007, n=-42, d=-0.25, s="x,y", esc="a\\"b\\\\c", byt=:aGVsbG8=:, t=?1, f=?0, dt=@123, dsp=%"a%20b", e=""',
    ),
    [
      // Integer leading zeros are dropped by strict serialization.
      { key: "i", value: "7", params: [] },
      { key: "n", value: "-42", params: [] },
      { key: "d", value: "-0.250", params: [] },
      // A comma inside a String does not split the member.
      { key: "s", value: '"x,y"', params: [] },
      // `\"` and `\\` escapes round-trip through the strict form.
      { key: "esc", value: '"a\\"b\\\\c"', params: [] },
      { key: "byt", value: ":aGVsbG8=:", params: [] },
      { key: "t", value: "?1", params: [] },
      { key: "f", value: "?0", params: [] },
      { key: "dt", value: "@123", params: [] },
      // Display Strings decode percent-escapes, then re-serialize
      // strictly (a decoded space travels literally).
      { key: "dsp", value: '%"a b"', params: [] },
      { key: "e", value: '""', params: [] },
    ],
  );
});

test("parseDictionaryEntries tolerates optional whitespace around the value and its members", () => {
  const expected: ParsedDictionaryEntry[] = [
    { key: "a", value: "1", params: ["x"] },
    { key: "b", value: "2", params: [] },
  ];
  assert.deepEqual(parseDictionaryEntries("a=1;x=2, b=2"), expected);
  // Leading/trailing OWS (spaces and tabs), OWS before the comma,
  // and the space RFC 8941 parsing discards after ";" all parse to
  // the same entries.
  assert.deepEqual(parseDictionaryEntries(" \t a=1; x=2 ,\tb=2 \t "), expected);
});

test("parseDictionaryEntries accepts the full dictionary key charset", () => {
  assert.deepEqual(parseDictionaryEntries("a-b_c.d*e=1, *=2"), [
    { key: "a-b_c.d*e", value: "1", params: [] },
    { key: "*", value: "2", params: [] },
  ]);
});

test("parseDictionaryEntries reports duplicate keys in wire order instead of rejecting the field", () => {
  // Duplicate keys are malformed per RFC 9651, but the helper's
  // documented contract is to report what is on the wire; the
  // first member with a key wins when a caller looks one up.
  const entries = parseDictionaryEntries("a=1, a=2");
  assert.deepEqual(entries, [
    { key: "a", value: "1", params: [] },
    { key: "a", value: "2", params: [] },
  ]);
  assert.equal(entries.find((e) => e.key === "a")?.value, "1");
});

test("parseDictionaryEntries rejects empty and whitespace-only values by name", () => {
  assert.equal(
    entriesError(""),
    "empty value is not a valid Dictionary Structured Field",
  );
  assert.equal(
    entriesError(" \t "),
    "empty value is not a valid Dictionary Structured Field",
  );
});

test("parseDictionaryEntries rejects trailing characters after the dictionary by name", () => {
  assert.equal(
    entriesError("a=1 b=2"),
    'not a valid Dictionary Structured Field value: expected "," between dictionary members (at offset 4)',
  );
  assert.equal(
    entriesError("a=1)"),
    'not a valid Dictionary Structured Field value: expected "," between dictionary members (at offset 3)',
  );
  assert.equal(
    entriesError("a=1,"),
    "not a valid Dictionary Structured Field value: trailing comma in dictionary (at offset 4)",
  );
});

test("parseDictionaryEntries rejects values that are not dictionaries by name", () => {
  // Keys are lowercase-only.
  assert.equal(
    entriesError("A=1"),
    'not a valid Dictionary Structured Field value: expected a key (lowercase letter or "*") (at offset 0)',
  );
  // The legacy bare-String form is not a Dictionary; callers must
  // distinguish the two wire forms before calling this helper.
  assert.equal(
    entriesError('"https://agent.example"'),
    'not a valid Dictionary Structured Field value: expected a key (lowercase letter or "*") (at offset 0)',
  );
  // Parameter names follow the same lowercase key rule.
  assert.equal(
    entriesError("a=1;X=2"),
    'not a valid Dictionary Structured Field value: expected a key (lowercase letter or "*") (at offset 4)',
  );
  assert.equal(
    entriesError('a="x'),
    "not a valid Dictionary Structured Field value: unterminated string (at offset 4)",
  );
});

test("parseDictionaryEntries rejects non-string values with the named guard message", () => {
  assert.equal(
    entriesError(undefined),
    'parseDictionaryEntries: "value" must be a string, got undefined',
  );
  // `null` is named explicitly instead of surfacing as `object`.
  assert.equal(
    entriesError(null),
    'parseDictionaryEntries: "value" must be a string, got null',
  );
  assert.equal(
    entriesError(42),
    'parseDictionaryEntries: "value" must be a string, got number',
  );
  assert.equal(
    entriesError(true),
    'parseDictionaryEntries: "value" must be a string, got boolean',
  );
  assert.equal(
    entriesError({}),
    'parseDictionaryEntries: "value" must be a string, got object',
  );
  assert.equal(
    entriesError([]),
    'parseDictionaryEntries: "value" must be a string, got object',
  );
});
