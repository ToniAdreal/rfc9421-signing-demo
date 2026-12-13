import test from "node:test";
import assert from "node:assert/strict";
import {
  SIGNATURE_AGENT_HEADER,
  appendSignatureAgentMember,
  assertSignatureAgentLabel,
  assertSignatureAgentUri,
  coversSignatureAgentComponent,
  extractSignatureAgent,
  isHttpsUri,
  isSignatureAgentCovered,
  serializeSignatureAgentMember,
  type ParsedSignatureAgent,
} from "../src/signatureAgent.js";

// Direct pins for the Signature-Agent helper surface (backlog #1733),
// the Web Bot Auth draft §5.2.1/§5.2.2 wire-shape module in
// src/signatureAgent.ts. None of these helpers is part of the public
// export surface, so this file imports them from
// `src/signatureAgent.ts` directly — the same direct-import pattern
// `parseDictionaryEntries.test.ts` and `assertDigestAlg.test.ts` use.
// Until now they were only reached indirectly through the sign/verify
// paths (`signatureAgent.test.ts` pins the integration contract);
// their own contracts — the https-only URI rule, the coverage
// attribution rules, the two wire forms `extractSignatureAgent`
// distinguishes, and the named refusal messages — had no direct pin.

const AGENT = "https://keys.example.com/jwks.json";
const AGENT2 = "https://gateway.example.com/.well-known/jwks.json";
const ABSENT: ParsedSignatureAgent = {
  value: undefined,
  invalidReason: undefined,
};

function thrownMessage(fn: () => unknown): string {
  try {
    fn();
  } catch (err) {
    assert.ok(err instanceof Error, `expected an Error, got ${String(err)}`);
    return err.message;
  }
  assert.fail("expected the call to throw");
}

test("SIGNATURE_AGENT_HEADER is the lowercase field name", () => {
  assert.equal(SIGNATURE_AGENT_HEADER, "signature-agent");
});

test("isHttpsUri accepts absolute https URIs", () => {
  assert.equal(isHttpsUri(AGENT), true);
  assert.equal(isHttpsUri("https://example.com:8443/a?b=c#d"), true);
  // Scheme and host case do not matter: the URL parser normalizes
  // the scheme before the comparison.
  assert.equal(isHttpsUri("HTTPS://KEYS.EXAMPLE.COM/x"), true);
  // The WHATWG URL parser trims surrounding whitespace, so a padded
  // spelling still parses as the same https URI. Pinned as-is: this
  // helper answers "does it parse as https", and wire values reach
  // it already trimmed by `extractSignatureAgent`.
  assert.equal(isHttpsUri(" https://example.com "), true);
});

test("isHttpsUri rejects non-https, relative, and malformed values", () => {
  assert.equal(isHttpsUri("http://keys.example.com/jwks.json"), false);
  assert.equal(isHttpsUri("ftp://example.com"), false);
  assert.equal(isHttpsUri("//example.com/x"), false);
  assert.equal(isHttpsUri("/relative/path"), false);
  assert.equal(isHttpsUri("example.com"), false);
  assert.equal(isHttpsUri(""), false);
  assert.equal(isHttpsUri("https://"), false);
  assert.equal(isHttpsUri("https: //example.com"), false);
  assert.equal(isHttpsUri("https://exam ple.com"), false);
});

test("assertSignatureAgentUri accepts an https URI and narrows it to string", () => {
  const value: unknown = AGENT;
  assertSignatureAgentUri(value, "signRequest");
  // The assertion signature narrows `unknown` to `string`, so the
  // value is usable cast-free after the guard.
  const narrowed: string = value;
  assert.equal(narrowed, AGENT);
});

test("assertSignatureAgentUri rejects bad values with the caller's named message", () => {
  assert.equal(
    thrownMessage(() =>
      assertSignatureAgentUri("http://a.example", "signRequest"),
    ),
    'signRequest: "signatureAgent" must be an absolute https URI, got "http://a.example"',
  );
  assert.equal(
    thrownMessage(() => assertSignatureAgentUri("", "addSignature")),
    'addSignature: "signatureAgent" must be an absolute https URI, got ""',
  );
  assert.equal(
    thrownMessage(() =>
      assertSignatureAgentUri("/x", "addResponseSignature"),
    ),
    'addResponseSignature: "signatureAgent" must be an absolute https URI, got "/x"',
  );
  // `null` is named explicitly instead of surfacing as `object`.
  assert.equal(
    thrownMessage(() => assertSignatureAgentUri(null, "signRequest")),
    'signRequest: "signatureAgent" must be an absolute https URI, got null',
  );
  assert.equal(
    thrownMessage(() => assertSignatureAgentUri(undefined, "signRequest")),
    'signRequest: "signatureAgent" must be an absolute https URI, got undefined',
  );
  assert.equal(
    thrownMessage(() => assertSignatureAgentUri(42, "signRequest")),
    'signRequest: "signatureAgent" must be an absolute https URI, got number',
  );
  assert.equal(
    thrownMessage(() => assertSignatureAgentUri({}, "signRequest")),
    'signRequest: "signatureAgent" must be an absolute https URI, got object',
  );
});

test("assertSignatureAgentLabel accepts lowercase RFC 8941 dictionary keys", () => {
  assert.doesNotThrow(() => assertSignatureAgentLabel("sig1", "signRequest"));
  assert.doesNotThrow(() => assertSignatureAgentLabel("*", "signRequest"));
  assert.doesNotThrow(() =>
    assertSignatureAgentLabel("a-b_c.d*e", "signRequest"),
  );
});

test("assertSignatureAgentLabel rejects labels that cannot be member keys", () => {
  const suffix =
    'cannot be a "Signature-Agent" dictionary member key (member keys are lowercase RFC 8941 keys); pick a lowercase label when signing with "signatureAgent"';
  // "Sig1" is a valid signature label but not a dictionary key: the
  // signer refuses to mint a member its own verifier would reject.
  assert.equal(
    thrownMessage(() => assertSignatureAgentLabel("Sig1", "signRequest")),
    `signRequest: "label" "Sig1" ${suffix}`,
  );
  assert.equal(
    thrownMessage(() => assertSignatureAgentLabel("", "addSignature")),
    `addSignature: "label" "" ${suffix}`,
  );
  assert.equal(
    thrownMessage(() => assertSignatureAgentLabel("1sig", "signRequest")),
    `signRequest: "label" "1sig" ${suffix}`,
  );
  assert.equal(
    thrownMessage(() => assertSignatureAgentLabel("sig 1", "signRequest")),
    `signRequest: "label" "sig 1" ${suffix}`,
  );
});

test("serializeSignatureAgentMember emits label=\"uri\" with string escapes", () => {
  assert.equal(
    serializeSignatureAgentMember("sig1", AGENT),
    `sig1="${AGENT}"`,
  );
  // Backslash and double quote are escaped for the String Item, and
  // the member decodes back to the original URI through
  // `extractSignatureAgent`.
  const tricky = 'https://example.com/a"b\\c';
  assert.equal(
    serializeSignatureAgentMember("sig1", tricky),
    'sig1="https://example.com/a\\"b\\\\c"',
  );
  assert.deepEqual(
    extractSignatureAgent(
      { "signature-agent": serializeSignatureAgentMember("sig1", tricky) },
      "sig1",
    ),
    { value: tricky, invalidReason: undefined },
  );
});

test("coversSignatureAgentComponent binds the field by base name in every spelling", () => {
  assert.equal(coversSignatureAgentComponent(["signature-agent"]), true);
  // The serialized wire form (quoted base name) means the same field.
  assert.equal(coversSignatureAgentComponent(['"signature-agent"']), true);
  assert.equal(
    coversSignatureAgentComponent(['signature-agent;key="sig1"']),
    true,
  );
  assert.equal(coversSignatureAgentComponent(["signature-agent;sf"]), true);
  // Base-name matching is case-insensitive, quoted or not.
  assert.equal(coversSignatureAgentComponent(["Signature-Agent"]), true);
  assert.equal(
    coversSignatureAgentComponent(['"SIGNATURE-AGENT";key="sig1"']),
    true,
  );
  // Surrounding whitespace on the entry does not change the binding.
  assert.equal(coversSignatureAgentComponent([" signature-agent "]), true);
  // Any position in the covered list counts.
  assert.equal(
    coversSignatureAgentComponent(["content-type", "signature-agent;sf"]),
    true,
  );
});

test("coversSignatureAgentComponent refuses lookalike field names", () => {
  assert.equal(coversSignatureAgentComponent([]), false);
  assert.equal(coversSignatureAgentComponent(["signature"]), false);
  assert.equal(coversSignatureAgentComponent(["signature-agent2"]), false);
  assert.equal(coversSignatureAgentComponent(["x-signature-agent"]), false);
  assert.equal(
    coversSignatureAgentComponent(['signature-agentx;key="sig1"']),
    false,
  );
  assert.equal(
    coversSignatureAgentComponent(["content-type", "@method"]),
    false,
  );
});

test("isSignatureAgentCovered attributes the bare field and the label's own ;key member", () => {
  // Draft §5.2.2: a bare entry binds the whole field, member
  // included, for any label.
  assert.equal(isSignatureAgentCovered(["signature-agent"], "sig1"), true);
  assert.equal(isSignatureAgentCovered(["signature-agent"], "sig2"), true);
  // A ;key selection binds exactly that member, quoted or not.
  assert.equal(
    isSignatureAgentCovered(['signature-agent;key="sig1"'], "sig1"),
    true,
  );
  assert.equal(
    isSignatureAgentCovered(["signature-agent;key=sig1"], "sig1"),
    true,
  );
  // The quoted wire form and case-insensitive base/parameter names
  // attribute the same way.
  assert.equal(
    isSignatureAgentCovered(['"signature-agent";key="sig1"'], "sig1"),
    true,
  );
  assert.equal(
    isSignatureAgentCovered(['Signature-Agent;KEY="sig1"'], "sig1"),
    true,
  );
  // A ;key selection still attributes when another parameter
  // precedes it: the scan continues to the key parameter.
  assert.equal(
    isSignatureAgentCovered(['signature-agent;sf;key="sig1"'], "sig1"),
    true,
  );
});

test("isSignatureAgentCovered refuses other members and non-member parameter forms", () => {
  // Another label's member is a different member.
  assert.equal(
    isSignatureAgentCovered(['signature-agent;key="sig2"'], "sig1"),
    false,
  );
  // The key value is compared case-sensitively: dictionary keys are
  // lowercase by construction, so "Sig1" is not "sig1".
  assert.equal(
    isSignatureAgentCovered(['signature-agent;key="Sig1"'], "sig1"),
    false,
  );
  assert.equal(
    isSignatureAgentCovered(['signature-agent;key="other";sf'], "sig1"),
    false,
  );
  // ;sf / ;bs / ;req bind a serialization or another message, not
  // this label's agent member — they neither attribute nor police.
  assert.equal(isSignatureAgentCovered(["signature-agent;sf"], "sig1"), false);
  assert.equal(isSignatureAgentCovered(["signature-agent;bs"], "sig1"), false);
  assert.equal(isSignatureAgentCovered(["signature-agent;req"], "sig1"), false);
  assert.equal(isSignatureAgentCovered(["content-type"], "sig1"), false);
  assert.equal(isSignatureAgentCovered([], "sig1"), false);
});

test("appendSignatureAgentMember creates and merges dictionary members", () => {
  assert.equal(
    appendSignatureAgentMember(undefined, "sig1", AGENT, "signRequest"),
    `sig1="${AGENT}"`,
  );
  assert.equal(
    appendSignatureAgentMember(
      `sig1="${AGENT}"`,
      "sig2",
      AGENT2,
      "addSignature",
    ),
    `sig1="${AGENT}", sig2="${AGENT2}"`,
  );
  // The merged header reads back per label through the extractor.
  const merged = appendSignatureAgentMember(
    `sig1="${AGENT}"`,
    "sig2",
    AGENT2,
    "signRequest",
  );
  assert.deepEqual(
    extractSignatureAgent({ "signature-agent": merged }, "sig2"),
    { value: AGENT2, invalidReason: undefined },
  );
});

test("appendSignatureAgentMember refuses a duplicate label and a non-dictionary header", () => {
  assert.equal(
    thrownMessage(() =>
      appendSignatureAgentMember(
        `sig1="${AGENT}"`,
        "sig1",
        AGENT2,
        "addSignature",
      ),
    ),
    'addSignature: "signature-agent" already carries a member for label "sig1"; each label has at most one member',
  );
  // The legacy bare-String form cannot gain a second member.
  assert.equal(
    thrownMessage(() =>
      appendSignatureAgentMember(`"${AGENT}"`, "sig2", AGENT2, "signRequest"),
    ),
    'signRequest: the request already carries a "signature-agent" header that is not a Dictionary Structured Field (not a valid Dictionary Structured Field value: expected a key (lowercase letter or "*") (at offset 0)); a second member cannot be appended to it — send the dictionary form',
  );
});

test("extractSignatureAgent reports absent when there is no member for the label", () => {
  assert.deepEqual(extractSignatureAgent({}, "sig1"), ABSENT);
  assert.deepEqual(
    extractSignatureAgent({ "signature-agent": undefined }, "sig1"),
    ABSENT,
  );
  // A member for another label never attributes to this one, even
  // when that other member is itself invalid.
  assert.deepEqual(
    extractSignatureAgent({ "signature-agent": 'sig2="http://bad.example"' }, "sig1"),
    ABSENT,
  );
  assert.deepEqual(
    extractSignatureAgent({ "signature-agent": `sig1="${AGENT}"` }, "sig2"),
    ABSENT,
  );
});

test("extractSignatureAgent names a present-but-empty header as invalid", () => {
  const expected: ParsedSignatureAgent = {
    value: undefined,
    invalidReason:
      '"signature-agent" header is present but empty: not a valid Dictionary or bare String',
  };
  assert.deepEqual(extractSignatureAgent({ "signature-agent": "" }, "sig1"), expected);
  assert.deepEqual(
    extractSignatureAgent({ "signature-agent": "  \t " }, "sig1"),
    expected,
  );
});

test("extractSignatureAgent reads the legacy bare-String form", () => {
  assert.deepEqual(
    extractSignatureAgent({ "signature-agent": `"${AGENT}"` }, "sig1"),
    { value: AGENT, invalidReason: undefined },
  );
  // Parameters on the legacy string are ignored, mirroring the
  // dictionary rule.
  assert.deepEqual(
    extractSignatureAgent({ "signature-agent": `"${AGENT}";foo=1` }, "sig1"),
    { value: AGENT, invalidReason: undefined },
  );
  // A non-https bare string echoes the wire claim alongside the
  // named reason, so a rejection stays auditable.
  assert.deepEqual(
    extractSignatureAgent(
      { "signature-agent": '"http://keys.example.com/jwks.json"' },
      "sig1",
    ),
    {
      value: "http://keys.example.com/jwks.json",
      invalidReason:
        '"signature-agent" member for label "sig1" is not an absolute https URI: "http://keys.example.com/jwks.json"',
    },
  );
  // An unterminated string is reported, never thrown.
  assert.deepEqual(
    extractSignatureAgent({ "signature-agent": `"${AGENT}` }, "sig1"),
    {
      value: undefined,
      invalidReason:
        '"signature-agent" header is not a valid bare String: not a valid Item Structured Field value: unterminated string (at offset 35)',
    },
  );
});

test("extractSignatureAgent reads the Dictionary form per label", () => {
  assert.deepEqual(
    extractSignatureAgent({ "signature-agent": `sig1="${AGENT}"` }, "sig1"),
    { value: AGENT, invalidReason: undefined },
  );
  // A non-https member echoes the wire claim with the named reason.
  assert.deepEqual(
    extractSignatureAgent(
      { "signature-agent": 'sig1="http://keys.example.com/jwks.json"' },
      "sig1",
    ),
    {
      value: "http://keys.example.com/jwks.json",
      invalidReason:
        '"signature-agent" member for label "sig1" is not an absolute https URI: "http://keys.example.com/jwks.json"',
    },
  );
  assert.deepEqual(
    extractSignatureAgent(
      { "signature-agent": 'sig1="relative/path"' },
      "sig1",
    ),
    {
      value: "relative/path",
      invalidReason:
        '"signature-agent" member for label "sig1" is not an absolute https URI: "relative/path"',
    },
  );
  // A member carrying parameters is ignored exactly as the draft
  // requires — absent, not invalid.
  assert.deepEqual(
    extractSignatureAgent(
      { "signature-agent": `sig1="${AGENT}";type=web-bot` },
      "sig1",
    ),
    ABSENT,
  );
  // A non-String member (integer, or a bare key serializing as ?1)
  // is invalid by name, with no wire claim to echo.
  const notAString: ParsedSignatureAgent = {
    value: undefined,
    invalidReason:
      '"signature-agent" member for label "sig1" is not a String Item: member values must be https URIs',
  };
  assert.deepEqual(
    extractSignatureAgent({ "signature-agent": "sig1=42" }, "sig1"),
    notAString,
  );
  assert.deepEqual(
    extractSignatureAgent({ "signature-agent": "sig1" }, "sig1"),
    notAString,
  );
  // A header that is not a Dictionary at all (uppercase member key)
  // is reported through invalidReason, never thrown.
  assert.deepEqual(
    extractSignatureAgent(
      { "signature-agent": `Sig1="${AGENT}"` },
      "sig1",
    ),
    {
      value: undefined,
      invalidReason:
        '"signature-agent" header is not a valid Dictionary Structured Field: not a valid Dictionary Structured Field value: expected a key (lowercase letter or "*") (at offset 0)',
    },
  );
  // Another label's invalid member does not affect this label.
  assert.deepEqual(
    extractSignatureAgent(
      { "signature-agent": `sig2="http://bad.example", sig1="${AGENT}"` },
      "sig1",
    ),
    { value: AGENT, invalidReason: undefined },
  );
});

test("extractSignatureAgent finds the header case-insensitively and joins array values", () => {
  assert.deepEqual(
    extractSignatureAgent({ "Signature-Agent": `sig1="${AGENT}"` }, "sig1"),
    { value: AGENT, invalidReason: undefined },
  );
  assert.deepEqual(
    extractSignatureAgent(
      { "signature-agent": [`sig1="${AGENT}"`, `sig2="${AGENT2}"`] },
      "sig2",
    ),
    { value: AGENT2, invalidReason: undefined },
  );
});
