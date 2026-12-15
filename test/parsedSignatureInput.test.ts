import test from "node:test";
import assert from "node:assert/strict";
import {
  buildSignatureBase,
  generateEd25519KeyPair,
  parseSignatureInput,
  resolveComponent,
  signRequest,
  type ParsedSignatureInput,
  type RequestLike,
  type ResolveComponentOptions,
} from "../src/index.js";

// Direct pins for the `ParsedSignatureInput` return shape and the
// `ResolveComponentOptions` registry contract (backlog #1757).
//
// `parseSignatureInput` is the parse layer every verifier path rebuilds
// from, and the CLI demo exposes its result directly, but until now its
// shape was only exercised implicitly: no test locked the field set,
// the absent-parameter semantics, or the order/case preservation rules,
// so a refactor could drift the shape without any alarm. Every
// expectation below is a hand-pinned literal read off the wire string,
// never derived from the parser under test.

const CREATED = 1700000000;
const EXPIRES = 1700003600;
const ALL_PARAM_KEYS = [
  "created",
  "expires",
  "keyid",
  "alg",
  "nonce",
  "tag",
] as const;

function assertParamsAbsent(
  parsed: ParsedSignatureInput,
  absent: readonly string[],
): void {
  for (const key of absent) {
    // Absent means the key is not present at all (reading it yields
    // `undefined`), never a present key holding `undefined`.
    assert.equal(key in parsed.params, false, `${key} must be absent`);
    assert.equal(
      (parsed.params as Record<string, unknown>)[key],
      undefined,
      `${key} must read as undefined`,
    );
  }
}

test("return shape: exactly label, componentIds and params, in that order", () => {
  const parsed = parseSignatureInput(
    `sig1=("@method" "@path" "content-digest");created=${CREATED};keyid="k1"`,
    "sig1",
  );
  assert.deepEqual(Object.keys(parsed), ["label", "componentIds", "params"]);
  assert.equal(parsed.label, "sig1");
  assert.deepEqual(parsed.componentIds, ["@method", "@path", "content-digest"]);
  assert.equal(Array.isArray(parsed.componentIds), true);
});

test("full parameter set: all six params parse to their pinned values and types", () => {
  const parsed = parseSignatureInput(
    `sig1=("@method");created=${CREATED};expires=${EXPIRES};keyid="k1";alg="ed25519";nonce="n-123";tag="pay-42"`,
    "sig1",
  );
  assert.deepEqual(parsed.params, {
    created: CREATED,
    expires: EXPIRES,
    keyid: "k1",
    alg: "ed25519",
    nonce: "n-123",
    tag: "pay-42",
  });
  assert.deepEqual(Object.keys(parsed.params), [...ALL_PARAM_KEYS]);
  assert.equal(typeof parsed.params.created, "number");
  assert.equal(typeof parsed.params.expires, "number");
  assert.equal(typeof parsed.params.keyid, "string");
  assert.equal(typeof parsed.params.alg, "string");
  assert.equal(typeof parsed.params.nonce, "string");
  assert.equal(typeof parsed.params.tag, "string");
});

test("params keys follow wire order, not declaration order", () => {
  const parsed = parseSignatureInput(
    `sig1=("@method");tag="t1";created=${CREATED};keyid="k1";expires=${EXPIRES}`,
    "sig1",
  );
  assert.deepEqual(Object.keys(parsed.params), [
    "tag",
    "created",
    "keyid",
    "expires",
  ]);
  assert.deepEqual(parsed.params, {
    tag: "t1",
    created: CREATED,
    keyid: "k1",
    expires: EXPIRES,
  });
});

test("minimal input: params is an empty object and every param is absent", () => {
  const parsed = parseSignatureInput(`sig1=("@method")`, "sig1");
  assert.deepEqual(parsed.params, {});
  assert.deepEqual(Object.keys(parsed.params), []);
  assertParamsAbsent(parsed, ALL_PARAM_KEYS);
});

test("partial input: only the carried params are present", () => {
  const parsed = parseSignatureInput(
    `sig1=("@method");created=${CREATED};nonce="n-9"`,
    "sig1",
  );
  assert.deepEqual(Object.keys(parsed.params), ["created", "nonce"]);
  assertParamsAbsent(parsed, ["expires", "keyid", "alg", "tag"]);
});

test("covered order is preserved; bases and parameter names lowercase, values verbatim", () => {
  const parsed = parseSignatureInput(
    `sig1=("Content-Digest" "@METHOD" "x-custom";BS "@query-param";NAME="Amount" "x-a";Key="Foo");Created=${CREATED};KEYID="K9"`,
    "sig1",
  );
  assert.deepEqual(parsed.componentIds, [
    "content-digest",
    "@method",
    "x-custom;bs",
    '@query-param;name="Amount"',
    'x-a;key="Foo"',
  ]);
  // Parameter names match case-insensitively; string values keep case.
  assert.deepEqual(parsed.params, { created: CREATED, keyid: "K9" });
});

test("component parameter order is preserved as listed (distinct stored forms)", () => {
  const parsed = parseSignatureInput(
    `sig1=("@method";bs;req "x-a";req;bs);created=${CREATED}`,
    "sig1",
  );
  assert.deepEqual(parsed.componentIds, ["@method;bs;req", "x-a;req;bs"]);
});

test("unknown parameters are consumed but never surface in params", () => {
  const parsed = parseSignatureInput(
    `sig1=("@method");created=${CREATED};foo="a,b";x-num=42;tag="t"`,
    "sig1",
  );
  assert.deepEqual(parsed.params, { created: CREATED, tag: "t" });
  assert.equal("foo" in parsed.params, false);
  assert.equal("x-num" in parsed.params, false);
});

test("quoted-string escapes are unescaped in string params", () => {
  const parsed = parseSignatureInput(
    String.raw`sig1=("@method");keyid="a\"b\\c";nonce="n\\1"`,
    "sig1",
  );
  assert.equal(parsed.params.keyid, 'a"b\\c');
  assert.equal(parsed.params.nonce, "n\\1");
});

test("integer params keep their numeric value at the parse layer, sign included", () => {
  // Freshness/expiry judgement belongs to the verifier; the parser
  // only carries the bare integer it read.
  const parsed = parseSignatureInput(
    `sig1=("@method");created=-5;expires=0`,
    "sig1",
  );
  assert.equal(parsed.params.created, -5);
  assert.equal(parsed.params.expires, 0);
});

test("an empty covered list parses to an empty componentIds array", () => {
  const parsed = parseSignatureInput(`sig1=();created=${CREATED}`, "sig1");
  assert.deepEqual(parsed.componentIds, []);
  assert.deepEqual(parsed.params, { created: CREATED });
});

test("label selection: the requested member's shape only, label echoed verbatim", () => {
  const value =
    `sig1=("@method");created=1, Sig2=("@path" "@authority");created=2;keyid="k2"`;
  const parsed = parseSignatureInput(value, "Sig2");
  assert.equal(parsed.label, "Sig2");
  assert.deepEqual(parsed.componentIds, ["@path", "@authority"]);
  assert.deepEqual(parsed.params, { created: 2, keyid: "k2" });
  const first = parseSignatureInput(value, "sig1");
  assert.deepEqual(first.componentIds, ["@method"]);
  assert.deepEqual(first.params, { created: 1 });
});

test("whitespace around the member, list and params does not change the shape", () => {
  const parsed = parseSignatureInput(
    `  sig1 = ( "@method"   "@path" ) ; created = ${CREATED} ; keyid = "k1" `,
    "sig1",
  );
  assert.deepEqual(parsed, {
    label: "sig1",
    componentIds: ["@method", "@path"],
    params: { created: CREATED, keyid: "k1" },
  });
});

test("each parse returns fresh detached objects", () => {
  const value = `sig1=("@method");created=${CREATED};keyid="k1"`;
  const first = parseSignatureInput(value, "sig1");
  const second = parseSignatureInput(value, "sig1");
  assert.notEqual(first, second);
  assert.notEqual(first.componentIds, second.componentIds);
  assert.notEqual(first.params, second.params);
  first.componentIds.push("x-evil");
  first.params.created = 0;
  assert.deepEqual(second.componentIds, ["@method"]);
  assert.equal(second.params.created, CREATED);
  assert.deepEqual(parseSignatureInput(value, "sig1"), {
    label: "sig1",
    componentIds: ["@method"],
    params: { created: CREATED, keyid: "k1" },
  });
});

test("a signer-minted Signature-Input parses to the exact pinned shape", () => {
  const { privateKey } = generateEd25519KeyPair();
  const req: RequestLike = {
    method: "POST",
    url: "https://api.example.com/v1/charge",
    headers: { host: "api.example.com", "content-type": "application/json" },
    body: '{"amount":100}',
  };
  const signed = signRequest(req, {
    keyId: "k1",
    alg: "ed25519",
    key: privateKey,
    created: CREATED,
    expires: EXPIRES,
    nonce: "n-123",
    tag: "pay-42",
    coveredComponents: ["@method", "@path", "content-type"],
  });
  const parsed: ParsedSignatureInput = parseSignatureInput(
    signed.headers["signature-input"] as string,
    "sig1",
  );
  assert.deepEqual(parsed, {
    label: "sig1",
    componentIds: ["@method", "@path", "content-type"],
    params: {
      created: CREATED,
      expires: EXPIRES,
      keyid: "k1",
      alg: "ed25519",
      nonce: "n-123",
      tag: "pay-42",
    },
  });
});

// --- ResolveComponentOptions -------------------------------------------------
//
// The options shape is a single optional registry. These pins exercise
// it through the two entry points that accept it (`resolveComponent`
// and `buildSignatureBase`) so the type's runtime contract — not just
// its spelling — is locked.

const SF_REQ: RequestLike = {
  method: "POST",
  url: "https://api.example.com/v1/charge",
  headers: { "x-quota": "limit=1500, remaining=99", "x-item": "1.5" },
};

test("ResolveComponentOptions: omitted and empty registries keep the trial order", () => {
  const omitted = resolveComponent("x-quota;sf", SF_REQ, {});
  const emptyOpts: ResolveComponentOptions = {};
  const empty = resolveComponent("x-quota;sf", SF_REQ, {}, emptyOpts);
  const emptyRegistry: ResolveComponentOptions = { structuredFieldTypes: {} };
  const viaEmpty = resolveComponent("x-quota;sf", SF_REQ, {}, emptyRegistry);
  assert.equal(omitted, "limit=1500, remaining=99");
  assert.equal(empty, omitted);
  assert.equal(viaEmpty, omitted);
  assert.equal(resolveComponent("x-item;sf", SF_REQ, {}), "1.500");
});

test("ResolveComponentOptions: a registered field parses only as its registered type", () => {
  const asDictionary: ResolveComponentOptions = {
    structuredFieldTypes: { "x-quota": "dictionary" },
  };
  assert.equal(
    resolveComponent("x-quota;sf", SF_REQ, {}, asDictionary),
    "limit=1500, remaining=99",
  );
  const asList: ResolveComponentOptions = {
    structuredFieldTypes: { "x-quota": "list" },
  };
  assert.throws(
    () => resolveComponent("x-quota;sf", SF_REQ, {}, asList),
    (e: unknown) =>
      e instanceof Error &&
      e.message ===
        'covered header field "x-quota" cannot be serialized with ";sf": not a valid List Structured Field value: expected "," between list members (at offset 5)',
  );
  const asItem: ResolveComponentOptions = {
    structuredFieldTypes: { "x-item": "item" },
  };
  assert.equal(resolveComponent("x-item;sf", SF_REQ, {}, asItem), "1.500");
});

test("ResolveComponentOptions: registry field names match case-insensitively", () => {
  const upperKey: ResolveComponentOptions = {
    structuredFieldTypes: { "X-QUOTA": "dictionary" },
  };
  assert.equal(
    resolveComponent("x-quota;sf", SF_REQ, {}, upperKey),
    "limit=1500, remaining=99",
  );
  const upperList: ResolveComponentOptions = {
    structuredFieldTypes: { "X-Quota": "list" },
  };
  assert.throws(
    () => resolveComponent("x-quota;sf", SF_REQ, {}, upperList),
    /cannot be serialized with ";sf"/,
  );
});

test("ResolveComponentOptions: ;key fails closed for List/Item registrations only", () => {
  assert.equal(resolveComponent('x-quota;key="remaining"', SF_REQ, {}), "99");
  const asDictionary: ResolveComponentOptions = {
    structuredFieldTypes: { "x-quota": "dictionary" },
  };
  assert.equal(
    resolveComponent('x-quota;key="remaining"', SF_REQ, {}, asDictionary),
    "99",
  );
  const asList: ResolveComponentOptions = {
    structuredFieldTypes: { "x-quota": "list" },
  };
  assert.throws(
    () => resolveComponent('x-quota;key="remaining"', SF_REQ, {}, asList),
    (e: unknown) =>
      e instanceof Error &&
      e.message ===
        'covered header field "x-quota" cannot be serialized with ";key="remaining"": field "x-quota" is registered as a "list" Structured Field, and ";key" only selects a member of a Dictionary',
  );
});

test("ResolveComponentOptions: plain and ;bs components ignore the registry", () => {
  const asList: ResolveComponentOptions = {
    structuredFieldTypes: { "x-quota": "list" },
  };
  assert.equal(
    resolveComponent("x-quota", SF_REQ, {}, asList),
    "limit=1500, remaining=99",
  );
  assert.equal(
    resolveComponent("x-quota;bs", SF_REQ, {}, asList),
    ":bGltaXQ9MTUwMCwgcmVtYWluaW5nPTk5:",
  );
});

test("parsed shape feeds buildSignatureBase under ResolveComponentOptions", () => {
  const parsed = parseSignatureInput(
    `sig1=("@method" "x-quota;sf");created=${CREATED};keyid="k1"`,
    "sig1",
  );
  const opts: ResolveComponentOptions = {
    structuredFieldTypes: { "x-quota": "dictionary" },
  };
  assert.equal(
    buildSignatureBase(parsed.componentIds, SF_REQ, parsed.params, opts),
    `"@method": POST\n"x-quota";sf: limit=1500, remaining=99\n"@signature-params": ("@method" "x-quota";sf);created=${CREATED};keyid="k1"`,
  );
});
