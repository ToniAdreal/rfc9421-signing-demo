import test from "node:test";
import assert from "node:assert/strict";
import {
  generateEd25519KeyPair,
  isVerifyError,
  signRequest,
  VerifyError,
  verifyRequestOrThrow,
  type SignedHttpRequest,
  type VerifyErrorOptions,
  type VerifyFailureCode,
  type VerifyResult,
} from "../src/index.js";

/**
 * Direct pins for the `VerifyErrorOptions` construction shape
 * (backlog #1763).
 *
 * `VerifyErrorOptions` (`src/errors.ts`) is the options bag every
 * throwing entry point (`verifyRequestOrThrow`,
 * `verifyAllLabelsOrThrow`, the response twins, `verifiedFetch`)
 * fills in before raising a `VerifyError`, but until now the shape
 * was exercised only implicitly: no test locked the field set, the
 * passthrough of each field onto the error instance, or the
 * absent-field semantics, so a refactor could drift the error
 * surface without any alarm. Writing these pins surfaced exactly
 * that drift: `signatureAgent` was accepted in the options (and
 * passed by every call site) but never copied onto the error, so a
 * caught `VerifyError` silently lost the Signature-Agent member —
 * including the rejected member string on an
 * `INVALID_SIGNATURE_AGENT` failure, the one case where the audit
 * value matters most. The constructor now carries it, and copies
 * `verifyResults` as the detached copy its documentation promises.
 *
 * `FULL_OPTIONS` is typed `Required<VerifyErrorOptions>` on purpose:
 * adding a field to the interface breaks this file's compilation
 * until the new field is pinned here, and the excess-property check
 * rejects a field the interface no longer declares.
 */

const CREATED = 1700000000;
const EXPIRES = 1700003600;
const NOW = CREATED + 60;
const AGENT = "https://keys.example.com/jwks.json";
const EVIL_AGENT = "https://evil.example.com/jwks.json";
const HTTP_AGENT = "http://keys.example.com/jwks.json";

const MERCHANT_OK: VerifyResult = {
  ok: true,
  label: "merchant",
  keyId: "merchant-key-1",
  alg: "ed25519",
  created: CREATED,
};
const GATEWAY_FAILED: VerifyResult = {
  ok: false,
  label: "gateway",
  code: "SIGNATURE_MISMATCH",
  reason: "signature does not verify",
  keyId: "gateway-key-7",
  alg: "hmac-sha256",
};

const FULL_RESULTS: VerifyResult[] = [MERCHANT_OK, GATEWAY_FAILED];

const FULL_OPTIONS: Required<VerifyErrorOptions> = {
  label: "sig1",
  keyId: "k1",
  alg: "ed25519",
  nonce: "n-123",
  tag: "pay-42",
  signatureAgent: AGENT,
  created: CREATED,
  expires: EXPIRES,
  verifyResults: FULL_RESULTS,
};

const OPTIONAL_FIELDS = [
  "keyId",
  "alg",
  "nonce",
  "tag",
  "signatureAgent",
  "created",
  "expires",
  "verifyResults",
] as const;

function fullError(): VerifyError {
  return new VerifyError("SIGNATURE_MISMATCH", "signature does not verify", {
    ...FULL_OPTIONS,
    verifyResults: [...FULL_RESULTS],
  });
}

test("full options: every field passes through to the error verbatim", () => {
  const err = fullError();
  assert.equal(err.code, "SIGNATURE_MISMATCH");
  assert.equal(err.reason, "signature does not verify");
  assert.equal(err.label, "sig1");
  assert.equal(err.keyId, "k1");
  assert.equal(err.alg, "ed25519");
  assert.equal(err.nonce, "n-123");
  assert.equal(err.tag, "pay-42");
  assert.equal(err.signatureAgent, AGENT);
  assert.equal(err.created, CREATED);
  assert.equal(err.expires, EXPIRES);
  assert.deepEqual(err.verifyResults, [MERCHANT_OK, GATEWAY_FAILED]);
});

test("instance shape: exactly the pinned own keys, in declaration order", () => {
  // The enumerable own keys are the serialized/logged shape of the
  // error; `message` and `stack` stay non-enumerable Error plumbing.
  assert.deepEqual(Object.keys(fullError()), [
    "code",
    "reason",
    "label",
    "keyId",
    "alg",
    "nonce",
    "tag",
    "signatureAgent",
    "created",
    "expires",
    "verifyResults",
    "name",
  ]);
});

test("name, message, reason and stack all name the same failure", () => {
  const err = new VerifyError("EXPIRED", "signature expired", {
    label: "sig1",
  });
  assert.equal(err.name, "VerifyError");
  // `message` is the `reason` argument: the constructor passes it to
  // `super(...)` unchanged, so generic Error handlers and `.reason`
  // readers see the same text.
  assert.equal(err.message, "signature expired");
  assert.equal(err.reason, "signature expired");
  assert.equal(err.message, err.reason);
  assert.equal(
    String(err.stack).split("\n")[0],
    "VerifyError: signature expired",
  );
});

test("code and reason are independent passthroughs, never rewritten", () => {
  // There is no code -> message table in the constructor: the pair
  // is stored exactly as given, even a pairing no verifier path
  // would produce. Callers branch on `.code`, never on the pairing.
  const pairs: Array<[VerifyFailureCode, string]> = [
    ["EXPIRED", "signature expired"],
    ["MISSING_SIGNATURE_INPUT", "missing signature-input header"],
    ["NONCE_REPLAY", "totally custom wording"],
  ];
  for (const [code, reason] of pairs) {
    const err = new VerifyError(code, reason, { label: "sig1" });
    assert.equal(err.code, code);
    assert.equal(err.reason, reason);
    assert.equal(err.message, reason);
  }
});

test("minimal options: omitted fields read as undefined but stay present", () => {
  const err = new VerifyError("MISSING_SIGNATURE", "missing signature header", {
    label: "sig1",
  });
  assert.equal(err.label, "sig1");
  for (const field of OPTIONAL_FIELDS) {
    assert.equal(err[field], undefined, `${field} must read as undefined`);
    // Present-but-undefined, unlike the parse layer's absent keys:
    // the class declares every field, so `in` checks and key
    // enumeration see the full shape on every instance.
    assert.equal(
      Object.prototype.hasOwnProperty.call(err, field),
      true,
      `${field} must be an own property`,
    );
  }
  assert.deepEqual(Object.keys(err), Object.keys(fullError()));
});

test("explicit undefined optionals behave exactly like omitted ones", () => {
  const err = new VerifyError("MISSING_SIGNATURE", "missing signature header", {
    label: "sig1",
    keyId: undefined,
    alg: undefined,
    nonce: undefined,
    tag: undefined,
    signatureAgent: undefined,
    created: undefined,
    expires: undefined,
    verifyResults: undefined,
  });
  for (const field of OPTIONAL_FIELDS) {
    assert.equal(err[field], undefined, `${field} must read as undefined`);
  }
  assert.deepEqual(Object.keys(err), Object.keys(fullError()));
});

test("signatureAgent is carried onto the error (regression pin)", () => {
  // Every throwing call site passes `signatureAgent` from its
  // `VerifyResult`; the constructor must not drop it.
  const err = new VerifyError("SIGNATURE_MISMATCH", "signature does not verify", {
    label: "sig1",
    signatureAgent: AGENT,
  });
  assert.equal(err.signatureAgent, AGENT);
});

test("signatureAgent carries the rejected member on INVALID_SIGNATURE_AGENT", () => {
  const err = new VerifyError(
    "INVALID_SIGNATURE_AGENT",
    "signature-agent member is not an https URI",
    { label: "sig1", signatureAgent: HTTP_AGENT },
  );
  // Echoed even though the member was rejected, so the audit log
  // shows exactly what was refused.
  assert.equal(err.signatureAgent, HTTP_AGENT);
});

test("verifyResults is a detached copy: neither side sees the other's edits", () => {
  const source: VerifyResult[] = [MERCHANT_OK, GATEWAY_FAILED];
  const err = new VerifyError("SIGNATURE_MISMATCH", "signature does not verify", {
    label: "gateway",
    verifyResults: source,
  });
  assert.notEqual(err.verifyResults, source);
  assert.deepEqual(err.verifyResults, source);
  // Shallow copy: the elements themselves are shared, only the
  // array is detached.
  assert.equal(err.verifyResults?.[0], MERCHANT_OK);
  source.push({ ok: false, label: "late", code: "EXPIRED" });
  assert.equal(err.verifyResults?.length, 2);
  err.verifyResults?.pop();
  assert.equal(source.length, 3);
});

test("verifyResults empty array stays an empty array, distinct from absent", () => {
  const err = new VerifyError(
    "MISSING_SIGNATURE_INPUT",
    "response carries no signature-input header",
    { label: "", verifyResults: [] },
  );
  assert.deepEqual(err.verifyResults, []);
  assert.notEqual(err.verifyResults, undefined);
});

test("construction snapshots the options: later edits do not reach the error", () => {
  const opts: VerifyErrorOptions = {
    label: "sig1",
    keyId: "k1",
    alg: "ed25519",
    nonce: "n-123",
    tag: "pay-42",
    signatureAgent: AGENT,
    created: CREATED,
    expires: EXPIRES,
  };
  const err = new VerifyError("EXPIRED", "signature expired", opts);
  opts.label = "changed";
  opts.keyId = "changed";
  opts.signatureAgent = EVIL_AGENT;
  opts.created = 1;
  assert.equal(err.label, "sig1");
  assert.equal(err.keyId, "k1");
  assert.equal(err.signatureAgent, AGENT);
  assert.equal(err.created, CREATED);
});

test("the error remains an Error subclass instance throughout", () => {
  const err = fullError();
  assert.equal(err instanceof Error, true);
  assert.equal(err instanceof VerifyError, true);
  assert.equal(isVerifyError(err), true);
  assert.equal(Object.getPrototypeOf(err), VerifyError.prototype);
});

test("JSON serialization carries the full pinned shape", () => {
  // What a structured logger emits for a caught VerifyError: every
  // set field, `name` included, `message`/`stack` excluded.
  assert.deepEqual(JSON.parse(JSON.stringify(fullError())), {
    code: "SIGNATURE_MISMATCH",
    reason: "signature does not verify",
    label: "sig1",
    keyId: "k1",
    alg: "ed25519",
    nonce: "n-123",
    tag: "pay-42",
    signatureAgent: AGENT,
    created: CREATED,
    expires: EXPIRES,
    verifyResults: [MERCHANT_OK, GATEWAY_FAILED],
    name: "VerifyError",
  });
});

test("JSON serialization omits the undefined optionals", () => {
  const err = new VerifyError("MISSING_SIGNATURE", "missing signature header", {
    label: "sig1",
  });
  assert.deepEqual(JSON.parse(JSON.stringify(err)), {
    code: "MISSING_SIGNATURE",
    reason: "missing signature header",
    label: "sig1",
    name: "VerifyError",
  });
});

function signedWithAgent(): {
  signed: SignedHttpRequest;
  publicKey: ReturnType<typeof generateEd25519KeyPair>["publicKey"];
} {
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: { "content-type": "application/json" },
    },
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      expires: EXPIRES,
      nonce: "n-123",
      tag: "pay-42",
      signatureAgent: AGENT,
    },
  );
  return { signed, publicKey };
}

function captureVerifyError(run: () => unknown): VerifyError {
  try {
    run();
  } catch (e) {
    assert.ok(isVerifyError(e), "must throw a VerifyError");
    return e;
  }
  assert.fail("expected verifyRequestOrThrow to throw");
}

test("end to end: a tampered Signature-Agent reaches the thrown error in full", () => {
  const { signed, publicKey } = signedWithAgent();
  const tampered: SignedHttpRequest = {
    ...signed,
    headers: {
      ...signed.headers,
      "signature-agent": `sig1="${EVIL_AGENT}"`,
    },
  };
  const err = captureVerifyError(() =>
    verifyRequestOrThrow(tampered, { key: publicKey, now: NOW }),
  );
  assert.equal(err.code, "SIGNATURE_MISMATCH");
  assert.equal(err.label, "sig1");
  assert.equal(err.keyId, "k");
  assert.equal(err.alg, "ed25519");
  assert.equal(err.nonce, "n-123");
  assert.equal(err.tag, "pay-42");
  // The wire claim, not the signer's original: the rejection stays
  // auditable from the caught error alone.
  assert.equal(err.signatureAgent, EVIL_AGENT);
  assert.equal(err.created, CREATED);
  assert.equal(err.expires, EXPIRES);
  // Single-label failures carry no per-label array.
  assert.equal(err.verifyResults, undefined);
});

test("end to end: INVALID_SIGNATURE_AGENT carries the rejected member", () => {
  // Hand-minted foreign signature covering an http member (the sign
  // side refuses to mint one through its own option), so the crypto
  // check passes and the agent validity check rejects.
  const { publicKey, privateKey } = generateEd25519KeyPair();
  const signed = signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: {
        "content-type": "application/json",
        "signature-agent": `sig1="${HTTP_AGENT}"`,
      },
    },
    {
      keyId: "k",
      alg: "ed25519",
      key: privateKey,
      created: CREATED,
      coveredComponents: [
        "@method",
        "@authority",
        "@path",
        `signature-agent;key="sig1"`,
      ],
    },
  );
  const err = captureVerifyError(() =>
    verifyRequestOrThrow(signed, { key: publicKey, now: NOW }),
  );
  assert.equal(err.code, "INVALID_SIGNATURE_AGENT");
  assert.equal(err.signatureAgent, HTTP_AGENT);
  assert.equal(err.verifyResults, undefined);
});

test("end to end: a missing signature-input throws with every optional undefined", () => {
  const { signed, publicKey } = signedWithAgent();
  const headers = { ...signed.headers };
  delete headers["signature-input"];
  const err = captureVerifyError(() =>
    verifyRequestOrThrow({ ...signed, headers }, { key: publicKey, now: NOW }),
  );
  assert.equal(err.code, "MISSING_SIGNATURE_INPUT");
  assert.equal(err.label, "sig1");
  assert.equal(err.message, "missing signature-input header");
  for (const field of OPTIONAL_FIELDS) {
    assert.equal(err[field], undefined, `${field} must read as undefined`);
  }
});

test("end to end: the success identity carries the same wire fields", () => {
  // The throwing twin's success return mirrors the error's field
  // set, so one destructure handles both outcomes.
  const { signed, publicKey } = signedWithAgent();
  const out = verifyRequestOrThrow(signed, { key: publicKey, now: NOW });
  assert.equal(out.label, "sig1");
  assert.equal(out.keyId, "k");
  assert.equal(out.alg, "ed25519");
  assert.equal(out.nonce, "n-123");
  assert.equal(out.tag, "pay-42");
  assert.equal(out.signatureAgent, AGENT);
  assert.equal(out.created, CREATED);
  assert.equal(out.expires, EXPIRES);
});
