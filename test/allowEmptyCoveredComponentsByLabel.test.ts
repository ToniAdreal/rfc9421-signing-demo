import test from "node:test";
import assert from "node:assert/strict";
import { sign as edSign } from "node:crypto";
import {
  buildSignatureBase,
  generateEd25519KeyPair,
  signatureInputValue,
  VERIFY_ALL_OPTION_KEYS,
  verifyAllLabels,
  verifyAllLabelsAsync,
  verifyAllResponseLabels,
  type RequestLike,
  type SignatureParams,
  type SignedHttpRequest,
  type SignedHttpResponse,
} from "../src/index.js";

// Backlog #1658: `allowEmptyCoveredComponentsByLabel` — the per-label
// form of the empty covered-component escape hatch. Tolerating one
// legacy label's empty coverage must never weaken the rejection for
// the other labels, and a mapped `false` must keep its label strict
// even when the global escape hatch is open. `signRequest` refuses to
// mint an empty list, so the fixtures are minted by hand with the
// public signature-base primitives (same shape as
// test/emptyCoveredComponents.test.ts).
const CREATED = 1700000000;
const NOW = CREATED + 60;

type KeyPair = ReturnType<typeof generateEd25519KeyPair>;

function emptyParams(nonce: string): SignatureParams {
  return { keyid: "k", alg: "ed25519", created: CREATED, nonce };
}

const REQ: RequestLike = {
  method: "GET",
  url: "https://api.example.com/v1/status",
  headers: {},
};

/** Dual-signed request where BOTH labels cover nothing. */
function signedDualEmpty(pair: KeyPair): SignedHttpRequest {
  const params1 = emptyParams("n-1");
  const params2 = emptyParams("n-2");
  const sig1 = edSign(
    null,
    Buffer.from(buildSignatureBase([], REQ, params1), "utf8"),
    pair.privateKey,
  );
  const sig2 = edSign(
    null,
    Buffer.from(buildSignatureBase([], REQ, params2), "utf8"),
    pair.privateKey,
  );
  return {
    method: "GET",
    url: "https://api.example.com/v1/status",
    headers: {
      "signature-input": [
        signatureInputValue("sig1", [], params1),
        signatureInputValue("sig2", [], params2),
      ].join(", "),
      signature: [
        `sig1=:${sig1.toString("base64")}:`,
        `sig2=:${sig2.toString("base64")}:`,
      ].join(", "),
    },
  };
}

/** Dual-signed response where BOTH labels cover nothing. */
function signedDualEmptyResponse(pair: KeyPair): SignedHttpResponse {
  const like: RequestLike = {
    method: "",
    url: "https://response.invalid/",
    headers: {},
    status: 200,
  };
  const params1 = emptyParams("n-1");
  const params2 = emptyParams("n-2");
  const sig1 = edSign(
    null,
    Buffer.from(buildSignatureBase([], like, params1), "utf8"),
    pair.privateKey,
  );
  const sig2 = edSign(
    null,
    Buffer.from(buildSignatureBase([], like, params2), "utf8"),
    pair.privateKey,
  );
  return {
    status: 200,
    headers: {
      "signature-input": [
        signatureInputValue("sig1", [], params1),
        signatureInputValue("sig2", [], params2),
      ].join(", "),
      signature: [
        `sig1=:${sig1.toString("base64")}:`,
        `sig2=:${sig2.toString("base64")}:`,
      ].join(", "),
    },
  };
}

test("per-label true tolerates only that label's empty coverage", () => {
  const pair = generateEd25519KeyPair();
  const results = verifyAllLabels(signedDualEmpty(pair), {
    key: pair.publicKey,
    now: NOW,
    allowEmptyCoveredComponentsByLabel: { sig1: true },
  });
  assert.equal(results.length, 2);
  assert.equal(results[0]?.label, "sig1");
  assert.equal(results[0]?.ok, true);
  assert.deepEqual(results[0]?.coveredComponents, []);
  assert.equal(results[1]?.label, "sig2");
  assert.equal(results[1]?.ok, false);
  assert.equal(results[1]?.code, "EMPTY_COVERED_COMPONENTS");
});

test("per-label false overrides a global true", () => {
  const pair = generateEd25519KeyPair();
  const results = verifyAllLabels(signedDualEmpty(pair), {
    key: pair.publicKey,
    now: NOW,
    allowEmptyCoveredComponents: true,
    allowEmptyCoveredComponentsByLabel: { sig2: false },
  });
  assert.equal(results[0]?.ok, true);
  assert.equal(results[1]?.ok, false);
  assert.equal(results[1]?.code, "EMPTY_COVERED_COMPONENTS");
});

test("global-only behavior is unchanged (true tolerates both, unset rejects both)", () => {
  const pair = generateEd25519KeyPair();
  const tolerated = verifyAllLabels(signedDualEmpty(pair), {
    key: pair.publicKey,
    now: NOW,
    allowEmptyCoveredComponents: true,
  });
  assert.ok(tolerated.every((r) => r.ok));
  const rejected = verifyAllLabels(signedDualEmpty(pair), {
    key: pair.publicKey,
    now: NOW,
  });
  assert.ok(
    rejected.every((r) => !r.ok && r.code === "EMPTY_COVERED_COMPONENTS"),
  );
});

test("an unmapped label falls back to the global flag in both directions", () => {
  const pair = generateEd25519KeyPair();
  // Global false + sig1 true: sig2 stays strict via the global.
  const strict = verifyAllLabels(signedDualEmpty(pair), {
    key: pair.publicKey,
    now: NOW,
    allowEmptyCoveredComponents: false,
    allowEmptyCoveredComponentsByLabel: { sig1: true },
  });
  assert.equal(strict[0]?.ok, true);
  assert.equal(strict[1]?.ok, false);
  // A map entry for a label that never appears changes nothing.
  const absent = verifyAllLabels(signedDualEmpty(pair), {
    key: pair.publicKey,
    now: NOW,
    allowEmptyCoveredComponentsByLabel: { other: true },
  });
  assert.ok(absent.every((r) => !r.ok));
});

test("a non-boolean map value throws a named configuration error", () => {
  const pair = generateEd25519KeyPair();
  for (const bad of ["yes", 1, null]) {
    assert.throws(
      () =>
        verifyAllLabels(signedDualEmpty(pair), {
          key: pair.publicKey,
          now: NOW,
          allowEmptyCoveredComponentsByLabel: {
            sig1: bad as unknown as boolean,
          },
        }),
      (e: unknown) =>
        e instanceof Error &&
        /`allowEmptyCoveredComponentsByLabel\["sig1"\]` must be a boolean/.test(
          e.message,
        ),
    );
  }
});

test("a malformed map throws a named configuration error", () => {
  const pair = generateEd25519KeyPair();
  for (const bad of [true, ["sig1"], null]) {
    assert.throws(
      () =>
        verifyAllLabels(signedDualEmpty(pair), {
          key: pair.publicKey,
          now: NOW,
          allowEmptyCoveredComponentsByLabel: bad as unknown as Record<
            string,
            boolean
          >,
        }),
      (e: unknown) =>
        e instanceof Error &&
        /`allowEmptyCoveredComponentsByLabel` must be a label→boolean object/.test(
          e.message,
        ),
    );
  }
});

test("the unknown-option guard accepts the new key (and still rejects typos)", () => {
  assert.ok(
    VERIFY_ALL_OPTION_KEYS.includes("allowEmptyCoveredComponentsByLabel"),
  );
  const pair = generateEd25519KeyPair();
  assert.throws(
    () =>
      verifyAllLabels(signedDualEmpty(pair), {
        key: pair.publicKey,
        now: NOW,
        // Typo'd key must stay fail-closed.
        allowEmptyCoveredComponentsByLabe: { sig1: true },
      } as never),
    /unknown option/,
  );
});

test("verifyAllLabelsAsync honors the per-label map identically", async () => {
  const pair = generateEd25519KeyPair();
  const results = await verifyAllLabelsAsync(signedDualEmpty(pair), {
    key: pair.publicKey,
    now: NOW,
    allowEmptyCoveredComponents: true,
    allowEmptyCoveredComponentsByLabel: { sig1: false },
  });
  assert.equal(results[0]?.ok, false);
  assert.equal(results[0]?.code, "EMPTY_COVERED_COMPONENTS");
  assert.equal(results[1]?.ok, true);
  await assert.rejects(
    verifyAllLabelsAsync(signedDualEmpty(pair), {
      key: pair.publicKey,
      now: NOW,
      allowEmptyCoveredComponentsByLabel: {
        sig1: "yes" as unknown as boolean,
      },
    }),
    /`allowEmptyCoveredComponentsByLabel\["sig1"\]` must be a boolean/,
  );
});

test("the response side inherits the per-label map", () => {
  const pair = generateEd25519KeyPair();
  const results = verifyAllResponseLabels(signedDualEmptyResponse(pair), {
    key: pair.publicKey,
    now: NOW,
    allowEmptyCoveredComponentsByLabel: { sig2: true },
  });
  assert.equal(results[0]?.ok, false);
  assert.equal(results[0]?.code, "EMPTY_COVERED_COMPONENTS");
  assert.equal(results[1]?.ok, true);
});
