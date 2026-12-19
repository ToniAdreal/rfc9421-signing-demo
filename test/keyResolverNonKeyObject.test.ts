import test from "node:test";
import assert from "node:assert/strict";
import type { KeyObject } from "node:crypto";
import {
  generateEd25519KeyPair,
  generateP256KeyPair,
  signRequest,
  verifyAllLabels,
  verifyRequest,
  verifyRequestAsync,
  type SignedHttpRequest,
} from "../src/index.js";

// Backlog #1811: a `keyResolver` is a caller-injected surface, so a
// return value that is not a KeyObject must be contained exactly
// like a resolver throw — a VERIFICATION_ERROR verdict naming the
// keyid, never copying the offending value — instead of reaching
// the crypto layer and surfacing as a bare Error. Before this fix
// the sync path checked only `undefined`, and the async path's
// containment used a duck-typed `type` shape test, so a
// `{ type: "public" }` lookalike passed both and threw out of
// `algMatchesKeyShape`. `isKeyObject` is now an `instanceof` test
// shared by both resolver paths and by `candidateKeys` validation
// (where the same bad value stays a configuration throw).

const CREATED = 1700000000;
const KEY_ID = "merchant-key-1";
const LEAK = "LEAK-MARKER-7f3a9c";

const signer = generateEd25519KeyPair();
const otherEd = generateEd25519KeyPair();
const p256 = generateP256KeyPair();

function signed(): SignedHttpRequest {
  return signRequest(
    {
      method: "POST",
      url: "https://api.example.com/v1/payments",
      headers: {},
      body: '{"amount":100}',
    },
    { keyId: KEY_ID, alg: "ed25519", key: signer.privateKey, created: CREATED },
  );
}

/** Resolver return values that are not KeyObjects, lookalikes included. */
const BAD_VALUES: ReadonlyArray<readonly [string, unknown]> = [
  ["a string", LEAK],
  ["a number", 42],
  ["null", null],
  ["a plain object", { note: LEAK }],
  ["an array", [LEAK]],
  ['a { type: "public" } lookalike', { type: "public", note: LEAK }],
  ['a { type: "secret" } lookalike', { type: "secret", note: LEAK }],
];

const asResolver = (value: unknown) =>
  (() => value) as (keyId: string) => KeyObject | undefined;

for (const [name, value] of BAD_VALUES) {
  test(`sync keyResolver returning ${name} is contained as VERIFICATION_ERROR`, () => {
    let result: ReturnType<typeof verifyRequest> | undefined;
    assert.doesNotThrow(() => {
      result = verifyRequest(signed(), {
        keyResolver: asResolver(value),
        now: CREATED,
      });
    });
    assert.equal(result?.ok, false);
    assert.equal(result?.code, "VERIFICATION_ERROR");
    assert.equal(
      result?.reason,
      `key resolver returned a non-KeyObject value for keyid "${KEY_ID}"`,
    );
    assert.equal(result?.keyId, KEY_ID);
    // The offending value is never copied into the verdict.
    assert.ok(!JSON.stringify(result).includes(LEAK));
  });

  test(`async keyResolver resolving to ${name} is contained as VERIFICATION_ERROR`, async () => {
    const result = await verifyRequestAsync(signed(), {
      keyResolver: async () => value as KeyObject,
      now: CREATED,
    });
    assert.equal(result.ok, false);
    assert.equal(result.code, "VERIFICATION_ERROR");
    assert.equal(
      result.reason,
      `key resolver returned a non-KeyObject value for keyid "${KEY_ID}"`,
    );
    assert.equal(result.keyId, KEY_ID);
    assert.ok(!JSON.stringify(result).includes(LEAK));
  });
}

test("a sync resolver returning a lookalike is contained through the async entry point too", async () => {
  const result = await verifyRequestAsync(signed(), {
    keyResolver: asResolver({ type: "public", note: LEAK }),
    now: CREATED,
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, "VERIFICATION_ERROR");
  assert.ok(!JSON.stringify(result).includes(LEAK));
});

test("a real KeyObject of the wrong kind still yields ALG_NOT_ALLOWED, not containment", () => {
  const result = verifyRequest(signed(), {
    keyResolver: () => p256.publicKey,
    now: CREATED,
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, "ALG_NOT_ALLOWED");
});

test("a real KeyObject of the right kind but wrong key still yields SIGNATURE_MISMATCH", () => {
  const result = verifyRequest(signed(), {
    keyResolver: () => otherEd.publicKey,
    now: CREATED,
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, "SIGNATURE_MISMATCH");
});

test("the right KeyObject still verifies through the resolver", () => {
  const result = verifyRequest(signed(), {
    keyResolver: () => signer.publicKey,
    now: CREATED,
  });
  assert.equal(result.ok, true);
});

test("undefined still yields KEY_RESOLUTION_FAILED on both paths", async () => {
  const sync = verifyRequest(signed(), {
    keyResolver: () => undefined,
    now: CREATED,
  });
  assert.equal(sync.ok, false);
  assert.equal(sync.code, "KEY_RESOLUTION_FAILED");

  const asyncResult = await verifyRequestAsync(signed(), {
    keyResolver: async () => undefined,
    now: CREATED,
  });
  assert.equal(asyncResult.ok, false);
  assert.equal(asyncResult.code, "KEY_RESOLUTION_FAILED");
});

test("a throwing resolver still yields VERIFICATION_ERROR without leaking its error", () => {
  const result = verifyRequest(signed(), {
    keyResolver: () => {
      throw new Error(`vault exploded: ${LEAK}`);
    },
    now: CREATED,
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, "VERIFICATION_ERROR");
  assert.equal(result.reason, "key resolver threw an error");
  assert.ok(!JSON.stringify(result).includes(LEAK));
});

test("candidateKeys lookalike entry throws the named configuration error", () => {
  assert.throws(
    () =>
      verifyRequest(signed(), {
        candidateKeys: [{ type: "public" } as unknown as KeyObject],
        now: CREATED,
      }),
    (e: unknown) =>
      e instanceof Error &&
      e.message ===
        "verifyRequest: `candidateKeys[0]` must be a KeyObject, got object",
  );
});

test("candidateKeys names the offending index and kind", () => {
  assert.throws(
    () =>
      verifyRequest(signed(), {
        candidateKeys: [signer.publicKey, LEAK as unknown as KeyObject],
        now: CREATED,
      }),
    (e: unknown) =>
      e instanceof Error &&
      e.message ===
        "verifyRequest: `candidateKeys[1]` must be a KeyObject, got string",
  );
});

test("a valid candidateKeys list still verifies", () => {
  const result = verifyRequest(signed(), {
    candidateKeys: [otherEd.publicKey, signer.publicKey],
    now: CREATED,
  });
  assert.equal(result.ok, true);
});

test("verifyAllLabels: one label's bad resolver pollutes only that label", () => {
  const k2 = generateEd25519KeyPair();
  const signAs = (keyId: string, privateKey: KeyObject, label: string) =>
    signRequest(
      {
        method: "POST",
        url: "https://api.example.com/v1/payments",
        headers: {},
        body: '{"amount":100}',
      },
      { keyId, alg: "ed25519", key: privateKey, created: CREATED, label },
    );
  const first = signAs(KEY_ID, signer.privateKey, "sig1");
  const second = signAs("merchant-key-2", k2.privateKey, "sig2");
  const headers = { ...first.headers };
  headers["signature-input"] = [
    first.headers["signature-input"],
    second.headers["signature-input"],
  ].join(", ");
  headers["signature"] = [
    first.headers["signature"],
    second.headers["signature"],
  ].join(", ");

  const results = verifyAllLabels(
    { method: first.method, url: first.url, headers, body: first.body },
    {
      keyResolvers: {
        sig1: asResolver({ type: "public", note: LEAK }),
        sig2: () => k2.publicKey,
      },
      now: CREATED,
    },
  );
  assert.equal(results.length, 2);
  const byLabel = new Map(results.map((r) => [r.label, r]));
  assert.equal(byLabel.get("sig1")?.ok, false);
  assert.equal(byLabel.get("sig1")?.code, "VERIFICATION_ERROR");
  assert.ok(!JSON.stringify(byLabel.get("sig1")).includes(LEAK));
  assert.equal(byLabel.get("sig2")?.ok, true);
});
