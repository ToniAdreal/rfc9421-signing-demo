import test from "node:test";
import assert from "node:assert/strict";
import {
  assertContentDigestAlg,
  digest,
  type DigestAlg,
} from "../src/index.js";
import { assertDigestAlg } from "../src/digest.js";

// Direct pins for `assertDigestAlg`, the legacy RFC 3230 `Digest`
// algorithm guard (backlog #1727). The guard is not part of the public
// export surface, so this file imports it from `src/digest.ts`
// directly — the same direct-import pattern `demo.test.ts` uses for
// `checkSignatureHeaderLengths`. Until now the guard was only reached
// indirectly through `digest()`; its own rejection surface (weak
// algorithms, casing, non-strings) had no direct pin, unlike its
// `assertContentDigestAlg` twin.

const BODY = '{"amount":100.00,"currency":"USD"}';

function digestAlgError(alg: unknown): string {
  try {
    assertDigestAlg(alg);
  } catch (err) {
    assert.ok(err instanceof Error, `expected an Error, got ${String(err)}`);
    return err.message;
  }
  assert.fail(`assertDigestAlg(${JSON.stringify(alg)}) did not throw`);
}

function contentDigestAlgError(alg: unknown): string {
  try {
    assertContentDigestAlg(alg);
  } catch (err) {
    assert.ok(err instanceof Error, `expected an Error, got ${String(err)}`);
    return err.message;
  }
  assert.fail(`assertContentDigestAlg(${JSON.stringify(alg)}) did not throw`);
}

test("assertDigestAlg accepts sha-256 and sha-512 and narrows the type", () => {
  assert.equal(assertDigestAlg("sha-256"), undefined);
  assert.equal(assertDigestAlg("sha-512"), undefined);
  // The assertion signature narrows `unknown` to `DigestAlg`, so the
  // narrowed value feeds `digest()` without a cast.
  const alg: unknown = "sha-256";
  assertDigestAlg(alg);
  const narrowed: DigestAlg = alg;
  assert.equal(
    digest(BODY, narrowed),
    "sha-256=:qHycHWk7IkbwexRKk+xxmcx9yK3dOFd1TTawJhW6NrQ=:",
  );
});

test("assertDigestAlg rejects weak and unknown algorithms by name", () => {
  assert.equal(
    digestAlgError("md5"),
    'digest: "alg" must be "sha-256" or "sha-512", got "md5"',
  );
  assert.equal(
    digestAlgError("sha-1"),
    'digest: "alg" must be "sha-256" or "sha-512", got "sha-1"',
  );
  assert.equal(
    digestAlgError("sha-384"),
    'digest: "alg" must be "sha-256" or "sha-512", got "sha-384"',
  );
  assert.equal(
    digestAlgError("sha-224"),
    'digest: "alg" must be "sha-256" or "sha-512", got "sha-224"',
  );
});

test("assertDigestAlg rejects uppercase and mixed-case spellings", () => {
  // The wire names are lowercase-only; a case-insensitive accept here
  // would emit a `Digest` value the verifier's own parser rejects.
  assert.equal(
    digestAlgError("SHA-256"),
    'digest: "alg" must be "sha-256" or "sha-512", got "SHA-256"',
  );
  assert.equal(
    digestAlgError("SHA-512"),
    'digest: "alg" must be "sha-256" or "sha-512", got "SHA-512"',
  );
  assert.equal(
    digestAlgError("Sha-256"),
    'digest: "alg" must be "sha-256" or "sha-512", got "Sha-256"',
  );
});

test("assertDigestAlg rejects the empty string and padded spellings", () => {
  assert.equal(
    digestAlgError(""),
    'digest: "alg" must be "sha-256" or "sha-512", got ""',
  );
  assert.equal(
    digestAlgError(" sha-256"),
    'digest: "alg" must be "sha-256" or "sha-512", got " sha-256"',
  );
  assert.equal(
    digestAlgError("sha-256 "),
    'digest: "alg" must be "sha-256" or "sha-512", got "sha-256 "',
  );
  assert.equal(
    digestAlgError("sha_256"),
    'digest: "alg" must be "sha-256" or "sha-512", got "sha_256"',
  );
});

test("assertDigestAlg rejects non-string values", () => {
  assert.equal(
    digestAlgError(undefined),
    'digest: "alg" must be "sha-256" or "sha-512", got undefined',
  );
  assert.equal(
    digestAlgError(null),
    'digest: "alg" must be "sha-256" or "sha-512", got null',
  );
  assert.equal(
    digestAlgError(256),
    'digest: "alg" must be "sha-256" or "sha-512", got 256',
  );
  assert.equal(
    digestAlgError(512),
    'digest: "alg" must be "sha-256" or "sha-512", got 512',
  );
  assert.equal(
    digestAlgError(true),
    'digest: "alg" must be "sha-256" or "sha-512", got true',
  );
  assert.equal(
    digestAlgError({}),
    'digest: "alg" must be "sha-256" or "sha-512", got {}',
  );
  assert.equal(
    digestAlgError(["sha-256"]),
    'digest: "alg" must be "sha-256" or "sha-512", got ["sha-256"]',
  );
});

test("assertDigestAlg error message carries the received value verbatim", () => {
  // Strings render JSON-quoted, numbers bare, `undefined` as the bare
  // word — the `JSON.stringify` rendering both guards share, pinned
  // here so a future message refactor cannot silently drop the value
  // a caller needs to see which configuration value was refused.
  for (const [alg, rendered] of [
    ["md5", '"md5"'],
    ["SHA-256", '"SHA-256"'],
    ["", '""'],
    [256, "256"],
    [null, "null"],
    [undefined, "undefined"],
  ] as const) {
    const message = digestAlgError(alg);
    assert.ok(
      message.endsWith(`, got ${rendered}`),
      `expected message to end with ", got ${rendered}", got: ${message}`,
    );
  }
});

test("assertDigestAlg rejection surface matches assertContentDigestAlg item by item", () => {
  // The two guards protect the same emittable set for the two headers;
  // every value must be accepted by both or refused by both, so the
  // legacy header can never admit an algorithm the modern one refuses
  // (or the reverse).
  const corpus: unknown[] = [
    "sha-256",
    "sha-512",
    "md5",
    "sha-1",
    "sha-384",
    "SHA-256",
    "SHA-512",
    "Sha-512",
    "",
    " sha-512",
    "sha-512 ",
    "sha512",
    "sha256",
    undefined,
    null,
    256,
    0,
    true,
    {},
    ["sha-512"],
  ];
  for (const alg of corpus) {
    let digestThrew = false;
    try {
      assertDigestAlg(alg);
    } catch {
      digestThrew = true;
    }
    let contentThrew = false;
    try {
      assertContentDigestAlg(alg);
    } catch {
      contentThrew = true;
    }
    assert.equal(
      digestThrew,
      contentThrew,
      `guards disagree on ${JSON.stringify(alg)}: assertDigestAlg threw=${digestThrew}, assertContentDigestAlg threw=${contentThrew}`,
    );
  }
  // The messages mirror each other modulo the header prefix and the
  // order the two names are listed in.
  assert.equal(
    digestAlgError("md5"),
    'digest: "alg" must be "sha-256" or "sha-512", got "md5"',
  );
  assert.equal(
    contentDigestAlgError("md5"),
    'contentDigest: "alg" must be "sha-512" or "sha-256", got "md5"',
  );
});

test("digest() refuses a bad alg with the guard's own message", () => {
  // The public path throws exactly what the guard throws — the guard
  // is the single refusal point, not a second copy of the check.
  for (const alg of ["md5", "SHA-256", "", undefined, 256] as const) {
    let viaDigest = "";
    try {
      digest(BODY, alg as DigestAlg);
    } catch (err) {
      assert.ok(err instanceof Error);
      viaDigest = err.message;
    }
    assert.equal(viaDigest, digestAlgError(alg));
  }
});
