import test from "node:test";
import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { type KeyObject } from "node:crypto";
import {
  exportPrivateKeyJwk,
  exportPrivateKeyJwkP256,
  exportPrivateKeyJwkP384,
  exportPrivateKeyJwkP521,
  exportPrivateKeyJwkRsa,
  exportPublicKeyJwk,
  exportPublicKeyJwkP256,
  exportPublicKeyJwkP384,
  exportPublicKeyJwkP521,
  exportPublicKeyJwkRsa,
  exportSymmetricKeyJwk,
  generateEd25519KeyPair,
  generateHmacSecret,
  generateP256KeyPair,
  generateP384KeyPair,
  generateP521KeyPair,
  generateRsaPssKeyPair,
  JwksKeyStore,
  secretKey,
  type JwksFetchImpl,
  type JwksFetchResponse,
} from "../src/index.js";

/**
 * JWKS refresh fuzz (backlog #1570): `JwksKeyStore.refresh()` is the one
 * entry point where a hostile JWKS document (a compromised or
 * misconfigured publisher, a man-in-the-middle on a plaintext
 * endpoint, a poisoned cache) reaches this library, and until now it
 * had only hand-written shape tests — no random corpus. The key
 * importers underneath already have one (#1553), but that fuzz drives
 * the importers directly and never walks the whole refresh pipeline:
 * the `keys`-array shape check, the kid-less / non-signing skips, the
 * `alg` / `exp` / `nbf` gates, duplicate-kid later-wins, the 304 /
 * `ETag` / `Cache-Control: max-age` handling, the body-size limit,
 * and the fail-closed "old snapshot untouched" promise on every
 * failure are all refresh-level behaviour no importer fuzz can pin.
 *
 * The either/or contract, mirroring `keyImportFuzz.test.ts`:
 *
 * - ACCEPT only as a sanitized fixed point: every key in the
 *   installed snapshot resolves, no resolved key is a private key,
 *   the exported snapshot carries no `"d"` member anywhere, the
 *   snapshot restores into a fresh store with identical kids and
 *   identical key material, and `lastRefreshedAt` advanced to the
 *   injected clock.
 * - REJECT only as a plain `Error` (constructor === `Error`) whose
 *   message starts with `JwksKeyStore: ` — every refresh failure is
 *   wrapped that way, whether it is a shape error, an HTTP error, a
 *   fetch failure, or a bad body — and the previous snapshot is
 *   byte-identical, `lastRefreshedAt` is unmoved, and exactly one
 *   more `stats().refreshFailures` is counted. A `TypeError` /
 *   `ReferenceError` / `SyntaxError` / `RangeError` escaping — e.g.
 *   an unwrapped `JSON.parse` throw, or a dereference of a
 *   non-object entry — fails the test.
 * - NEVER import private material: corpus B injects a real `"d"`
 *   scalar into otherwise-valid asymmetric entries and requires a
 *   rejection naming the private material; the mutation check
 *   neutralizes that guard and must turn this corpus red.
 *
 * Threat model: inputs are JSON-shaped values (string / number /
 * boolean / null / array / plain object), exactly what `JSON.parse`
 * of a JWKS body or a `json()` stub can produce, plus the transport
 * shapes a `JwksFetchImpl` can return (status codes, throwing
 * `json()` / `text()`, a response without `json()`). Exotic objects
 * (getters, `BigInt`, circular references) cannot arrive that way
 * and are out of scope.
 *
 * Two documented design tolerances shape the oracle. First,
 * `refresh()` skips — never rejects — entries without a usable
 * `kid` and entries declaring a non-verification purpose (`use` /
 * `key_ops`), so a mutation that only strips a `kid` or flips a key
 * to `use: "enc"` is accepted with fewer keys; the oracle therefore
 * checks the installed snapshot, not equality with the fed
 * document. Second, the importers ignore unrecognized members (RFC
 * 7517), so an extra field is tolerated — except `"d"` on any
 * entry, which every importer refuses outright (the five public
 * importers as imported private material, the symmetric importer
 * as an unexpected member on an `oct` key), and except a
 * non-string `alg` / a mismatched `alg` / a non-finite or
 * out-of-window `exp` / `nbf`, which the refresh gates reject.
 * A third tolerance is pinned by the degenerate-exponent test
 * below: node:crypto accepts an RSA exponent that decodes to zero
 * bytes (`"A"`) or all-zero bytes (`"AA"`) but exports it back as
 * `"e": ""`, which the RSA importer refuses — so the importer
 * rejects those forms up front, and a refresh can never install a
 * key its own snapshot round-trip refuses.
 *
 * Timing guard: same median < 50ms + 20x catastrophic bound as
 * `keyImportFuzz.test.ts` (backlog #242).
 */

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const SEED = 20261203;
const MAX_MS = 50;
const CATASTROPHIC_MS = MAX_MS * 20;
const NOW_SEC = 1_700_000_000;
const URL = "https://gateway.example.com/.well-known/jwks.json";

function assertTimingGuard(
  label: string,
  dts: readonly number[],
): { median: number; worst: number } {
  assert.ok(dts.length > 0, `${label}: no timing samples collected`);
  const sorted = [...dts].sort((a, b) => a - b);
  const median = sorted[Math.floor(sorted.length / 2)]!;
  const worst = sorted[sorted.length - 1]!;
  assert.ok(
    median < MAX_MS,
    `${label} median took ${median.toFixed(1)}ms (budget ${MAX_MS}ms)`,
  );
  assert.ok(
    worst < CATASTROPHIC_MS,
    `${label} worst case took ${worst.toFixed(1)}ms (catastrophic budget ${CATASTROPHIC_MS}ms)`,
  );
  return { median, worst };
}

const rand = mulberry32(SEED);
const int = (n: number): number => Math.floor(rand() * n);
const pick = <T>(arr: readonly T[]): T => arr[int(arr.length)]!;
const chance = (p: number): boolean => rand() < p;

// ---------------------------------------------------------------------------
// Golden key material (fresh keys per run; the corpus is deterministic
// given them because every mutation draws from the seeded `rand`).
// ---------------------------------------------------------------------------

const ed = generateEd25519KeyPair();
const p256 = generateP256KeyPair();
const p384 = generateP384KeyPair();
const p521 = generateP521KeyPair();
const rsa = generateRsaPssKeyPair();
const hmacSecret = secretKey(generateHmacSecret("hmac-sha256"));

/** Real private scalars, for the `"d"`-injection corpus. */
const PRIVATE_D: Record<string, string> = {
  ed: (exportPrivateKeyJwk(ed.privateKey) as { d: string }).d,
  p256: (exportPrivateKeyJwkP256(p256.privateKey) as { d: string }).d,
  p384: (exportPrivateKeyJwkP384(p384.privateKey) as { d: string }).d,
  p521: (exportPrivateKeyJwkP521(p521.privateKey) as { d: string }).d,
  rsa: (exportPrivateKeyJwkRsa(rsa.privateKey) as { d: string }).d,
};

type JwksDoc = { keys: Record<string, unknown>[] };

function edEntry(kid = "ed-key-1"): Record<string, unknown> {
  return { ...exportPublicKeyJwk(ed.publicKey), kid };
}

function docTriple(): JwksDoc {
  return {
    keys: [
      edEntry("ed-key-1"),
      { ...exportPublicKeyJwkP256(p256.publicKey), kid: "p256-key-1" },
      { ...exportPublicKeyJwkRsa(rsa.publicKey), kid: "rsa-key-1" },
    ],
  };
}

function docAll(): JwksDoc {
  return {
    keys: [
      edEntry("ed-key-1"),
      { ...exportPublicKeyJwkP256(p256.publicKey), kid: "p256-key-1" },
      { ...exportPublicKeyJwkP384(p384.publicKey), kid: "p384-key-1" },
      { ...exportPublicKeyJwkP521(p521.publicKey), kid: "p521-key-1" },
      { ...exportPublicKeyJwkRsa(rsa.publicKey), kid: "rsa-key-1" },
      { ...exportSymmetricKeyJwk(hmacSecret), kid: "hmac-key-1" },
    ],
  };
}

function docAnnotated(): JwksDoc {
  return {
    keys: [
      {
        ...exportPublicKeyJwk(ed.publicKey),
        kid: "ed-key-1",
        use: "sig",
        key_ops: ["verify"],
        alg: "EdDSA",
      },
    ],
  };
}

function docOct(): JwksDoc {
  return {
    keys: [{ ...exportSymmetricKeyJwk(hmacSecret), kid: "hmac-key-1" }],
  };
}

function docEmpty(): JwksDoc {
  return { keys: [] };
}

const GOLDEN_DOCS: Array<() => JwksDoc> = [
  docTriple,
  docAll,
  docAnnotated,
  docOct,
  docEmpty,
];

function cloneDoc(doc: unknown): Record<string, unknown> {
  return JSON.parse(JSON.stringify(doc)) as Record<string, unknown>;
}

/** The entry-field names a mutation may touch. */
const ENTRY_FIELDS = [
  "kid",
  "kty",
  "crv",
  "x",
  "y",
  "n",
  "e",
  "k",
  "alg",
  "use",
  "key_ops",
  "exp",
  "nbf",
] as const;

const WRONG_VALUES: unknown[] = [
  42,
  -1,
  0,
  1.5,
  true,
  false,
  null,
  "",
  "x",
  [],
  {},
  ["x"],
  { nested: true },
];

/** Corrupt a base64url member: truncate, or plant a non-alphabet char. */
function corruptBase64url(value: string): string {
  const mode = int(3);
  if (mode === 0 && value.length > 1)
    return value.slice(0, int(value.length - 1) + 1);
  if (mode === 1) {
    const at = int(value.length);
    return value.slice(0, at) + "!" + value.slice(at + 1);
  }
  return value + "=";
}

function entriesOf(doc: Record<string, unknown>): Record<string, unknown>[] {
  const keys = doc["keys"];
  if (!Array.isArray(keys)) return [];
  return keys.filter(
    (entry): entry is Record<string, unknown> =>
      typeof entry === "object" && entry !== null && !Array.isArray(entry),
  );
}

/** Apply one structured mutation to a cloned golden document. */
function mutateOnce(doc: Record<string, unknown>): void {
  const roll = rand();
  const entries = entriesOf(doc);
  const entry =
    entries.length > 0 ? pick(entries) : undefined;
  if (roll < 0.12) {
    // Delete a random entry field.
    if (entry !== undefined) delete entry[pick(ENTRY_FIELDS)];
  } else if (roll < 0.22) {
    // Rename a random entry field to a nonsense name.
    if (entry !== undefined) {
      const field = pick(ENTRY_FIELDS);
      if (field in entry) {
        entry[`${field}2`] = entry[field];
        delete entry[field];
      } else {
        entry[`${field}2`] = "renamed";
      }
    }
  } else if (roll < 0.34) {
    // Wrong-type value on a random entry field (or the top level).
    if (entry !== undefined && chance(0.85)) {
      entry[pick(ENTRY_FIELDS)] = pick(WRONG_VALUES);
    } else {
      doc[pick(["keys", "kid", "extra"])] = pick(WRONG_VALUES);
    }
  } else if (roll < 0.46) {
    // Corrupt a base64url member, if the entry carries one.
    if (entry !== undefined) {
      const members = ["x", "y", "n", "e", "k"].filter(
        (m) => typeof entry[m] === "string",
      );
      if (members.length > 0) {
        const member = pick(members);
        entry[member] = corruptBase64url(entry[member] as string);
      } else {
        entry[pick(ENTRY_FIELDS)] = pick(WRONG_VALUES);
      }
    }
  } else if (roll < 0.54) {
    // Inject an unknown entry field.
    if (entry !== undefined) entry["unknown-member"] = pick(WRONG_VALUES);
  } else if (roll < 0.6) {
    // Inject an unknown top-level field.
    doc["unknown-top-level"] = pick(WRONG_VALUES);
  } else if (roll < 0.68) {
    // Duplicate an entry: same kid (later wins), maybe another kty.
    if (entry !== undefined) {
      const keys = doc["keys"];
      if (Array.isArray(keys)) {
        const copy: Record<string, unknown> = { ...entry };
        if (chance(0.5)) {
          // Same kid, different family: the later entry wins.
          const other = pick(entries);
          if (other !== entry) {
            for (const [k, v] of Object.entries(other)) {
              if (k !== "kid") copy[k] = v;
            }
          }
        }
        keys.push(copy);
      }
    }
  } else if (roll < 0.76) {
    // use / key_ops variants: non-signing purpose, or malformed.
    if (entry !== undefined) {
      const variant = int(5);
      if (variant === 0) entry["use"] = "enc";
      else if (variant === 1) entry["key_ops"] = ["encrypt"];
      else if (variant === 2) entry["key_ops"] = [];
      else if (variant === 3) entry["use"] = 42;
      else entry["key_ops"] = "verify";
    }
  } else if (roll < 0.82) {
    // alg variants: wrong family, or non-string.
    if (entry !== undefined) {
      const variant = int(3);
      if (variant === 0)
        entry["alg"] = pick(["ES256", "EdDSA", "PS512", "HS256", "none"]);
      else if (variant === 1) entry["alg"] = 42;
      else entry["alg"] = null;
    }
  } else if (roll < 0.88) {
    // exp / nbf variants: past, future, boundary, non-number.
    if (entry !== undefined) {
      const field = chance(0.5) ? "exp" : "nbf";
      const variant = int(4);
      if (variant === 0) entry[field] = NOW_SEC - 100;
      else if (variant === 1) entry[field] = NOW_SEC + 100;
      else if (variant === 2) entry[field] = NOW_SEC;
      else entry[field] = "1700000000";
    }
  } else if (roll < 0.94) {
    // kid variants: missing, empty, non-string.
    if (entry !== undefined) {
      const variant = int(3);
      if (variant === 0) delete entry["kid"];
      else if (variant === 1) entry["kid"] = "";
      else entry["kid"] = 42;
    }
  } else {
    // Replace an entry with a non-object, or sabotage `keys` itself.
    const keys = doc["keys"];
    if (Array.isArray(keys) && keys.length > 0 && chance(0.6)) {
      keys[int(keys.length)] = pick([
        "not-an-object",
        42,
        null,
        ["nested"],
        true,
      ]);
    } else {
      doc["keys"] = pick(["not-an-array", null, {}, 42]);
    }
  }
}

function mutateDoc(): Record<string, unknown> {
  const doc = cloneDoc(pick(GOLDEN_DOCS)());
  mutateOnce(doc);
  if (chance(0.5)) mutateOnce(doc);
  return doc;
}

// ---------------------------------------------------------------------------
// Response builders (injected fetchImpl doubles; no network anywhere).
// ---------------------------------------------------------------------------

function jsonResponse(
  body: unknown,
  status = 200,
  headers?: Record<string, string | null>,
): JwksFetchResponse {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
    ...(headers !== undefined
      ? {
          headers: {
            get: (name: string) =>
              headers[name.toLowerCase()] ?? null,
          },
        }
      : {}),
  };
}

function textResponse(
  text: string,
  headers?: Record<string, string | null>,
): JwksFetchResponse {
  return {
    ok: true,
    status: 200,
    json: async () => {
      throw new Error("json() must not be called on the text() path");
    },
    text: async () => text,
    ...(headers !== undefined
      ? {
          headers: {
            get: (name: string) =>
              headers[name.toLowerCase()] ?? null,
          },
        }
      : {}),
  };
}

/** A store whose fetch answers from a mutable responder closure. */
type Responder = () => JwksFetchResponse | Promise<JwksFetchResponse>;

function primedStore(
  primeDoc: JwksDoc,
): { store: JwksKeyStore; setResponder: (r: Responder) => void } {
  let current: Responder = () => jsonResponse(primeDoc);
  const fetchImpl: JwksFetchImpl = async () => current();
  const store = new JwksKeyStore(URL, {
    fetchImpl,
    now: () => NOW_SEC,
    ttlSec: 300,
  });
  return {
    store,
    setResponder: (r) => {
      current = r;
    },
  };
}

interface BeforeState {
  snapshotJson: string | null;
  refreshedAt: number | null;
  stats: ReturnType<JwksKeyStore["stats"]>;
}

function captureBefore(store: JwksKeyStore): BeforeState {
  let snapshotJson: string | null = null;
  try {
    snapshotJson = JSON.stringify(store.exportSnapshot());
  } catch {
    snapshotJson = null; // never refreshed: no snapshot to preserve
  }
  return {
    snapshotJson,
    refreshedAt: store.lastRefreshedAt,
    stats: store.stats(),
  };
}

/**
 * The either/or assertion for one refresh attempt. On accept, the
 * installed snapshot must be a sanitized fixed point; on reject, the
 * error must be a plain `JwksKeyStore: …` Error and the previous
 * snapshot must be byte-identical. Returns true when accepted.
 */
async function assertRefreshEitherOr(
  store: JwksKeyStore,
  before: BeforeState,
  label: string,
): Promise<boolean> {
  let accepted = false;
  let thrown: unknown = undefined;
  try {
    await store.refresh();
    accepted = true;
  } catch (err) {
    thrown = err;
  }
  if (accepted) {
    assert.equal(
      store.lastRefreshedAt,
      NOW_SEC,
      `${label}: accepted refresh must advance lastRefreshedAt to the injected clock`,
    );
    assert.equal(
      store.stats().refreshes,
      before.stats.refreshes + 1,
      `${label}: accepted refresh must count exactly one refresh`,
    );
    assert.equal(
      store.stats().refreshFailures,
      before.stats.refreshFailures,
      `${label}: accepted refresh must not count a failure`,
    );
    const snapshot = store.exportSnapshot();
    const snapshotJson = JSON.stringify(snapshot);
    assert.ok(
      !snapshotJson.includes('"d":'),
      `${label}: accepted snapshot must carry no "d" member anywhere`,
    );
    for (const keyEntry of snapshot.keys) {
      const resolved = store.resolve(keyEntry.kid);
      assert.notEqual(
        resolved,
        undefined,
        `${label}: every snapshot kid must resolve`,
      );
      assert.ok(
        resolved!.type === "public" || resolved!.type === "secret",
        `${label}: resolved key for ${keyEntry.kid} must never be a private key`,
      );
    }
    // Restoring the snapshot into a fresh store reproduces the same
    // kids with the same key material (fixed point, not a lossy
    // install).
    const restored = JwksKeyStore.restore(snapshot, URL, {
      now: () => NOW_SEC,
    });
    assert.deepEqual(
      restored.keyIds().sort(),
      store.keyIds().sort(),
      `${label}: restored snapshot must carry the same kids`,
    );
    for (const kid of store.keyIds()) {
      const a = store.resolve(kid)!;
      const b = restored.resolve(kid)!;
      const exportKey = (key: KeyObject): string | Buffer =>
        key.type === "secret"
          ? key.export()
          : key.export({ format: "pem", type: "spki" });
      assert.deepEqual(
        exportKey(b),
        exportKey(a),
        `${label}: restored key material for ${kid} must match`,
      );
    }
  } else {
    assert.ok(
      thrown instanceof Error,
      `${label}: rejection must throw an Error, got ${String(thrown)}`,
    );
    assert.equal(
      (thrown as Error).constructor,
      Error,
      `${label}: rejection must be a plain Error, not ${(thrown as Error).constructor.name}`,
    );
    assert.ok(
      (thrown as Error).message.startsWith("JwksKeyStore: "),
      `${label}: rejection message must start with "JwksKeyStore: ", got ${(thrown as Error).message}`,
    );
    if (before.snapshotJson !== null) {
      assert.equal(
        JSON.stringify(store.exportSnapshot()),
        before.snapshotJson,
        `${label}: rejected refresh must leave the previous snapshot byte-identical`,
      );
    } else {
      assert.equal(store.size, 0, `${label}: rejected refresh must install no keys`);
      assert.equal(
        store.lastRefreshedAt,
        null,
        `${label}: rejected refresh must not set a freshness timestamp`,
      );
    }
    assert.equal(
      store.lastRefreshedAt,
      before.refreshedAt,
      `${label}: rejected refresh must not move lastRefreshedAt`,
    );
    assert.equal(
      store.stats().refreshFailures,
      before.stats.refreshFailures + 1,
      `${label}: rejected refresh must count exactly one failure`,
    );
    assert.equal(
      store.stats().refreshes,
      before.stats.refreshes,
      `${label}: rejected refresh must not count a success`,
    );
  }
  return accepted ? true : false;
}

/** Run one corpus through a single primed store; returns the timings. */
async function runCorpus(
  label: string,
  responses: Array<Responder>,
): Promise<{ accepted: number; rejected: number; dts: number[] }> {
  const { store, setResponder } = primedStore(docTriple());
  await store.refresh();
  assert.equal(store.size, 3, `${label}: prime refresh must install 3 keys`);
  let accepted = 0;
  let rejected = 0;
  const dts: number[] = [];
  for (let i = 0; i < responses.length; i++) {
    const response = responses[i]!;
    setResponder(response);
    const before = captureBefore(store);
    const t0 = performance.now();
    const ok = await assertRefreshEitherOr(store, before, `${label} #${i}`);
    dts.push(performance.now() - t0);
    if (ok) accepted++;
    else rejected++;
  }
  return { accepted, rejected, dts };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test("JwksKeyStore refresh fuzz: golden documents refresh and round-trip", async () => {
  for (const build of GOLDEN_DOCS) {
    const doc = build();
    const store = new JwksKeyStore(URL, {
      fetchImpl: async () => jsonResponse(doc),
      now: () => NOW_SEC,
      ttlSec: 300,
    });
    await store.refresh();
    assert.equal(store.size, doc.keys.length);
    assert.equal(store.lastRefreshedAt, NOW_SEC);
    const snapshot = store.exportSnapshot();
    assert.ok(!JSON.stringify(snapshot).includes('"d":'));
    for (const keyEntry of snapshot.keys) {
      const resolved = store.resolve(keyEntry.kid);
      assert.notEqual(resolved, undefined);
      assert.ok(resolved!.type === "public" || resolved!.type === "secret");
    }
    const restored = JwksKeyStore.restore(snapshot, URL, {
      now: () => NOW_SEC,
    });
    assert.deepEqual(restored.keyIds().sort(), store.keyIds().sort());
  }
});

test("JwksKeyStore refresh fuzz: corpus A — 700 structured mutations of golden documents", async () => {
  const responses: Array<Responder> = [];
  for (let i = 0; i < 700; i++) {
    const doc = mutateDoc();
    responses.push(() => jsonResponse(doc));
  }
  const { accepted, rejected, dts } = await runCorpus("corpus A", responses);
  const { median, worst } = assertTimingGuard("corpus A", dts);
  // Both outcomes must occur: the corpus mixes benign skips with
  // hard shape failures. (Counts are logged, not asserted exactly —
  // they move with the seed and the golden keys.)
  assert.ok(accepted > 0, "corpus A: expected some accepted refreshes");
  assert.ok(rejected > 0, "corpus A: expected some rejected refreshes");
  assert.equal(accepted + rejected, 700);
  console.log(
    `corpus A: ${accepted} accepted / ${rejected} rejected, median ${median.toFixed(2)}ms, worst ${worst.toFixed(2)}ms`,
  );
});

test("JwksKeyStore refresh fuzz: corpus B — 200 documents injecting real private \"d\" material must all reject", async () => {
  const { store, setResponder } = primedStore(docTriple());
  await store.refresh();
  assert.equal(store.size, 3);
  const dts: number[] = [];
  let rejected = 0;
  for (let i = 0; i < 200; i++) {
    const doc = cloneDoc(pick([docTriple, docAll, docAnnotated])());
    const entries = entriesOf(doc);
    assert.ok(entries.length > 0, "corpus B: golden doc must carry an entry");
    // Inject "d" into one entry, or into every entry: every importer
    // refuses it — the five public importers as imported private
    // material, the symmetric importer as an unexpected member on an
    // oct key — so the whole document must fail.
    const targets = chance(0.5) ? [pick(entries)] : entries;
    for (const target of targets) {
      const family =
        target["kty"] === "OKP"
          ? "ed"
          : target["kty"] === "RSA"
            ? "rsa"
            : target["kty"] === "oct"
              ? "oct"
              : target["crv"] === "P-256"
                ? "p256"
                : target["crv"] === "P-384"
                  ? "p384"
                  : "p521";
      target["d"] =
        family === "oct" ? "AAAA" : chance(0.5) ? PRIVATE_D[family]! : "AAAA";
    }
    setResponder(() => jsonResponse(doc));
    const before = captureBefore(store);
    const t0 = performance.now();
    await assert.rejects(
      () => store.refresh(),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.equal(err.constructor, Error);
        assert.match(err.message, /private key material|unexpected "d" member/);
        return true;
      },
      `corpus B #${i}: "d"-injected document must be rejected`,
    );
    dts.push(performance.now() - t0);
    rejected++;
    assert.equal(
      JSON.stringify(store.exportSnapshot()),
      before.snapshotJson,
      `corpus B #${i}: rejected refresh must leave the previous snapshot byte-identical`,
    );
    assert.equal(store.lastRefreshedAt, before.refreshedAt);
    assert.equal(store.stats().refreshFailures, before.stats.refreshFailures + 1);
  }
  assert.equal(rejected, 200);
  const { median, worst } = assertTimingGuard("corpus B", dts);
  console.log(
    `corpus B: ${rejected} rejected / 0 accepted, median ${median.toFixed(2)}ms, worst ${worst.toFixed(2)}ms`,
  );
});

test("JwksKeyStore refresh fuzz: corpus C — 100 text-path bodies (truncated / non-JSON / throwing / oversized)", async () => {
  const responses: Array<Responder> = [];
  for (let i = 0; i < 60; i++) {
    const text = JSON.stringify(mutateDoc());
    const cut = int(text.length);
    responses.push(() => textResponse(text.slice(0, cut)));
  }
  for (const bad of [
    "not json",
    "",
    "{bad",
    "null",
    "[1,2]",
    '"str"',
    "123",
    '{"keys":}',
    '{"keys": [{"kid": "x"}',
    "   ",
  ]) {
    responses.push(() => textResponse(bad));
  }
  for (let i = 0; i < 10; i++) {
    responses.push(() => ({
      ok: true,
      status: 200,
      json: async () => {
        throw new Error("json() must not be called on the text() path");
      },
      text: async () => {
        throw new Error("boom: body unreadable");
      },
    }));
  }
  for (let i = 0; i < 10; i++) {
    // Oversized body: over the default 1 MiB cap, rejected before parsing.
    responses.push(() => textResponse("x".repeat(1_048_577)));
  }
  // Fill to exactly 100 with more truncated bodies.
  while (responses.length < 100) {
    const text = JSON.stringify(mutateDoc());
    responses.push(() => textResponse(text.slice(0, int(text.length))));
  }
  const { accepted, rejected, dts } = await runCorpus("corpus C", responses);
  const { median, worst } = assertTimingGuard("corpus C", dts);
  assert.ok(rejected > 0, "corpus C: expected rejected refreshes");
  assert.equal(accepted + rejected, 100);
  console.log(
    `corpus C: ${accepted} accepted / ${rejected} rejected, median ${median.toFixed(2)}ms, worst ${worst.toFixed(2)}ms`,
  );
});

test("JwksKeyStore refresh fuzz: corpus D — 150 hostile shapes and transport failures", async () => {
  const hostileDocs: unknown[] = [
    null,
    [],
    "str",
    42,
    true,
    { keys: "not-an-array" },
    { keys: null },
    { keys: {} },
    {},
    { keys: [null] },
    { keys: ["x"] },
    { keys: [42] },
    { keys: [[]] },
    { keys: [{}] },
    { keys: [{ kid: "x" }] },
    { keys: [{ kty: "OKP" }] },
    { keys: [{ kty: "oct", k: "AA", kid: "short" }] },
    { keys: [{ kty: "oct", kid: "no-k" }] },
    { keys: [{ kty: "EC", crv: "secp256k1", kid: "bad-curve" }] },
    { keys: [{ kty: "UNKNOWN", kid: "bad-kty" }] },
  ];
  const responses: Array<Responder> = hostileDocs.map(
    (doc) => () => jsonResponse(doc),
  );
  for (const status of [500, 404, 429, 503, 418]) {
    responses.push(() => jsonResponse({ keys: [] }, status));
  }
  responses.push(() => jsonResponse({ keys: [] }, 200, {}));
  // ok:false with a 200 status still throws an HTTP error.
  responses.push(() => ({
    ok: false,
    status: 200,
    json: async () => ({ keys: [] }),
  }));
  for (let i = 0; i < 10; i++) {
    responses.push(() => ({
      ok: true,
      status: 200,
      json: async () => {
        throw new Error("boom: body unreadable");
      },
    }));
  }
  for (let i = 0; i < 5; i++) {
    responses.push(() => ({
      ok: true,
      status: 200,
      json: async () => {
        throw "string failure";
      },
    }));
  }
  // A fetchImpl that throws (network down), Error or not.
  responses.push(async () => {
    throw new Error("network down");
  });
  responses.push(async () => {
    throw "string failure";
  });
  // A response without a json() method at all.
  responses.push(
    () => ({ ok: true, status: 200 }) as unknown as JwksFetchResponse,
  );
  responses.push(() => null as unknown as JwksFetchResponse);
  responses.push(() => "not-a-response" as unknown as JwksFetchResponse);
  // Fill the rest with more mutated documents.
  while (responses.length < 150) {
    const doc = mutateDoc();
    responses.push(() => jsonResponse(doc));
  }
  const { accepted, rejected, dts } = await runCorpus("corpus D", responses);
  const { median, worst } = assertTimingGuard("corpus D", dts);
  assert.ok(accepted > 0, "corpus D: expected some accepted refreshes");
  assert.ok(rejected > 0, "corpus D: expected some rejected refreshes");
  assert.equal(accepted + rejected, 150);
  console.log(
    `corpus D: ${accepted} accepted / ${rejected} rejected, median ${median.toFixed(2)}ms, worst ${worst.toFixed(2)}ms`,
  );
});

test("JwksKeyStore refresh fuzz: 304 / ETag and Cache-Control max-age behaviour", async () => {
  const doc = docTriple();
  const calls: { url: string; init: { headers?: Record<string, string> } | undefined }[] = [];
  let responder: () => JwksFetchResponse = () =>
    jsonResponse(doc, 200, { etag: '"v1"' });
  const fetchImpl: JwksFetchImpl = async (url, init) => {
    calls.push({ url, init });
    return responder();
  };
  let now = NOW_SEC;
  const store = new JwksKeyStore(URL, {
    fetchImpl,
    now: () => now,
    ttlSec: 300,
  });
  await store.refresh();
  assert.equal(store.size, 3);
  assert.equal(store.stats().refreshes, 1);
  assert.equal(calls[0]?.init, undefined);

  // A 304 keeps the snapshot, advances only the freshness timestamp,
  // and never calls json(): the body is not read.
  now = NOW_SEC + 100;
  responder = () => ({
    ok: false,
    status: 304,
    json: async () => {
      throw new Error("json() must not be called on a 304 response");
    },
  });
  await store.refresh();
  assert.deepEqual(calls[1]?.init, { headers: { "If-None-Match": '"v1"' } });
  assert.equal(store.size, 3);
  assert.deepEqual(store.keyIds().sort(), ["ed-key-1", "p256-key-1", "rsa-key-1"]);
  assert.equal(store.lastRefreshedAt, NOW_SEC + 100);
  assert.equal(store.stats().notModified, 1);
  assert.equal(store.stats().conditionalRefreshes, 1);
  assert.equal(store.stats().refreshes, 2);

  // A 200 without an ETag clears the remembered validator — but the
  // refresh that fetches it still sends the remembered one, since the
  // clear happens at the swap point. Only the NEXT refresh is
  // unconditional again.
  responder = () => jsonResponse(doc, 200, { etag: null });
  await store.refresh();
  assert.deepEqual(calls[2]?.init, { headers: { "If-None-Match": '"v1"' } });
  await store.refresh();
  assert.equal(calls[3]?.init, undefined);

  // max-age shortens the effective TTL, never lengthens it.
  const maxAge = async (header: string | null): Promise<number | null> => {
    const s = new JwksKeyStore(URL, {
      fetchImpl: async () => jsonResponse(doc, 200, { "cache-control": header }),
      now: () => NOW_SEC,
      ttlSec: 300,
    });
    await s.refresh();
    return s.effectiveTtlSec;
  };
  assert.equal(await maxAge("max-age=60"), 60);
  assert.equal(await maxAge("public, max-age=60"), 60);
  assert.equal(await maxAge("MAX-AGE=60"), 60);
  assert.equal(await maxAge("max-age=3600"), 300);
  assert.equal(await maxAge("max-age=abc"), 300);
  assert.equal(await maxAge(null), 300);

  // A 304 on a store that never refreshed advances freshness but
  // installs no keys.
  const fresh = new JwksKeyStore(URL, {
    fetchImpl: async () => ({
      ok: false,
      status: 304,
      json: async () => {
        throw new Error("json() must not be called on a 304 response");
      },
    }),
    now: () => NOW_SEC,
  });
  await fresh.refresh();
  assert.equal(fresh.size, 0);
  assert.equal(fresh.lastRefreshedAt, NOW_SEC);
});

test("JwksKeyStore refresh fuzz: benign variants accept, exp/nbf boundaries are exact", async () => {
  const { store, setResponder } = primedStore(docTriple());
  await store.refresh();
  assert.equal(store.size, 3);

  const accept = async (doc: unknown, label: string): Promise<void> => {
    setResponder(() => jsonResponse(doc));
    const before = captureBefore(store);
    await store.refresh();
    assert.equal(store.lastRefreshedAt, NOW_SEC, `${label}: must accept`);
    assert.equal(store.stats().refreshes, before.stats.refreshes + 1);
  };
  const reject = async (doc: unknown, label: string): Promise<void> => {
    setResponder(() => jsonResponse(doc));
    const before = captureBefore(store);
    await assert.rejects(() => store.refresh(), Error, `${label}: must reject`);
    assert.equal(
      JSON.stringify(store.exportSnapshot()),
      before.snapshotJson,
      `${label}: rejected refresh must leave the snapshot byte-identical`,
    );
  };

  // Kid-less entries are skipped, not fatal.
  await accept({ keys: [{ ...exportPublicKeyJwk(ed.publicKey) }] }, "kid-less entry");
  assert.equal(store.size, 0);
  // Non-signing entries are skipped, not fatal.
  await accept(
    {
      keys: [
        { ...exportPublicKeyJwk(ed.publicKey), kid: "ed-key-1", use: "enc" },
        { ...exportPublicKeyJwkP256(p256.publicKey), kid: "p256-key-1", key_ops: ["encrypt"] },
      ],
    },
    "non-signing entries",
  );
  assert.equal(store.size, 0);
  // Unknown members are tolerated (RFC 7517).
  await accept(
    {
      keys: [edEntry("ed-key-1")],
      "x-extra-top-level": { anything: true },
    },
    "unknown top-level member",
  );
  await accept(
    { keys: [{ ...edEntry("ed-key-1"), "x-extra-entry": 42 }] },
    "unknown entry member",
  );
  assert.equal(store.size, 1);
  // An oct entry carrying a "d" member is refused outright, like
  // every other family: the symmetric importer rejects it as an
  // unexpected member (an oct key carries its secret in "k" only),
  // so a stray "d" can never smuggle asymmetric private material
  // past the refresh.
  await reject(
    {
      keys: [
        {
          ...exportSymmetricKeyJwk(hmacSecret),
          kid: "hmac-key-1",
          d: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        },
      ],
    },
    "oct entry with d member",
  );
  // Empty keys array installs an empty snapshot.
  await accept({ keys: [] }, "empty keys array");
  assert.equal(store.size, 0);

  // Duplicate kid: the later entry wins, and stats() counts the repeat.
  const dupBefore = store.stats().duplicateKids;
  await accept(
    {
      keys: [
        edEntry("same-kid"),
        { ...exportPublicKeyJwkP256(p256.publicKey), kid: "same-kid" },
      ],
    },
    "duplicate kid",
  );
  assert.equal(store.size, 1);
  assert.equal(store.stats().duplicateKids, dupBefore + 1);
  assert.equal(
    store.resolve("same-kid")?.export({ format: "pem", type: "spki" }).toString(),
    p256.publicKey.export({ format: "pem", type: "spki" }).toString(),
  );

  // exp / nbf boundaries against the injected clock (NOW_SEC):
  // exp is exclusive (at exactly exp the key is expired), nbf is
  // inclusive (at exactly nbf the key is already valid).
  const withLifetime = (lifetime: Record<string, unknown>): JwksDoc => ({
    keys: [{ ...edEntry("ed-key-1"), ...lifetime }],
  });
  await accept(withLifetime({ exp: NOW_SEC + 1 }), "exp one second in the future");
  await reject(withLifetime({ exp: NOW_SEC }), "exp exactly now");
  await reject(withLifetime({ exp: NOW_SEC - 1 }), "exp in the past");
  await accept(withLifetime({ nbf: NOW_SEC }), "nbf exactly now");
  await accept(withLifetime({ nbf: NOW_SEC - 1 }), "nbf in the past");
  await reject(withLifetime({ nbf: NOW_SEC + 1 }), "nbf in the future");
  await reject(withLifetime({ exp: "1700000000" }), "exp as a string");
  await reject(withLifetime({ nbf: null }), "nbf as null");
});

test("JwksKeyStore refresh fuzz: degenerate RSA exponents are rejected, exponent 1 still imports", async () => {
  const { store, setResponder } = primedStore(docTriple());
  await store.refresh();
  assert.equal(store.size, 3);
  const snapshotJson = JSON.stringify(store.exportSnapshot());
  const rsaEntry = (e: string): JwksDoc => ({
    keys: [{ ...exportPublicKeyJwkRsa(rsa.publicKey), kid: "rsa-key-1", e }],
  });

  // "A" decodes to zero bytes, "AA" / "AAA" / "AAAA" to all-zero
  // bytes: node:crypto imports them but exports `"e": ""`, so a
  // snapshot carrying one could never be restored — reject up
  // front, with the previous snapshot untouched.
  for (const e of ["A", "AA", "AAA", "AAAA"]) {
    setResponder(() => jsonResponse(rsaEntry(e)));
    await assert.rejects(
      () => store.refresh(),
      /must decode to a non-zero public exponent/,
      `exponent ${JSON.stringify(e)} must be rejected`,
    );
    assert.equal(
      JSON.stringify(store.exportSnapshot()),
      snapshotJson,
      `exponent ${JSON.stringify(e)}: rejected refresh must leave the snapshot byte-identical`,
    );
  }
  // Exponent 1 ("AQ") re-exports as "AQ": the round-trip holds, so
  // it stays accepted — only the round-trip-breaking forms refuse.
  setResponder(() => jsonResponse(rsaEntry("AQ")));
  await store.refresh();
  assert.equal(store.size, 1);
  const restored = JwksKeyStore.restore(store.exportSnapshot(), URL, {
    now: () => NOW_SEC,
  });
  assert.deepEqual(restored.keyIds(), ["rsa-key-1"]);
});

test("JwksKeyStore refresh fuzz: a failed refresh preserves snapshot, freshness and counters, then recovery works", async () => {
  const doc = docTriple();
  let current: unknown = doc;
  const store = new JwksKeyStore(URL, {
    fetchImpl: async () => jsonResponse(current),
    now: () => NOW_SEC,
    ttlSec: 300,
  });
  await store.refresh();
  const snapshotJson = JSON.stringify(store.exportSnapshot());
  const refreshedAt = store.lastRefreshedAt;
  const stats = store.stats();

  current = { keys: [{ kty: "OKP", crv: "Ed25519", x: "!!!", kid: "bad" }] };
  await assert.rejects(() => store.refresh(), /invalid JWKS/);
  assert.equal(JSON.stringify(store.exportSnapshot()), snapshotJson);
  assert.equal(store.lastRefreshedAt, refreshedAt);
  assert.equal(store.stats().refreshFailures, stats.refreshFailures + 1);
  assert.equal(store.stats().refreshes, stats.refreshes);
  assert.equal(store.size, 3);

  current = doc;
  await store.refresh();
  assert.equal(JSON.stringify(store.exportSnapshot()), snapshotJson);
  assert.equal(store.stats().refreshes, stats.refreshes + 1);
});

test("JwksKeyStore refresh fuzz: Content-Length over the body cap is rejected without reading the body", async () => {
  let textCalls = 0;
  let jsonCalls = 0;
  const store = new JwksKeyStore(URL, {
    fetchImpl: async () =>
      ({
        ok: true,
        status: 200,
        json: async () => {
          jsonCalls++;
          return docTriple();
        },
        text: async () => {
          textCalls++;
          return JSON.stringify(docTriple());
        },
        headers: {
          get: (name: string) =>
            name.toLowerCase() === "content-length" ? "2097152" : null,
        },
      }) as JwksFetchResponse,
    now: () => NOW_SEC,
  });
  await assert.rejects(
    () => store.refresh(),
    /exceeds the 1048576 byte body limit \(Content-Length: 2097152 bytes\)/,
  );
  assert.equal(textCalls, 0, "over-limit body must not be read at all");
  assert.equal(jsonCalls, 0, "over-limit body must not be parsed at all");
  assert.equal(store.size, 0);
  assert.equal(store.lastRefreshedAt, null);
});
