import test from "node:test";
import assert from "node:assert/strict";
import { Readable } from "node:stream";
import {
  contentDigest,
  contentDigestStream,
  digest,
  digestStream,
} from "../src/index.js";

/** Yield `buf` in slices of `size` bytes, one slice per pull. */
async function* chunked(
  buf: Buffer,
  size: number,
): AsyncGenerator<Uint8Array> {
  for (let i = 0; i < buf.length; i += size) {
    yield buf.subarray(i, Math.min(i + size, buf.length));
  }
}

const BODY = Buffer.from(
  "settlement receipt #4091: creator 10098.50, platform 531.50, ref tx-8841",
  "utf8",
);

test("contentDigestStream sha-512 matches contentDigest over the same bytes", async () => {
  const streamed = await contentDigestStream(chunked(BODY, 7));
  assert.equal(streamed, contentDigest(BODY));
  assert.match(streamed, /^sha-512=:.*:$/);
});

test("contentDigestStream sha-256 matches contentDigest over the same bytes", async () => {
  const streamed = await contentDigestStream(chunked(BODY, 13), "sha-256");
  assert.equal(streamed, contentDigest(BODY, "sha-256"));
  assert.match(streamed, /^sha-256=:.*:$/);
});

test("contentDigestStream defaults to sha-512", async () => {
  assert.equal(
    await contentDigestStream(chunked(BODY, 5)),
    contentDigest(BODY, "sha-512"),
  );
});

test("contentDigestStream empty stream hashes like an empty body", async () => {
  async function* empty(): AsyncGenerator<Uint8Array> {
    // yields nothing
  }
  assert.equal(await contentDigestStream(empty()), contentDigest(""));
  assert.equal(
    await contentDigestStream(empty(), "sha-256"),
    contentDigest("", "sha-256"),
  );
});

test("contentDigestStream single chunk equals contentDigest", async () => {
  async function* one(): AsyncGenerator<Uint8Array> {
    yield BODY;
  }
  assert.equal(await contentDigestStream(one()), contentDigest(BODY));
});

test("contentDigestStream one-byte chunks (arbitrary boundary) equal contentDigest", async () => {
  const streamed = await contentDigestStream(chunked(BODY, 1));
  assert.equal(streamed, contentDigest(BODY));
  const streamed256 = await contentDigestStream(chunked(BODY, 1), "sha-256");
  assert.equal(streamed256, contentDigest(BODY, "sha-256"));
});

test("contentDigestStream hashes a >1MB body chunk by chunk, never whole", async () => {
  const CHUNK = 64 * 1024;
  const COUNT = 32; // 2 MiB total
  const whole = Buffer.alloc(CHUNK * COUNT);
  for (let i = 0; i < COUNT; i++) {
    whole.fill(i % 251, i * CHUNK, (i + 1) * CHUNK);
  }
  let yielded = 0;
  async function* counting(): AsyncGenerator<Uint8Array> {
    for (let i = 0; i < COUNT; i++) {
      yielded++;
      yield whole.subarray(i * CHUNK, (i + 1) * CHUNK);
    }
  }
  const streamed = await contentDigestStream(counting());
  assert.equal(yielded, COUNT, "body must be pulled in exactly 32 chunks");
  assert.equal(streamed, contentDigest(whole));
});

test("contentDigestStream accepts a Node Readable (Buffer chunks)", async () => {
  const readable = Readable.from(chunked(BODY, 11));
  assert.equal(await contentDigestStream(readable), contentDigest(BODY));
});

test("contentDigestStream hashes only the viewed slice of a subarray chunk", async () => {
  const backing = Buffer.alloc(100);
  const slice = Buffer.from("abcdefghij", "utf8");
  slice.copy(backing, 10);
  async function* one(): AsyncGenerator<Uint8Array> {
    yield backing.subarray(10, 20);
  }
  assert.equal(await contentDigestStream(one()), contentDigest(slice));
});

test("digestStream matches digest() for both algorithms", async () => {
  assert.equal(
    await digestStream(chunked(BODY, 9), "sha-256"),
    digest(BODY, "sha-256"),
  );
  assert.equal(
    await digestStream(chunked(BODY, 9), "sha-512"),
    digest(BODY, "sha-512"),
  );
});

test("digestStream empty stream hashes like an empty body", async () => {
  async function* empty(): AsyncGenerator<Uint8Array> {
    // yields nothing
  }
  assert.equal(await digestStream(empty(), "sha-256"), digest("", "sha-256"));
});

test("contentDigestStream rejects an unsupported alg", async () => {
  await assert.rejects(
    contentDigestStream(chunked(BODY, 4), "md5" as "sha-512"),
    /contentDigestStream: "alg" must be "sha-512" or "sha-256", got "md5"/,
  );
  await assert.rejects(
    contentDigestStream(chunked(BODY, 4), null as unknown as "sha-512"),
    /contentDigestStream: "alg" must be "sha-512" or "sha-256", got null/,
  );
  // Explicit `undefined` takes the documented sha-512 default, not an error.
  assert.equal(
    await contentDigestStream(chunked(BODY, 4), undefined),
    contentDigest(BODY, "sha-512"),
  );
});

test("digestStream rejects an unsupported alg", async () => {
  await assert.rejects(
    digestStream(chunked(BODY, 4), "md5" as "sha-256"),
    /digestStream: "alg" must be "sha-256" or "sha-512", got "md5"/,
  );
  await assert.rejects(
    digestStream(chunked(BODY, 4), undefined as unknown as "sha-256"),
    /digestStream: "alg" must be "sha-256" or "sha-512", got undefined/,
  );
});

test("contentDigestStream rejects a non-async-iterable stream", async () => {
  await assert.rejects(
    contentDigestStream(null as unknown as AsyncIterable<Uint8Array>),
    /contentDigestStream: "stream" must be an AsyncIterable<Uint8Array>, got null/,
  );
  await assert.rejects(
    contentDigestStream({} as unknown as AsyncIterable<Uint8Array>),
    /contentDigestStream: "stream" must be an AsyncIterable<Uint8Array>, got object/,
  );
  // A sync iterable (array, string) is not an async iterable.
  await assert.rejects(
    contentDigestStream([BODY] as unknown as AsyncIterable<Uint8Array>),
    /contentDigestStream: "stream" must be an AsyncIterable<Uint8Array>, got object/,
  );
  await assert.rejects(
    contentDigestStream("abc" as unknown as AsyncIterable<Uint8Array>),
    /contentDigestStream: "stream" must be an AsyncIterable<Uint8Array>, got string/,
  );
});

test("digestStream rejects a non-async-iterable stream", async () => {
  await assert.rejects(
    digestStream(42 as unknown as AsyncIterable<Uint8Array>, "sha-256"),
    /digestStream: "stream" must be an AsyncIterable<Uint8Array>, got number/,
  );
});

test("contentDigestStream propagates a mid-stream error unchanged", async () => {
  const upstream = new Error("upstream broke");
  async function* failing(): AsyncGenerator<Uint8Array> {
    yield BODY.subarray(0, 4);
    yield BODY.subarray(4, 8);
    throw upstream;
  }
  await assert.rejects(contentDigestStream(failing()), (err: unknown) => {
    assert.equal(err, upstream);
    return true;
  });
});

test("contentDigestStream rejects a non-Uint8Array chunk", async () => {
  async function* badChunks(): AsyncGenerator<Uint8Array> {
    yield "not bytes" as unknown as Uint8Array;
  }
  await assert.rejects(
    contentDigestStream(badChunks()),
    /contentDigestStream: stream chunks must be a Uint8Array, got string/,
  );
});
