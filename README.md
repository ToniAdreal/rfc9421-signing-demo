# rfc9421-signing-demo

Sign and verify HTTP messages per [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html)
(HTTP Message Signatures), with [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html)
`Content-Digest` body binding. TypeScript, zero runtime dependencies (only `node:crypto`).

Built as a working building block of the **Tokenta API-verification research**
(baseline B1: signature verification cost/latency). It is a demo, not a
certified implementation — see [Limitations](#limitations).

## Install

Requires Node.js ≥ 20.

```bash
npm install
npm run build
npm test   # 3721 tests, all local, no external network (JWKS tests use a loopback-only server)
```

Or run the bundled demo — one command generates a fresh ed25519 key
pair, signs a fixed payment request (with `Content-Digest` and a
`nonce`), prints the `Signature-Input` / `Signature` headers, and
verifies it. It then prints the signature-base segment: the
RFC 9421 §2.5 signature base of the main signature — the exact
string that was signed — rebuilt with `buildSignatureBase` over
its covered components, followed by a line mapping each base line
to its covered component. It then tampers the body by one byte and
shows the verifier rejecting it with `BODY_DIGEST_MISMATCH`. The demo then
continues with the multi-party flow: a payment gateway appends a
second signature with `addSignature` (hmac-sha256, label `gateway`),
the merged headers are printed, `listSignatureLabels` enumerates
the two labels in wire order (`sig1`, `gateway`), `verifyAllLabels`
verifies both
labels, and tampering `content-type` — covered only by the gateway
signature — fails only the gateway label. The demo then shows
required co-signatures: `verifyAllLabels` with `requiredLabels`
`["sig1", "gateway"]` verifies both labels, and after the gateway
label is stripped from the dual-signed request the merchant label
still verifies while the gateway label is reported as a synthetic
`MISSING_REQUIRED_LABEL` failure. The demo then shows throwing
multi-label verification: `verifyAllLabelsOrThrow` returns the
per-label results on the dual-signed request, throws the first
label's `VerifyError` (`BODY_DIGEST_MISMATCH` on `sig1`) when the
body is tampered by one byte, and a `verifyAllLabels` contrast
pass shows both labels failing that code — the body-digest check
runs for every label whenever a `content-digest` header is
present, covered or not. The demo then shows per-label header
length limits: `maxSignatureInputLengthByLabel: { sig1: 50 }`
rejects only `sig1` with `SIGNATURE_INPUT_TOO_LARGE` (the shared
245-byte `Signature-Input` header is over its own 50-byte limit)
while the gateway label still verifies, `maxSignatureLengthByLabel:
{ gateway: 100 }` rejects only the gateway label with
`SIGNATURE_TOO_LARGE` (the shared 151-byte `Signature` header is
over its own 100-byte limit) while the merchant label still
verifies, and limits exactly equal to the shared header lengths
(245 and 151) let both labels verify. The demo then runs the
replay segment: the same signed request is verified twice against an
opt-in `ReplayCache` — the first presentation passes, the second is
rejected with `NONCE_REPLAY` — and a request carrying a different
nonce still verifies. The demo then re-signs the same request with
`contentDigestAlg: "sha-256"` for a peer that only accepts sha-256
digests, prints the sha-512 and sha-256 `Content-Digest` headers
side by side, verifies the sha-256 line, and shows the same
one-byte body tamper rejected with `BODY_DIGEST_MISMATCH`. The demo
then runs the inbound segment: a mock Node `IncomingMessage`-shaped
object (mixed-case headers, a multi-value header, a host with a
port) is normalized with `fromNodeRequest` and verifies, while
rebuilding it with the wrong scheme is rejected with
`SIGNATURE_MISMATCH` because the inbound signature covers `@scheme`.
The demo then runs a JWKS publishing segment: the signer generates
an ed25519 pair and a P-256 pair, publishes both public keys with
`buildJwksDocument` at `/.well-known/jwks.json` on a loopback
server, and a `JwksKeyStore` fetches the document once and resolves
both kids — one request signed with each private key verifies
through the store's resolver. The demo then runs the JWKS segment: a
`JwksKeyStore` is restored offline from a v1 snapshot of the demo
public key, the demo request verifies through its key resolver, and
a request signed under an unknown `keyid` is rejected with
`KEY_RESOLUTION_FAILED`. The demo then runs a JWKS body-limit
segment: a `JwksKeyStore` capped at 128 bytes refreshes a healthy
one-key document, rejects an oversized two-key document (228 bytes)
before parsing it, rejects a response whose `Content-Length` claims
999999 bytes without reading the body, and the previous snapshot
still resolves the scripted key and still verifies a request signed
with it. The demo closes with the thumbprint
segment: the demo public key is exported as a JWK, its RFC 7638
`jwkThumbprint` is printed, and a request signed with that
thumbprint as its `keyid` verifies with `expectedKeyId` pinned to
the same thumbprint. The demo closes with a structured-field
canonicalization segment: three fixed field values (a Dictionary
with a Decimal member, an Integer Item with leading zeros, a
Dictionary Byte Sequence member) are run through
`canonicalizeStructuredFieldValue` and printed as raw -> canonical
pairs — the canonical form is what a verifier actually compares
for a `;sf` covered component. The demo closes with an
explicit-type canonicalization segment: two fixed field values are
each canonicalized once per pinned type with
`canonicalizeStructuredFieldValueAs` — `"a=1, b=2"` is a Dictionary
but fails closed as a List and as an Item, while `"007"` is not a
Dictionary but canonicalizes to `7` as a List and as an Item — and
each is cross-checked against the trial-order
`canonicalizeStructuredFieldValue` result, with an empty value
shown refused for every pinned type. The demo closes with a
dictionary-member extraction segment: one fixed multi-member
Dictionary value is run through `serializeDictionaryMemberValue`
once per fixed key (an Integer member, a member with parameters, a
Decimal member, a Byte Sequence member, an Inner List member and
a bare key) and printed as key -> serialized-value pairs — the
member value without its Dictionary key, which is what a `;key`
covered component contributes — and a missing key is shown
rejected with its `not present` error. The demo closes with a
structured-field registry segment: the same Dictionary field is
judged three ways against the caller-supplied
`structuredFieldTypes` registry — unregistered the `;key`
component round-trips, registered as a List the sign side throws
and the verify side converges on
`SIGNATURE_BASE_BUILD_FAILED`, and registered as a Dictionary it
behaves exactly as before — showing that `;sf` and `;key` agree
on a field's type instead of silently parsing a List-registered
field as a Dictionary. The demo closes with a
signature-params serialization segment: five fixed (covered
components, parameters) cases — an empty component list, the
shared four components with created + keyid + alg, the same four
with all six parameters set, four parameterized component ids,
and a nonce whose quote and backslash must serialize escaped —
are run through `serializeSignatureParams` and printed as
name -> serialized pairs, showing how the inner list and the
parameters in fixed order (created, expires, keyid, alg, nonce,
tag) assemble into the `@signature-params` line a verifier
rebuilds byte-for-byte. The demo closes with a PEM key round-trip
segment: the main ed25519 key pair is exported with
`exportPublicKeyPem` / `exportPrivateKeyPem` (only the first line
of each PEM — its type header — is printed), imported back with
`importPublicKey` / `importPrivateKey`, and the imported keys
complete a fresh sign -> verify round-trip, showing the PEM
export -> import -> verify path a gateway or ops tool performs
when keys are distributed as PEM files rather than JWKs. The demo
closes with a throwing-verification segment: the main signed
request is verified with `verifyRequestOrThrow`, which returns
the verified identity (label, keyid, alg, nonce) instead of a
result object, and the same request with the body tampered by
one byte throws a `VerifyError` whose stable code
(`BODY_DIGEST_MISMATCH`, asserted against the `isVerifyError`
guard outside the printed lines) is printed. The demo closes
with a nonce-generation segment: `generateNonce()` (default
16 bytes) and `generateNonce(32)` draw fresh replay-protection
nonces from the CSPRNG, both are printed with their shapes
(22 / 43 base64url characters, decoding to 16 / 32 bytes), and
the short one signs a fresh request whose verification parses
exactly that nonce back out — outside the printed lines the
demo asserts both shapes, that the two draws differ, and the
sign -> verify nonce round-trip. The demo closes with a JWK
public-key import segment: the main ed25519 public key is
exported with `exportPublicKeyJwk`, carried through a JSON
stringify/parse round-trip as it would cross the wire, and read
back with `importPublicKeyJwk`, and the main signed request
verifies with the imported key — the inbound half of JWK key
distribution (the PEM segment covers the same round-trip for
PEM files). A detached copy whose `x` coordinate has its first
character flipped imports as a different well-formed key, and
verification against it is printed rejected with
`SIGNATURE_MISMATCH`; only the exported JWK's shape
(`kty`/`crv`/43-character `x` length) is printed, never the key
bytes. The demo closes with a key-resolver memoization
segment: a counting resolver over a fixed two-key store is
wrapped with `memoizeKeyResolver` (TTL at the 300-second
default, injected clock pinned to the demo's fixed verify
instant) and passed as `keyResolver` — the main request
verifies twice under the same keyid while the underlying
resolver is called only once, then a request signed under a
second keyid verifies and the printed count advances to two.
The demo closes with an HMAC secret-length guard segment:
fixed secrets (only their byte lengths matter) are run
through `assertHmacSecretLength` — a 32-byte secret passes
for `hmac-sha256` and a 64-byte secret passes for
`hmac-sha512`, while a secret one byte below each floor
(31 / 63 bytes) is printed rejected with the guard's exact
message, asserted outside the printed lines against
hand-pinned expectations; only algorithm names and byte
lengths are printed, never key bytes. The demo closes with an
RSA modulus-length guard segment: fixed-shape keys are run
through `assertRsaModulusLength` under a fixed caller context
— an RSA public key exactly at the 2048-bit floor passes,
while a 1024-bit RSA public key and the main line's ed25519
public key (not an RSA key at all) are printed rejected with
the guard's exact messages, asserted outside the printed
lines against hand-pinned expectations; only key types and
modulus lengths are printed, never key bytes. The demo closes
with an ECDSA P-256 signing segment: the same fixed payment
request is signed under `ecdsa-p256-sha256` with a P-256 key
pair from `generateP256KeyPair`, its `Signature-Input` is
printed (algorithm and keyid, never key bytes), verification
is printed passing with its label / keyid / alg / nonce
identity — asserted outside the printed lines against
hand-pinned expectations — and the same request with its
body tampered by one byte is printed rejected with
`BODY_DIGEST_MISMATCH`. The demo closes with a
Content-Digest algorithm guard segment: fixed values are
run through `assertContentDigestAlg` — the two emittable
algorithms (`sha-512`, `sha-256`) pass, while a fixed
rejected corpus (unknown algorithms `sha-1` / `md5`, the
empty string, wrong-case spellings, a trailing-space
spelling, and the non-string values `undefined` / `null`)
is printed rejected with the guard's exact messages,
asserted outside the printed lines against hand-pinned
expectations; each rejected value is printed only as a
fixed printable label. The demo closes with a ReplayCache
snapshot persistence segment: a request signed with a
fixed nonce verifies against a `ReplayCache` on the
demo's fixed clock, the cache is exported with
`exportSnapshot()` (the printed line carries the entry
count, the fixed nonce and its first-seen instant), a
new cache is rebuilt with `ReplayCache.restore()`, and
the same request verified against the restored cache is
printed rejected with `NONCE_REPLAY` — the restart does
not reopen the replay window — while a fresh-nonce
request verifies against the restored cache and is
recorded only there; outside the printed lines the demo
asserts the restored rejection code and the exported
snapshot against hand-pinned expectations and that the
original cache still holds only the exported entry. The
demo then shows a ReplayCache release segment: a fresh
cache records one pinned nonce, `has()` reports it
tracked, `release()` forgets exactly that nonce, `has()`
reports it gone, and the same nonce checks in as
first-seen again with the counters untouched by the
release itself; releasing a never-seen nonce returns
`false` with the stats unchanged, and an illegal nonce is
printed rejected with a configuration error. The
demo then shows the per-label signed form of the same
snapshot: `exportSignedSnapshotsByLabel` wraps the
merchant and gateway caches in one HMAC envelope each,
the pair crosses a JSON round-trip and
`ReplayCache.restoreSignedSnapshotsByLabel` restores both
at once (pinned to the two labels with `expectedLabels`),
each label's nonce still replays after the restart while
the merchant nonce is fresh under the gateway cache, and
a rewritten gateway envelope rejects the whole batch with
a MAC mismatch while the good restore stays usable. The
demo also runs a dual-signed response segment: a real
loopback gateway signs the same settlement response with
merchant and gateway labels, the client adapts it with
`fromNodeResponse` and verifies both labels with
`verifyAllLabels` (each against its own key), and
tampering the gateway label's signature bytes fails only
that label. The demo then runs a response auto-nonce
segment: the same loopback settlement response, but the
merchant signs with an explicit nonce and the gateway and
auditor labels are appended with `addResponseSignature`
and `autoNonce: true` — each append mints its own fresh
UUID v4 nonce, so all three labels verify with
`verifyAllResponseLabels` and no two co-signers share a
replay-protection value. The demo then runs an
`addResponseSignature`
segment: the same loopback settlement response, but the
second label is appended with the response entry points —
the merchant signs with `signResponse` (ed25519) and the
gateway appends its hmac-sha256 label with
`addResponseSignature` — so the response-side twin of the
request-side `signRequest` / `addSignature` pair is shown
end to end, again with per-label tamper isolation. The demo
then verifies the same dual-signed response in one call
with `verifyAllResponseLabels`, the response-side twin of
`verifyAllLabels` — no request-shape adaptation first — and
shows that tampering one body byte (the settlement amount
`10000` -> `10001`) fails both labels with
`BODY_DIGEST_MISMATCH`, because the digest check runs for
every label whenever a `content-digest` header is present. The
same response is then verified with `requiredLabels:
["merchant", "gateway"]`, and stripping the gateway label from
both signature headers still verifies the merchant label while
the gateway label comes back as a synthetic
`MISSING_REQUIRED_LABEL` failure — a downgrade that drops a
co-signature is a fail-closed policy failure, not a silent
absence. The demo then verifies the same dual-signed response
with the throwing response entry points: `verifyResponseOrThrow`
returns the verified merchant identity directly instead of a
result object, and flipping `@status` (`200` -> `500`) makes
`verifyAllResponseLabelsOrThrow` throw the first failing label's
`VerifyError` (`merchant`, `SIGNATURE_MISMATCH`) with the full
per-label array attached as `verifyResults` — both labels fail,
because both signatures cover `@status` — so a bad gateway
signature never hides the merchant verdict.
The demo then runs a fetch-adapter segment: the same loopback
settlement response, now signed with `signResponse` and
fetched with the global `fetch()`, read with `arrayBuffer()`,
adapted with `fromFetchResponse` and verified with
`verifyResponse` — the shape a webhook receiver sees when the
callback arrives as a fetch `Response` — and tampering one
body byte (the settlement amount `10000` -> `10001`) through
the same adapted path is rejected with
`BODY_DIGEST_MISMATCH`. The demo then runs a fetch-request
segment: the same signed payment request, now carried as a standard
fetch `Request` to a loopback server, adapted with
`fromFetchRequest` and verified with `verifyRequest` — the shape a
WinterCG/edge handler sees when the callback arrives as a fetch
`Request` — and tampering one body byte (the payment amount `100`
-> `101`) through the same adapted path is rejected with
`BODY_DIGEST_MISMATCH`. A scheme-guard segment follows it:
`fromFetchRequest` refuses an `ftp://` absolute URL with the pinned
configuration error before any signature is built, while the same
path over `https://` adapts, signs and verifies — the adapter-level
guard behind the `@scheme` coverage the signature segments show.
The demo then runs a verified-fetch
segment: the same loopback settlement response, but the client
makes a single `verifiedFetch` call per round-trip — a GET with
no body and a POST with a JSON settlement instruction — that
signs the request, fetches it, and verifies the signed
response, so no step can be skipped; each response verifies
under the pinned gateway keyid with its own nonce. A multi-label
verified-fetch segment follows: the same settlement response
dual-signed (merchant ed25519 + gateway hmac) and verified in
one `verifiedFetch` call with `verify.verifyAllLabels` — the
aggregate result carries an empty label and the per-label
results ride on `verifyResults`, so a stripped co-signature
fails `requiredLabels` instead of passing silently. A
verified-fetch redirect-policy segment follows: the default
`redirect: "error"` refuses a 302 before the signed request
reaches the target (target hit 0 times), `"follow"` follows a
same-origin 302 and verifies the landing response with
`finalUrl` naming the settlement endpoint, a cross-origin
landing is refused before verification unless the caller opts
in with `allowCrossOriginRedirect`, and `"manual"` hands the
unsigned 302 back, which fails verification with
`MISSING_SIGNATURE_INPUT` while the target stays unfetched. A
verified-fetch timeout segment follows: the same signed
settlement response under a `timeoutMs` — a hung peer cut off
by a 50ms deadline (the abort reaches the injected fetch
through the merged signal), the same response verified inside
a 5000ms deadline, and three illegal deadlines (0, -1, 1.5)
rejected as configuration errors before any fetch is attempted.
A verified-fetch binary-body segment follows: the same
settlement receipt as raw bytes — a 24-byte signed binary body
fetched with `responseBody: "bytes"` comes back byte-identical
and verified, the same bytes in the default text mode cannot
re-encode to the signed bytes, and a one-byte flip is rejected
with `BODY_DIGEST_MISMATCH` before the body is returned. A
verified-fetch max-body segment follows: the same settlement
response shape under a 64-byte `maxBodyBytes` cap — a 44-byte
healthy body verifies, a 64-byte body exactly at the cap still
verifies, and an 86-byte oversized body is rejected with the
pinned cap message before any verification runs, while the
responder verifies the signed request, the key resolver is
never consulted for the oversized response, and the stream
reader is cancelled at the cap. The demo
closes with an HMAC `oct` JWK key distribution segment: a
fixed 32-byte HMAC secret is exported as an `oct` JWK
(`exportSymmetricKeyJwk`, HS256 + kid), read back through a
JSON wire round-trip with `importSymmetricKeyJwk`, and the
imported key completes an hmac-sha256 sign -> verify
round-trip under the exported kid — the symmetric half of JWK
key distribution, for gateway key rotation over JWKS. A
31-byte secret is shown rejected at export and a 16-byte `k`
JWK at import, both by the per-alg floor the sign/verify
paths enforce; only the JWK's shape is printed, never the
secret bytes. The demo then closes with an HMAC secret
generation and rotation segment: `generateHmacSecret()` mints a
fresh hmac-sha256 secret (32 bytes) and
`generateHmacSecret("hmac-sha512")` a 64-byte one, each carried
through a sign -> verify round-trip — the key-management closed
loop the demo's fixed gateway secret skips — then rotation mints
a second secret that signs and verifies while the superseded
secret fails the same signature with `SIGNATURE_MISMATCH`, and
an explicit 16-byte generation is shown rejected with the same
`assertHmacSecretLength` wording the sign/verify side uses for
a weak key; only the secrets' lengths and algorithms are printed,
never the secret bytes. A key-introspection segment follows it:
`describeKey` names each of the demo's three signing keys by shape —
the main ed25519 key, the P-256 key and the generated HMAC secret —
`inferAlgFromKeyShape` maps each shape to its algorithm, and a
mismatched pairing (the HMAC secret checked against `ed25519`) is
shown refused by `algMatchesKeyShape`, so a caller checks the pairing
before signing instead of learning it from a crypto failure; only
shapes are printed, never key bytes. The demo then closes with a private-key JWK
import segment: a fixed ed25519 private JWK is read back
through a JSON wire round-trip with `importPrivateKeyJwk` and
completes an ed25519 sign -> verify round-trip — the asymmetric
half of JWK key distribution, for KMS-exported signing keys —
and a copy with its `d` member stripped is shown rejected at
import; only the JWK's shape is printed, never the `d` or `x`
bytes. The demo then closes with a private-key JWK export
round-trip segment: a fresh `generateEd25519KeyPair()` is
exported with `exportPrivateKeyJwk`, carried through a JSON wire
round-trip and read back with `importPrivateKeyJwk`, and the
re-imported key completes an ed25519 sign -> verify round-trip —
the generate -> export -> wire -> import -> sign loop a KMS
backup/restore closes without a PEM detour — and a public key
passed to the private exporter is shown rejected with the pinned
caller-configuration error; only the JWK's shape is printed,
never the `d` or `x` bytes. The demo then closes with a per-curve
private-key JWK export segment: one fresh key pair per curve —
P-256, P-384, P-521 and RSA — is exported with its per-curve
exporter (`exportPrivateKeyJwkP256` / `exportPrivateKeyJwkP384` /
`exportPrivateKeyJwkP521` / `exportPrivateKeyJwkRsa`), carried
through a JSON wire round-trip and read back with the shared
`importPrivateKeyJwk` (there are no per-curve importers — the one
importer dispatches on `kty`/`crv`), and the re-export is shown
byte-identical member for member; only each JWK's shape is
printed (kty/crv for the EC curves, kty plus the `n` length for
RSA), never the key material. The demo then closes with a JWKS fetch timeout
segment: a `JwksKeyStore` with `fetchTimeoutMs: 500` refreshes once against a
loopback endpoint that answers, then hangs on the next refresh — the refresh
fails with the pinned timeout message while the seeded snapshot, its
`lastRefreshedAt` and a verification through it are unchanged — and a second
store with `fetchTimeoutMs: 5000` refreshes against the same server's
always-answering path as the control, showing a fetch that finishes inside
the deadline is unaffected. The demo closes with a verified-handler segment: a real
loopback server runs `createVerifiedHandler`, and three POSTs hit
it — a `signRequest`-signed request reaches the business handler
(200), a request with one base64 character of its signature
flipped is answered 401 with `SIGNATURE_MISMATCH`, and an
unsigned request is answered 401 with `MISSING_SIGNATURE_INPUT`
— both 401s before the business handler ever runs; only the
statuses and failure codes are printed, never the signature bytes
or the port. The demo then runs a verified-fetch-handler segment:
`createVerifiedFetchHandler` is the fetch twin of
`createVerifiedHandler` — the same verify-before-handler loop over
a standard `Request`/`Response` pair, with no server and no
network; a signed request reaches the business handler (200) and
the response comes back signed under `signResponses`, a request
with one base64 character of its signature flipped is answered 401
with `SIGNATURE_MISMATCH` before the business handler runs, and
an unsigned request whose body exceeds `maxBodyBytes` is answered
413 with `BODY_TOO_LARGE` before any verification runs; only the
statuses and failure codes are printed, never the signature bytes.
The demo closes with a signing-side guard rejection
segment: the same fixed payment request is signed three ways that
must all be refused — with `alg: "none"` (the classic downgrade
value), with a 257-character tag (one past the 256-character cap),
and with 65 covered components (one past the 64-component cap) —
and each refusal is printed with the guard's exact message,
asserted outside the printed lines against hand-pinned
expectations, while the input request's headers are shown
unchanged; the same request signed the legal way, with ed25519,
is printed verifying, so the segment shows the guards refuse the
parameters, not the request. The demo closes with a per-label
structured-field types segment: the same `x-quota` field is
judged under `verifyAllLabels`' `structuredFieldTypesByLabel`
map — a lone token `a` verifies under both labels when the
merchant (`sig1`) registry reads it as a Dictionary and the
gateway registry reads it as an Item, while a Dictionary-shaped
`a=1` signed with no registry verifies under the same split map
for the merchant label only and fails the gateway label closed
with `SIGNATURE_BASE_BUILD_FAILED` — showing that a field's type
is a per-label agreement, and a mis-registered label is rejected
alone without dragging the other label down. The demo then shows a
JWKS auto-refresh segment: `JwksKeyStore.startAutoRefresh(60_000)`
drives `refreshIfStale()` on a recording fake timer (no real system
timer is ever created) — the timer is created at 60_000 ms and
`unref()`d once, a second start while it runs is rejected with the
pinned error, one manual tick refreshes the stale snapshot from a
real loopback endpoint, a tick after `stop()` fetches nothing even
once the injected clock has advanced past the TTL, and a restart
followed by `clear()` stops the second timer, resets the stats
counters, and leaves the restart's `stop()` a safe no-op. The demo
then shows a JWKS single-flight refresh segment: eight concurrent
`refresh()` calls share one in-flight fetch through a counting fake
fetch (fetch count 1, `stats().refreshes` 1, `lastRefreshedAt` the
pinned instant, the scripted key resolves), and a serial `refresh()`
afterwards fetches again (fetch count 2) — only overlapping calls
merge, a settled refresh is never cached. The demo closes with an
asynchronous keyResolver segment: `verifyRequestAsync` awaits a
counting async resolver (each call awaits one zero-delay tick
first, so the async hop is real) through a keyid rotation — the
old keyid resolves and verifies before the rotation, the new
keyid resolves and verifies after it, the retired old keyid is
refused with `KEY_RESOLUTION_FAILED`, a never-served keyid is
refused with the same code, and a throwing async resolver is
contained to `VERIFICATION_ERROR` without copying its own error
into the verdict; only keyids, call counts and outcomes are
printed, never key bytes. An async throwing-verification segment
follows it: `verifyRequestOrThrowAsync` returns the verified
identity for a signed request and
`verifyAllResponseLabelsOrThrowAsync` returns the per-label
results for a signed settlement response, while the same response
with `@status` flipped 200 -> 500 throws a `VerifyError` with
`SIGNATURE_MISMATCH` — the async throwing twins a
settlement-webhook receiver calls when its keys live behind a
remote keystore. A response-side twin follows it:
the same rotation shape over `verifyResponseAsync` — a signed
settlement response verifies through a counting async resolver
(each call awaits one `setImmediate` tick first), the resolver
rotates to a new keyid and the re-signed response verifies, and
the retired old keyid is refused with `KEY_RESOLUTION_FAILED`.
An async verified-fetch-handler segment follows it:
`createVerifiedFetchHandlerAsync` awaits the same counting
async resolver through the same rotation — the old keyid's
signed webhook reaches the business handler, the new keyid's
does after the rotation, the retired old keyid is refused with
`KEY_RESOLUTION_FAILED`, a one-byte body tamper is refused with
`BODY_DIGEST_MISMATCH`, and an over-large body is refused with
`BODY_TOO_LARGE` before any verification; only statuses, codes
and call counts are printed, never key bytes. An async
verified-handler segment closes the demo:
`createVerifiedHandlerAsync` awaits the same counting async
resolver through the same rotation over a real loopback Node
`http` server — the old keyid's signed request reaches the
business handler, the new keyid's does after the rotation, the
retired old keyid is refused with `KEY_RESOLUTION_FAILED`, a
one-byte body tamper is refused with `BODY_DIGEST_MISMATCH`, an
over-large body is refused with `BODY_TOO_LARGE` before any
verification, and an expired request is refused with `EXPIRED`;
only statuses, codes and call counts are printed, never key
bytes. A Signature-Agent segment follows it: signing with
`signatureAgent` emits `sig1="https://keys.example.com/jwks.json"`
on the `signature-agent` header and covers it as
`signature-agent;key="sig1"`, verification echoes the URI on
`VerifyResult.signatureAgent`, swapping the covered member is
refused with `SIGNATURE_MISMATCH`, and a non-https agent URI is
refused on the sign side before any signature is minted. A
streaming-digest segment follows it: a fixed body is fed as
three chunks (14/18/24 bytes, splitting inside tokens) through an
async iterable to `contentDigestStream` and its legacy twin
`digestStream`, both printed byte-identical to the buffered
`contentDigest` / `digest` over the whole body, and the signer is
shown emitting exactly the streamed digest as its
`content-digest` header before the request verifies. An async
or-throw segment closes the demo: the dual-signed request is
verified with `verifyAllLabelsOrThrowAsync` over an async
`keyResolver` asked for `demo-key-1`, then `gateway-key-1`, in
wire order, a one-byte body tamper throws the first label's
`VerifyError` (`BODY_DIGEST_MISMATCH` on `sig1`, both labels
failing in the attached `verifyResults`), and the response side
returns the merchant identity through `verifyResponseOrThrowAsync`
before a 200 -> 500 status flip throws `SIGNATURE_MISMATCH`.

```bash
npm run demo
```

The request data (method, URL, body, `created` timestamp, key id, and
nonce) is fixed in `src/demo.ts` — no network, no wall clock — so every
line except the freshly generated signature itself, the
thumbprint derived from the fresh key, and the nonce-generation
segment's two fresh nonces (only their shapes are stable) is
identical between runs.

## Quickstart

```ts
import {
  generateEd25519KeyPair,
  signRequest,
  verifyRequest,
} from "./dist/src/index.js";

const { publicKey, privateKey } = generateEd25519KeyPair();

const signed = signRequest(
  {
    method: "POST",
    url: "https://api.example.com/v1/payments",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ amount: 100 }),
  },
  { keyId: "my-key", alg: "ed25519", key: privateKey },
);

console.log(signed.headers["signature-input"]);
// sig1=("@method" "@authority" "@path" "content-digest");created=...;keyid="my-key";alg="ed25519"
console.log(signed.headers["signature"]);
// sig1=:base64...:

const result = verifyRequest(signed, { key: publicKey });
console.log(result); // { ok: true, label: "sig1", keyId: "my-key", alg: "ed25519" }
```

Tamper with the body, a covered header, the path, or the key — verification
fails with a specific `reason` (`"body does not match content-digest"`,
`"signature mismatch"`, `"signature expired"`, …).

`VerifyResult` also carries the wire timestamps `created` / `expires`
(Unix seconds, as sent — `undefined` when the signer omitted them), in the
same "as seen on the wire" spirit as `nonce` / `tag`. They are reported
even on failure results, so a webhook receiver can log the claimed signing
instant or run a custom age window without re-parsing `signature-input`
(a second parse could disagree with this library's parsing). A tampered
timestamp is reported as tampered: the failure is about authenticity, not
about what was sent. `verifyRequestOrThrow` returns the same two fields on
success and carries them on the thrown `VerifyError`; `verifyAllLabels`
reports each label's own pair.

`VerifyResult` also carries `coveredComponents`: the covered component
identifiers parsed from `signature-input`, in signature-input order, as
seen on the wire — reported even on failure results, so a receiver can
audit exactly which components a signature claimed to cover without
re-parsing the header. It is absent (`undefined`) only when the component
list could not be parsed at all (missing or malformed `signature-input`);
it is never fabricated. `verifyRequestOrThrow` returns the same field on
success; `verifyAllLabels` reports each label's own list.

The sign side mirrors it: `SignedHttpRequest` also carries
`coveredComponents` — exactly the list `signRequest` wrote into
`signature-input` (the explicit `coveredComponents` option, or the
default set when omitted), in signature order, as a detached copy, so a
caller can audit what a signature covers without parsing the header a
second time. It compares item for item with the verify side's list.
`addSignature` echoes the appended signature's own list, not a merge
with the first signature's, so each label's audit record stays
attributable to the party that minted it.

HMAC variant:

```ts
import { secretKey } from "./dist/src/index.js";
// HMAC secrets must be ≥ 32 bytes (RFC 2104: key ≥ hash output length).
const secret = secretKey("a-shared-hmac-secret-of-32-bytes!!");
const signed = signRequest(req, { keyId: "k", alg: "hmac-sha256", key: secret });
const result = verifyRequest(signed, { key: secret });
```

Derive the algorithm from the key instead of naming it — `alg: "infer"` resolves the algorithm from the key's shape at signing time (secret → `hmac-sha256`, ed25519 → `ed25519`, P-256/P-384/P-521 → the matching `ecdsa-p*-*`, RSA → `rsa-pss-sha512`), using the same mapping the verify side applies under `algFallback: "infer"`. The inferred value is written into `signature-input` exactly as an explicit alg would be, so the wire shape — and `VerifyResult.alg` on the other end — is identical to naming it outright; a secret key never infers `hmac-sha512` (name it explicitly when sha-512 is wanted), and an unmappable key shape (e.g. secp256k1) is a configuration error. `signResponse`, `addSignature`, and `addResponseSignature` inherit it through `signRequest` delegation.

```ts
const signed = signRequest(req, { keyId: "k", alg: "infer", key: privateKey });
// signature-input carries alg="ed25519", exactly as if it had been named
```

Mint a fresh secret instead of hand-rolling one — `generateHmacSecret()`
draws from the CSPRNG at exactly the per-algorithm floor (32 bytes for
`hmac-sha256`, 64 for `hmac-sha512`); pass an explicit length only to go
longer, and a below-floor length throws with the same wording the
sign/verify side uses for a weak key:

```ts
import { generateHmacSecret, secretKey } from "./dist/src/index.js";
const fresh = secretKey(generateHmacSecret()); // hmac-sha256, 32 bytes
const fresh512 = secretKey(generateHmacSecret("hmac-sha512")); // 64 bytes
const longLived = secretKey(generateHmacSecret("hmac-sha256", 64));
```

Nonce for replay detection (CSPRNG-backed base64url, default 128 bits — never hand-roll with `Math.random`):

```ts
import { generateNonce } from "./dist/src/index.js";
const signed = signRequest(req, { keyId: "k", alg: "ed25519", key: privateKey, nonce: generateNonce() });
```

Optional `keyid` pinning (key-confusion defense): pass `expectedKeyId` and
the verifier asserts the signature's `keyid` equals it *after* the
cryptographic check — a signature from a different key with a different
`keyid` fails with `KEYID_MISMATCH` even when the crypto key itself verifies.

```ts
const ok = verifyRequest(signed, { key: publicKey, expectedKeyId: "my-key" });
// mismatch -> { ok: false, code: "KEYID_MISMATCH", reason: 'keyid mismatch: ...' }
```

Optional `keyid`→key resolution (key discovery / rotation): pass `keyResolver`
and the verifier looks up the signing key from the `keyid` claimed in the
signature-input, instead of using a fixed `key`. Mutually exclusive with
`key` and `candidateKeys` (passing more than one of the three throws a configuration error).

```ts
const store = new Map([["my-key", publicKey], ["old-key", oldPublicKey]]);
const result = verifyRequest(signed, {
  keyResolver: (keyId) => store.get(keyId), // unknown keyid -> KEY_RESOLUTION_FAILED
});
```

Slow keystore? Wrap the resolver with `memoizeKeyResolver` — successful
`keyid`→key resolutions are cached in-memory for `ttlSec` (default 300s),
so high-rate verification stops hitting the keystore once per signature.
Unknown keyids (`undefined`) and thrown errors are deliberately never
cached, so rotated-in keys are discoverable on the next verify and outages
still converge to `VERIFICATION_ERROR`. The cache is bounded by
`maxEntries` (default 10_000, matching `ReplayCache`): inserting into a
full cache first reclaims expired entries, then evicts the least
recently used one, so a stream of one-off `keyid`s cannot grow it
without bound. A hit refreshes recency but never extends the entry's
TTL. The injected clock must return a finite number of unix seconds: a
`NaN` / `Infinity` / non-number reading throws a configuration `Error`
before any cache state is read or changed, so a failed lookup leaves the
cached entries and the counters exactly as they were — no
`NaN`-timestamped entry is ever stored, and the memoizer never silently
degrades to a pass-through that hammers the keystore. `stats()` and
`clear()` read the clock through the same helper, so they throw under a
bad clock instead of reporting zero.

```ts
import { memoizeKeyResolver } from "./dist/src/index.js";
const keyResolver = memoizeKeyResolver((keyId) => store.get(keyId), {
  ttlSec: 300,
  maxEntries: 10_000, // the default
});
// pass `keyResolver` to every verifyRequest call
```

The returned resolver is still directly callable as a `keyResolver`, and it
carries cache observability: `keyResolver.stats()` returns a detached
`{ size, hits, misses, evictions }` snapshot (the same shape
`ReplayCache` reports), so a gateway can tell whether the cache is
actually absorbing lookups and whether a stream of one-off `keyid`s is
driving evictions. `evictions` counts both routes out of the cache —
expired entries reclaimed (on read, or while making room for a new
entry) and least-recently-used entries evicted from a full cache.
`keyResolver.clear()` empties the cache and resets every counter to
zero, e.g. after a key rotation or between tests.

Async verification has the same need, and the sync memoizer cannot
wrap an async resolver — a returned `Promise` would be cached as if it
were a `KeyObject`. `memoizeAsyncKeyResolver` is the async twin, for
`verifyRequestAsync` / `verifyResponseAsync` callers whose keys live
behind a JWKS endpoint fetched on demand, a Vault, or a KMS: same
`ttlSec` (default 300s) and `maxEntries` (default 10_000) options,
same `{ size, hits, misses, evictions }` counters from `stats()`,
same `clear()`, and the same rules — `undefined` and thrown/rejected
resolutions are never cached, a hit refreshes recency but never
extends the TTL. Two async-only behaviours: concurrent lookups for
the same `keyid` share one underlying resolution (single-flight), so
a burst of verifies for a key whose entry just expired issues one
keystore fetch, not one per verify — joiners count as `misses`, since
they found no live entry — and the TTL runs from the moment the
resolution completes, so a slow fetch does not eat into the entry's
lifetime. `clear()` also wins over a resolution already in flight:
the late result is still returned to its waiters, but it is not
cached.

```ts
import { memoizeAsyncKeyResolver } from "./dist/src/index.js";
const keyResolver = memoizeAsyncKeyResolver(
  async (keyId) => jwksStore.resolve(keyId),
  { ttlSec: 300 },
);
// pass `keyResolver` to every verifyRequestAsync call
```

Async verification (keys behind an async lookup): when the signing
key lives in a JWKS endpoint fetched on demand, a Vault, or a KMS,
pass an async resolver to `verifyRequestAsync` (or per label to
`verifyAllLabelsAsync` via `keyResolvers`, with a global async
`keyResolver` as the fallback for unmapped labels) instead of
pre-fetching the key and calling the sync verifier. The response side
has the same twins — `verifyResponseAsync` /
`verifyAllResponseLabelsAsync`, with `verifyResponseOrThrowAsync` /
`verifyAllResponseLabelsOrThrowAsync` as the throwing variants (see
the response section below). The throwing variants on the request
side are `verifyRequestOrThrowAsync` / `verifyAllLabelsOrThrowAsync`:
they await the same entry points and throw a `VerifyError` carrying
the failing label's stable `code` instead of returning
`{ ok: false, ... }` (the multi-label one attaches the full
per-label array as `.verifyResults` on the thrown error, so a bad
gateway co-signature never hides the merchant label that verified).
The resolver may
return the key directly or a `Promise` of it, so a synchronous
resolver keeps working here unchanged. The async entry points are
the sync ones with the lookup awaited: the same option keys (no new
option is introduced, so the unknown-option check runs against the
same key tables), the same verdict codes in the same check order —
including the rule that a request failing an earlier gate never
invokes the resolver — and the same `candidateKeys` rotation walk
and the same sync `replayCache` (its `check` is consulted only after
the cryptographic check passes, so a failed verification never
records a nonce). An unknown `keyid` still fails with
`KEY_RESOLUTION_FAILED`; a resolver that throws, or that resolves to
a value that is not a `KeyObject`, is contained to
`VERIFICATION_ERROR` without copying the resolver's own error (or
the offending value) into the result, so a backend outage cannot
leak its internals into a verification verdict. There is no timeout
on the resolver: bound its latency in your own layer (see
SECURITY.md), and do not perform an unbounded network fetch inside
verification. The CLI demo (`npm run demo`) also shows an
asynchronous keyResolver segment that drives a counting async
resolver through a keyid rotation end to end: the old keyid
resolves and verifies before the rotation, the new keyid resolves
and verifies after it, the retired old keyid and a never-served
keyid are both refused with `KEY_RESOLUTION_FAILED`, and a
throwing async resolver is contained to `VERIFICATION_ERROR`
without copying its own error into the verdict. A response-side
twin follows it over `verifyResponseAsync`: the same
rotation shape on a signed settlement response — the old keyid
verifies, the new keyid verifies after the rotation, and the
retired old keyid is refused with `KEY_RESOLUTION_FAILED`. An
async verified-fetch-handler segment follows it over
`createVerifiedFetchHandlerAsync`: the same rotation shape
through the newest webhook receiver API — the old keyid's signed
webhook reaches the business handler, the new keyid's does after
the rotation, the retired old keyid is refused with
`KEY_RESOLUTION_FAILED`, a one-byte body tamper is refused with
`BODY_DIGEST_MISMATCH`, and an over-large body is refused with
`BODY_TOO_LARGE` before any verification. An async
verified-handler segment closes the demo over
`createVerifiedHandlerAsync`: the same rotation shape through
the Node `http` handler — the old keyid's signed request reaches
the business handler, the new keyid's does after the rotation,
the retired old keyid is refused with `KEY_RESOLUTION_FAILED`,
a one-byte body tamper is refused with `BODY_DIGEST_MISMATCH`,
an over-large body is refused with `BODY_TOO_LARGE` before any
verification, and an expired request is refused with `EXPIRED`.

```ts
const result = await verifyRequestAsync(signed, {
  keyResolver: async (keyId) => (await vault.getKey(keyId)) ?? undefined,
});
const results = await verifyAllLabelsAsync(dualSigned, {
  keyResolvers: {
    merchant: async (keyId) => merchantStore.get(keyId),
    gateway: async (keyId) => gatewayStore.get(keyId),
  },
});
```

The resolver contract itself — the `AsyncKeyResolver` type, what
each return shape means, and how each failure is contained
without leaking the resolver's error — is tabulated under
[Async key resolver types](#async-key-resolver-types) below.

Key rotation without `keyid` (Stripe-style webhook secret rollover): pass
`candidateKeys` — an ordered list of keys — and the verifier tries each in
turn, returning the first full pass. Only `SIGNATURE_MISMATCH` advances to
the next candidate; policy verdicts (`EXPIRED`, `NONCE_REPLAY`,
`MISSING_*`, ...) are about the signature itself, not the key, so they
return immediately instead of widening the walk. When every candidate
mismatches, the last candidate's `SIGNATURE_MISMATCH` is returned. Mutually
exclusive with `key` and `keyResolver` (an empty list or a non-KeyObject
entry throws a configuration error).

```ts
const result = verifyRequest(signed, {
  candidateKeys: [newSecret, oldSecret], // in-flight webhooks still use the old one
});
```

Multi-party rotation without `keyid` (merchant and gateway rolling their
webhook secrets on independent schedules): `verifyAllLabels` accepts a
per-label `candidateKeysByLabel` map. Each label's list is tried in
order with the same first-full-pass semantics as the global
`candidateKeys`; a label missing from the map falls back to the global
`candidateKeys`, and a per-label list is never tried against another
label — the merchant's candidates cannot widen the gateway's rotation
surface. Mutually exclusive with that label's `key`/`keys` and
`keyResolver`/`keyResolvers`.

```ts
const results = verifyAllLabels(dualSigned, {
  candidateKeysByLabel: {
    merchant: [merchantPublicKey], // fixed key
    gateway: [gatewayNewSecret, gatewayOldSecret], // mid-rollover
  },
});
```

Required co-signatures (a merchant signature plus a payment-gateway
signature, where a stripped gateway label is a downgrade attack, not
a missing optional): `verifyAllLabels` accepts a `requiredLabels`
list. Every required label that never appears on the wire is appended
as a synthetic failure (`{ ok: false, code: "MISSING_REQUIRED_LABEL",
label }`) after the wire-order results, in `requiredLabels` order —
including when the request carries no `signature-input` header at all,
which otherwise yields `[]` and passes a bare
`results.every((r) => r.ok)` check. A label that is present but fails
crypto keeps its real failure code; no synthetic entry is added for
it. An empty list means "no check" (same as unset); duplicate or
empty-string entries are a configuration error. This is a label set,
not a per-label policy map — there is no `requiredLabelsByLabel`.

```ts
const results = verifyAllLabels(dualSigned, {
  keys: { merchant: merchantPublicKey, gateway: gatewayPublicKey },
  requiredLabels: ["merchant", "gateway"],
});
// gateway label stripped → results[1] is
// { ok: false, code: "MISSING_REQUIRED_LABEL", label: "gateway" }
// unsigned request → one such failure per required label, never []
```

Per-label freshness windows (a merchant signature that must stay young
plus a gateway signature allowed to age, on the same request):
`verifyAllLabels` accepts a `maxSignatureAgeSecByLabel` map. A label in
the map is checked against its own window; any other label falls back
to the global `maxSignatureAgeSec` (unset means no age check for it).
Each value follows the global window's rules (a non-negative finite
number, otherwise a configuration error). A window is not key
selection, so it never joins the `keys`/`keyResolver`/`candidateKeys`
mutual-exclusion rules.

```ts
const results = verifyAllLabels(dualSigned, {
  maxSignatureAgeSec: 7200, // gateway default
  maxSignatureAgeSecByLabel: { merchant: 300 }, // merchant must be fresh
});
// results[0] (merchant, 1 hour old) → { ok: false, code: "SIGNATURE_TOO_OLD" }
// results[1] (gateway, 1 hour old) → { ok: true }
```

Per-label clock-skew tolerances (a merchant signer whose clock runs
tight plus a gateway signer whose clock drifts more, on the same
request): `verifyAllLabels` accepts a `clockSkewToleranceSecByLabel`
map. A label in the map is checked against its own tolerance; any
other label falls back to the global `clockSkewToleranceSec` (default
60). Each value must be a positive finite number, otherwise a
configuration error. A tolerance is not key selection, so it never
joins the `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.

```ts
const results = verifyAllLabels(dualSigned, {
  now: verifierNow, // both signatures were minted 120s ahead of it
  clockSkewToleranceSecByLabel: { merchant: 5, gateway: 300 },
});
// results[0] (merchant, 120s ahead, tolerance 5s) → { ok: false, code: "CREATED_IN_FUTURE" }
// results[1] (gateway, 120s ahead, tolerance 300s) → { ok: true }
```

Per-label expiry tolerances (a merchant signer whose signatures must
die on time plus a gateway signer that needs a wider grace period for
clock lag and retries, on the same request): `verifyAllLabels` accepts
an `expiredToleranceSecByLabel` map. A label in the map is checked
against its own grace period; any other label falls back to the global
`expiredToleranceSec` (default 0). Each value must be a non-negative
finite number — zero is the strict default, so it is a valid per-label
value — otherwise a configuration error. A tolerance is not key
selection, so it never joins the `keys`/`keyResolver`/`candidateKeys`
mutual-exclusion rules.

```ts
const results = verifyAllLabels(dualSigned, {
  now: verifierNow, // both signatures expired 60s before it
  expiredToleranceSecByLabel: { merchant: 0, gateway: 120 },
});
// results[0] (merchant, expired 60s, tolerance 0s) → { ok: false, code: "EXPIRED" }
// results[1] (gateway, expired 60s, tolerance 120s) → { ok: true }
```

Per-label component-coverage policies (a merchant signature that must
cover `content-digest` so the body cannot be swapped, plus a
payment-gateway signature that must cover `@query` so the query string
cannot be changed, on the same request): `verifyAllLabels` accepts a
`requiredComponentsByLabel` map. A label in the map is checked against
its own list; any other label falls back to the global
`requiredComponents` (unset means no coverage check for it). A mapped
list replaces the global list for that label — it is not unioned with
it — so mapping a label to `[]` disables the check for that label
even when a global list is set. Each list follows the global list's
rules (an array of non-empty strings, otherwise a configuration error);
a missing component reuses the global code
(`MISSING_REQUIRED_COMPONENT`) and the same fail-fast-before-crypto
check position. A coverage policy is not key selection, so it never
joins the `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.

```ts
const results = verifyAllLabels(dualSigned, {
  requiredComponentsByLabel: {
    merchant: ["content-digest"], // merchant must bind the body
    gateway: ["@query"], // gateway must bind the query string
  },
});
// merchant covering only "@method"/"@path" → { ok: false, code: "MISSING_REQUIRED_COMPONENT" }
// gateway covering "@query" → { ok: true }
```

Per-label `alg` fallback strategies (a merchant signature from a
foreign signer that omits the optional `alg` parameter and must be
inferred from the key shape, plus a payment-gateway signature that
must keep the strict legacy default, on the same request):
`verifyAllLabels` accepts an `algFallbackByLabel` map. A label in the
map is verified with its own strategy; any other label falls back to
the global `algFallback` (unset or `false` means the legacy `"ed25519"`
default). A mapped value overrides the global one in both directions —
`"infer"` enables inference for that label only, and `false` keeps
that label strict even when the global strategy is `"infer"`. Each
value must be exactly `"infer"` or `false`, otherwise a configuration
error. A fallback strategy is not key selection, so it never joins
the `keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.

```ts
const results = verifyAllLabels(dualSigned, {
  algFallbackByLabel: { merchant: "infer", gateway: false },
});
// merchant without alg, P-256 key → { ok: true, alg: "ecdsa-p256-sha256" }
// gateway without alg, HMAC secret, strict → { ok: false, code: "VERIFICATION_ERROR" }
```

Per-label freshness-existence requirements (a merchant signature that
must carry `created` and `expires`, plus a gateway signature that
historically carries only `created`, on the same request):
`verifyAllLabels` accepts `requireCreatedByLabel` and
`requireExpiresByLabel` maps. A label in a map is checked against its
own boolean; any other label falls back to the global `requireCreated`
/ `requireExpires` (unset means no existence check for it). A mapped
value overrides the global flag in both directions (`true` tightens,
`false` relaxes for that label only). Missing parameters reuse the
global error codes (`MISSING_CREATED` / `MISSING_EXPIRES`); no new
codes are introduced, and the check position is the same as the global
one (after the cryptographic check, before the window checks), so
forgeries still report `SIGNATURE_MISMATCH`. A non-boolean map value is
a caller configuration error. Like the freshness window, an existence
requirement is not key selection, so it never joins the
`keys`/`keyResolver`/`candidateKeys` mutual-exclusion rules.

```ts
const results = verifyAllLabels(dualSigned, {
  requireCreatedByLabel: { merchant: true }, // gateway may omit created
  requireExpiresByLabel: { merchant: true }, // gateway may omit expires
});
// merchant without created → { ok: false, code: "MISSING_CREATED" }
// gateway without created/expires → { ok: true } (falls back to global, unset)
```

Per-label nonce-existence requirement (a merchant signature that must
carry a `nonce` for replay protection, plus a gateway signature that
historically carries none, on the same request):
`verifyAllLabels` accepts a `requireNonceByLabel` map with the same
override/fallback semantics: a label in the map is checked against its
own boolean; any other label falls back to the global `requireNonce`
(unset means no existence check for it). A missing nonce reuses the
global error code (`MISSING_NONCE`); no new code is introduced, and the
check position is the same as the global one (after the cryptographic
check, before the replay cache), so forgeries still report
`SIGNATURE_MISMATCH` and a nonce-less label never reaches — or pollutes
— the cache. A non-boolean map value is a caller configuration error,
and like the freshness requirements an existence requirement never
joins the key-selection mutual-exclusion rules. The map only overrides
the existence requirement: partitioning the replay cache itself per
label is a separate opt-in, `replayCacheByLabel` (below). Without it,
the cache stays shared across labels, keyed by the bare nonce string
(one nonce per label).

```ts
const results = verifyAllLabels(dualSigned, {
  requireNonceByLabel: { merchant: true }, // gateway may omit nonce
});
// merchant without nonce → { ok: false, code: "MISSING_NONCE" }
// gateway without nonce → { ok: true } (falls back to global, unset)
```

Per-label replay stores (a merchant signature and a gateway signature
that happen to reuse the same nonce string, because each party mints
nonces in its own namespace): `verifyAllLabels` accepts a
`replayCacheByLabel` map with the same override/fallback semantics: a
label in the map is checked against its own `NonceStore`; any other
label falls back to the global `replayCache` (unset means no replay
check for it). A mapped store replaces the global store for that label
— it is not merged with it — so the same bare nonce can be fresh in
one label's store and already seen in another's, and different labels
can carry different TTLs/capacities. A value without a `check`
function, or a malformed map, is a caller configuration error. Failed
verifications never touch either store, and without the map the
shared-store contract above is unchanged. Separate stores only
partition the namespace inside one process — across processes, each
label still needs its own shared store (see the Limitations and
SECURITY.md).

```ts
const results = verifyAllLabels(dualSigned, {
  replayCacheByLabel: { merchant: merchantCache, gateway: gatewayCache },
});
// merchant and gateway carrying the same nonce → both { ok: true }
// (each recorded in its own store); re-verifying the same request → 
// both { ok: false, code: "NONCE_REPLAY" }
```

Per-label tag-existence requirement (a merchant signature that must
carry a `tag` binding it to the payment protocol, plus a gateway
signature that historically carries none, on the same request):
`verifyAllLabels` accepts a `requireTagByLabel` map with the same
override/fallback semantics: a label in the map is checked against its
own boolean; any other label falls back to the global `requireTag`
(unset means no existence check for it). A missing tag reuses the
global error code (`MISSING_TAG`); no new code is introduced, and the
check position is the same as the global one (after the cryptographic
check, before the window checks), so forgeries still report
`SIGNATURE_MISMATCH`. A non-boolean map value is a caller
configuration error, and like the other existence requirements it
never joins the key-selection mutual-exclusion rules. It is
orthogonal to `requireNonceByLabel`: each map drives only its own
existence check.

```ts
const results = verifyAllLabels(dualSigned, {
  requireTagByLabel: { merchant: true }, // gateway may omit tag
});
// merchant without tag → { ok: false, code: "MISSING_TAG" }
// gateway without tag → { ok: true } (falls back to global, unset)
```

Per-label content-digest requirement (a merchant signature that must
bind its body through `content-digest`, plus a gateway signature that
historically sends bodies without one, on the same request):
`verifyAllLabels` accepts a `requireContentDigestByLabel` map with the
same override/fallback semantics: a label in the map is checked against
its own boolean; any other label falls back to the global
`requireContentDigest` (unset means no check for it). A missing digest
reuses the global error code (`MISSING_CONTENT_DIGEST`); no new code is
introduced, and the check position is the same as the global one
(before the signature base is rebuilt, before any crypto work), so a
digest-less label is rejected before its signature is even examined. A
non-boolean map value is a caller configuration error, and like the
other existence requirements it never joins the key-selection
mutual-exclusion rules. It is orthogonal to `requireNonceByLabel` /
`requireTagByLabel`: each map drives only its own check.

```ts
const results = verifyAllLabels(dualSigned, {
  requireContentDigestByLabel: { merchant: true }, // gateway may omit digest
});
// merchant with a body but no content-digest → { ok: false, code: "MISSING_CONTENT_DIGEST" }
// gateway with a body but no content-digest → { ok: true } (falls back to global, unset)
```

Per-label `;sf` type registries (a merchant signature that treats a
shared header field as a Dictionary plus a gateway signature that
treats the same field as a List, on the same request):
`verifyAllLabels` accepts a `structuredFieldTypesByLabel` map with the
same override/fallback semantics: a label in the map is verified with
its own field-name → type registry; any other label falls back to the
global `structuredFieldTypes` (unset means the Dictionary → List →
Item trial order for it). A mapped registry replaces the global
registry for that label — it is not merged with it — so a field the
global registry pins but the label's registry omits falls back to the
trial order for that label. Each registry follows the global
registry's rules (a malformed map or registry is a caller
configuration error), and a registry never joins the key-selection
mutual-exclusion rules.

```ts
const results = verifyAllLabels(dualSigned, {
  structuredFieldTypesByLabel: {
    merchant: { "x-quota": "dictionary" },
    gateway: { "x-quota": "list" },
  },
});
// merchant (Dictionary-shaped field) → { ok: true }
// gateway (same field, List registry) → { ok: false, code: "SIGNATURE_BASE_BUILD_FAILED" }
```

Timing honesty: the *number* of candidates tried is observable through
verification latency — an observer can learn which secret (old vs new) a
request used. If that must stay hidden, wrap the call so it always runs all
candidates (or pad the latency) in your own layer. Failed attempts never
touch `replayCache` (it is consulted only after a full pass), so rotation
cannot pollute replay state.

JWK public-key distribution (webhook / gateway deployments, where PEM is
awkward to ship): export the ed25519 public key as a plain RFC 8037 object,
send it as JSON, and import it on the verifier side. Private JWKs (`"d"`
present) are refused by this helper — it is public-key distribution only;
the private side is `importPrivateKeyJwk` (below).

```ts
import { exportPublicKeyJwk, importPublicKeyJwk } from "./dist/src/index.js";
const jwk = exportPublicKeyJwk(publicKey); // { kty: "OKP", crv: "Ed25519", x: "..." }
const wireKey = JSON.parse(JSON.stringify(jwk)); // what the verifier receives
verifyRequest(signed, { key: importPublicKeyJwk(wireKey) }); // { ok: true, ... }
// Malformed JWKs (missing kty/crv/x, wrong curve, corrupt x) throw a clear
// "invalid JWK: ..." Error; never a verification failure.
```

P-256 gateways get the same treatment: `exportPublicKeyJwkP256` /
`importPublicKeyJwkP256` handle the RFC 7518 EC shape
(`{ kty: "EC", crv: "P-256", x, y }`) for `ecdsa-p256-sha256` verifiers,
with the same refusal of private (`"d"`) material. P-384 gateways
likewise: `exportPublicKeyJwkP384` / `importPublicKeyJwkP384` handle
`{ kty: "EC", crv: "P-384", x, y }` for `ecdsa-p384-sha384` verifiers —
the two curves' helpers are deliberately separate, so a P-256 JWK is
refused by the P-384 importer and vice versa. P-521 gateways
likewise: `exportPublicKeyJwkP521` / `importPublicKeyJwkP521` handle
`{ kty: "EC", crv: "P-521", x, y }` for `ecdsa-p521-sha512` verifiers —
the three curves' helpers are deliberately separate, so a JWK from one
curve is refused by the other curves' importers.

RSA gateways too: `exportPublicKeyJwkRsa` / `importPublicKeyJwkRsa` handle
the RFC 7518 RSA shape (`{ kty: "RSA", n, e }`) for RSA verifiers, with
the same refusal of private (`"d"`) material. One JWK serves both RSA
algorithms (`rsa-pss-sha512` and `rsa-v1_5-sha256`): the bare exported JWK carries no
`alg`, so the distinction lives only in each signature's `alg` parameter. A document
built with `buildJwksDocument` does label the RSA entry `PS512` (the library's RSA
default) — and the verify side still accepts `RS256` under the same key, so one
published entry still serves both algorithms. One honest
caveat documented in code: node:crypto's RSA JWK importer is lenient, so a
structurally-valid but degenerate modulus (e.g. all-zero `n`) would be accepted
by node itself — this library enforces the 2048-bit modulus floor at import
instead, so a 1024-bit or degenerate RSA JWK is refused with an `invalid JWK:`
error and never reaches a JWKS snapshot. What import still does not check is
modulus primality: a 2048-bit composite modulus would be imported and would
only fail when used to verify a real signature.

HMAC gateways get the same treatment for shared secrets:
`exportSymmetricKeyJwk` / `importSymmetricKeyJwk` handle the RFC 7518
`oct` shape (`{ kty: "oct", k }`) for `hmac-sha256` / `hmac-sha512`
verifiers, and `JwksKeyStore` imports `oct` entries from a JWKS
document the same way it imports public keys. The secret-length
floor is enforced on both sides, reusing `assertHmacSecretLength`
(≥ 32 bytes for `HS256`, ≥ 64 bytes for `HS512` — declared via the
JWK's `alg`, or the export option), so a JWKS publisher cannot slip
a brute-forceable secret into the store. One honest difference from
the public-key shapes above: an `oct` JWK *is* the secret, so it
must only travel over a channel already trusted for the secret
itself (an HTTPS JWKS endpoint you trust, `requireHttps: true` —
never a public directory), and a snapshot containing one must be
stored like a secret. `jwkThumbprint` deliberately does not cover
`oct`: a thumbprint is an identifier derived from public material,
and hashing a secret into one would encourage shipping secrets
around.

Key-use gating applies on the import side too: every public-key and
symmetric importer (`importPublicKeyJwk`, the per-curve
`importPublicKeyJwkP256` / `P384` / `P521` / `Rsa`, and
`importSymmetricKeyJwk`) refuses a JWK whose `use` is present and
not `"sig"`, or whose `key_ops` is present without `"verify"` — the
same policy `importPrivateKeyJwk` enforces with `"sign"`, and the
same filter `JwksKeyStore.refresh()` applies before import. A JWK
carrying neither field is still accepted, since both are optional
and most published verification keys declare neither.

The export side can declare the same purpose: every public-key
exporter and `exportSymmetricKeyJwk` accept an opt-in
`{ includeUsage: true }` that annotates the JWK with
`use: "sig"` + `key_ops: ["verify"]`, and `buildJwksDocument`
passes the option through to every entry — so a published key is no
longer "purpose unknown" to a strict consumer that filters on `use`.
By default the bare shape is emitted, unchanged, and a non-boolean
`includeUsage` is a caller-configuration error.

Private keys arrive as JWKs too — a KMS export, a rotation payload — and
`importPrivateKeyJwk` is the private counterpart of the importers above:
one function dispatching on `kty` (`OKP` / `Ed25519`, `EC` / `P-256` /
`P-384` / `P-521`, `RSA` with the full CRT set, `oct`), so a signer
holding a private JWK never has to convert it to PEM first. The same
fail-closed rules apply: a public JWK (no `"d"`) is refused, `use` must
be `"sig"` when present, `key_ops` must include `"sign"` when present, an
`oct` key must clear the same per-`alg` secret floor as
`importSymmetricKeyJwk`, and an RSA key below the 2048-bit floor is
refused at import. One honest difference from the public importers: this
helper imports secret material by design, so the input JWK must only
ever travel over a channel already trusted for the private key itself,
and must never be logged.

```ts
import { importPrivateKeyJwk, signRequest } from "./dist/src/index.js";
const privateKey = importPrivateKeyJwk(JSON.parse(kmsExportedJson)); // { kty: "OKP", crv: "Ed25519", x: "...", d: "..." }
const signed = signRequest(req, { keyId: "kms-key-1", alg: "ed25519", key: privateKey });
// An RSA private JWK must carry the full CRT set (n/e/d/p/q/dp/dq/qi);
// a KMS export with only n/e/d is refused with a named error.
```

The export side of the same loop is `exportPrivateKeyJwk` (ed25519),
`exportPrivateKeyJwkP256` / `P384` / `P521`, and
`exportPrivateKeyJwkRsa` — one exporter per key family, each returning
exactly the shape `importPrivateKeyJwk` accepts (`{ kty, crv, x, y, d }`
for EC, `{ kty, n, e, d, p, q, dp, dq, qi }` for RSA, no extra members),
so generate → export → wire round-trip → import → sign closes without a
PEM detour. The same fail-closed rules apply in reverse: a public key,
a symmetric secret, a wrong-curve key, or an RSA key below the 2048-bit
floor is refused at export, and the original `KeyObject` keeps working
after export. One honest difference from the public exporters: a private
JWK *is* the key, so it is for trusted key migration / backup only —
export it over a channel already trusted for the private key itself,
never log it, and never hand it to `buildJwksDocument` (which still
refuses private keys outright).

```ts
import { exportPrivateKeyJwk, generateEd25519KeyPair, importPrivateKeyJwk } from "./dist/src/index.js";
const { privateKey } = generateEd25519KeyPair();
const jwk = exportPrivateKeyJwk(privateKey); // { kty: "OKP", crv: "Ed25519", x: "...", d: "..." }
const restored = importPrivateKeyJwk(JSON.parse(JSON.stringify(jwk))); // signs exactly like the original
```

Stable `keyid` derivation for those JWKs: `jwkThumbprint(jwk)` computes
the RFC 7638 thumbprint (required members only, lexicographic canonical
JSON, SHA-256, base64url) of any of the three public JWK shapes above, so
both sides of a distribution derive the same `kid` for the same key
instead of inventing local names. Extra members (`kid`, `alg`, `use`) do
not affect the result; JWKs carrying private material (`"d"`), missing a
required member, or with an unsupported `kty` throw. One honest limit: a
thumbprint is an identifier derived from public material — it is not a
proof of key possession and not a signature, and anyone who has the
public key can compute it.

Network key discovery (JWKS): when a signer's keys live behind a JWKS
endpoint — the gateway/webhook standard for public-key distribution and
rotation — `JwksKeyStore` fetches the document, imports every key by
`kid` (ed25519 / P-256 / P-384 / P-521 / RSA / HMAC `oct`, the six JWK shapes above), and exposes a
synchronous `resolve` that drops straight into `keyResolver`:

```ts
import { JwksKeyStore } from "./dist/src/index.js";
const store = new JwksKeyStore("https://gateway.example.com/.well-known/jwks.json");
await store.refresh(); // the async fetch stays in your layer; verifyRequest stays synchronous
const result = verifyRequest(signed, { keyResolver: store.resolve }); // unknown kid -> KEY_RESOLUTION_FAILED
await store.refreshIfStale(); // rotation = re-fetch when stale; returns false (and fetches nothing) while fresh
```

Publishing a JWKS document: the other half of the same flow is
`buildJwksDocument`, for the signer that wants its own
`/.well-known/jwks.json` instead of hand-assembling `{ keys: [...]
}` (a mistyped `kty`/`crv` or a forgotten `kid` only surfaces
later, on the verifier, as `KEY_RESOLUTION_FAILED`). Each entry is
a public key plus its `kid`; the `kid` must be non-empty and unique
across the document, a symmetric secret is refused outright (a JWKS
publishes public keys only), and so is a private key — pass the
public half. The document it returns is exactly what
`JwksKeyStore` consumes, so a verifier fetching it resolves every
`kid` and verifies signatures made with the matching private keys:

```ts
import { buildJwksDocument, generateEd25519KeyPair } from "./dist/src/index.js";
const { publicKey } = generateEd25519KeyPair();
const doc = buildJwksDocument([{ key: publicKey, kid: "ed-key-1" }]);
// GET /.well-known/jwks.json -> JSON.stringify(doc)
```

Key order in the document is irrelevant (verifiers resolve by
`kid`), and a JSON round-trip still verifies. Serve it over HTTPS
from a trusted origin — the document is public by design, and
whatever it serves becomes a verification key (see SECURITY.md).

`refreshIfStale()` is the one-call form of the `if (store.isStale()) await store.refresh()`
check: a fresh snapshot returns `false` without touching the network, a stale
one (or a store that has never refreshed) delegates to `refresh()` with all of
its atomic semantics and returns `true`. It takes the same `{ signal }` options
as `refresh()` and passes the signal through, so a manual polling loop can be
cancelled the same way a direct `refresh()` can — with one difference: a signal
already aborted when the call starts returns `false` without fetching instead of
throwing, since no refresh was attempted. Refreshes are single-flight:
concurrent `refresh()` calls — and stale `refreshIfStale()` calls — share one
in-flight fetch and its single atomic snapshot replacement (on failure every
waiter receives the same error), so a burst of verifiers hitting a stale
window together cannot thundering-herd the endpoint. Only overlapping calls
merge: once a refresh settles, the next call fetches again, and a failure is
never cached.

Hard staleness cutoff (opt-in): by default staleness is advisory only — a
stale snapshot keeps resolving, so a JWKS outage degrades to staleness instead
of a verification outage. A caller that would rather fail closed than trust
keys past a bound can set `maxStaleSec` (a finite number > 0, in seconds):
once the snapshot is strictly older than that many seconds, `resolve()`
returns `undefined` for every `keyid` — exactly at the bound still resolves —
and `verifyRequest` fails those verifications closed as
`KEY_RESOLUTION_FAILED`. A restored snapshot is judged the same way, from its
`fetchedAtSec`, so a snapshot carried across a restart cannot outlive the
bound either. The cutoff never triggers a refresh — `refreshIfStale()` and
`startAutoRefresh()` keep their own TTL schedule — so it is a backstop for
when the caller's refresh stops happening (endpoint down, a revoked key never
re-fetched), not a replacement for refreshing. Refusals are counted in
`stats()` as `staleResolutions` (and as `misses`). A non-finite clock reading
throws a configuration error from `resolve()` while the cutoff is set; with
the cutoff unset, `resolve()` never reads the clock and never throws. The CLI
demo (`npm run demo`) shows the cutoff end to end in its JWKS maxStaleSec
segment: a `JwksKeyStore` with `maxStaleSec: 300` over a real loopback JWKS
endpoint and an injected clock resolves inside the window and exactly at the
bound, refuses one second past it with `KEY_RESOLUTION_FAILED` while
`stats().staleResolutions` steps to 1, recovers on `refresh()`, and refuses a
snapshot restored from before that refresh once the clock is past the bound.

Automatic refresh (opt-in): `store.startAutoRefresh(60_000, { onError })`
calls `refreshIfStale()` on a timer, so a long-lived gateway verifier picks
up rotation without a hand-written polling loop. The timer is `unref()`d, so
it never holds the process open on its own, and a failed tick never throws:
it goes to `onError` when one is given and is silently swallowed otherwise
(an `onError` that itself throws is swallowed too), so a JWKS outage
degrades to staleness instead of crashing the process. The call returns
`stop()` (idempotent; `clear()` stops the timer as well), and auto-refresh
fetches count in `stats()` exactly like manual ones. The interval
implementation is injectable (`setIntervalImpl`) for deterministic tests.
The CLI demo (`npm run demo`) also shows a JWKS auto-refresh segment
that drives the loop end to end on a recording fake timer — no real
system timer is ever created: the timer is created at 60_000 ms and
`unref()`d once, a second start while it runs is rejected, one manual
tick refreshes the stale snapshot from a real loopback endpoint
(`stats().refreshes` steps to 1 and the scripted key resolves), a tick
after `stop()` fetches nothing even once the injected clock has advanced
past the TTL, and a restart followed by `clear()` stops the second timer,
resets the stats counters, and leaves the restart's `stop()` a safe
no-op. The demo then closes with a JWKS single-flight refresh segment
that drives eight concurrent `refresh()` calls through a counting fake
fetch: the batch makes exactly one fetch and counts one refresh, the
shared snapshot reads the pinned instant and resolves the scripted
key, and a serial `refresh()` afterwards fetches again — only
overlapping calls merge, a settled refresh is never cached.

Single-key fallback for keyid-less signatures (opt-in): `keyid` is
optional in RFC 9421, and this library's own `signRequest` omits it
when no `keyId` is given — so a single-key deployment (a JWKS document
holding exactly one key) cannot otherwise verify signatures that carry
no `keyid`. Passing the store as `verifyRequest(signed, {
keyResolver: store.resolve, singleKeyFallback: store })` lets a
keyid-less signature be tried against the store's only key
(`store.resolveOnlyKey()` returns it only when the snapshot holds
exactly one key; zero keys, or two or more, mean no fallback and the
signature still fails with `KEY_RESOLUTION_FAILED`). A signature that
does carry a `keyid` is never affected. The pairing is enforced
fail-fast: `keyResolver` must be exactly that store's `resolve` (pass
`store.resolve` itself, not a wrapper such as
`memoizeKeyResolver(store.resolve)`), and a static `key` or
`candidateKeys` alongside the opt-in throws a configuration error.
Only enable this when the deployment is known to hold exactly one key:
a store that later grows a second key silently stops falling back.
`verifyAllLabels` applies the same rule per label.

Observability: `store.stats()` returns a detached `{ refreshes,
refreshFailures, hits, misses, conditionalRefreshes, notModified,
duplicateKids, staleResolutions }`
snapshot (mirroring `ReplayCache.stats()`).
Refresh counts are once per `refresh()` call — a single-flight refresh shared by
many waiters counts once, as a success or as a failure, and retry attempts
inside one `refresh()` do not multiply the count — and every `resolve()`
call counts as exactly one hit (returned a key) or miss (returned `undefined`:
an unknown keyid, any keyid before the first successful refresh, or an invalid
keyid), so `hits + misses` is the total number of resolutions. An aborted
refresh counts once as a failure; a signal already aborted before the call
starts counts nothing, since no refresh was attempted. `duplicateKids`
counts repeated `kid`s inside one fetched document or one restored snapshot —
the same `kid` listed twice counts 1, three times counts 2. A publisher that
re-issues one `kid` for two key versions during rotation silently retires the
first key (the later entry wins), so rotation must give each key version its
own `kid`; this counter is the signal when it does not. Only successfully
installed documents and restores count, and `clear()` resets the counter with
the others. `staleResolutions` counts `resolve()` calls refused by the opt-in
`maxStaleSec` cutoff — the snapshot was older than the bound, so no key was
served. Every such refusal is also a `miss`, so `staleResolutions` never
exceeds `misses`. The counters
run for the store's lifetime and are not part of a snapshot: exporting or
restoring one does not reset them. `store.keyIds()` returns the cached kids in
snapshot order as a fresh array (empty before the first refresh and after
`clear()`), so a rotation audit can check whether a retired kid has actually
left the cache — or a new kid has been fetched — without probing `resolve()`
kid by kid.

Retiring cached keys: `store.clear()` drops the cached snapshot and the
freshness timestamp at once (`size` 0, `lastRefreshedAt` `null`, `isStale()`
`true`) and resets the `stats()` counters to zero — the `ReplayCache.clear()`
semantics, applied to this store. Rotation works by re-fetching, and a
*failed* refresh deliberately keeps the old snapshot, so when an endpoint
stops being trusted (or a key is known compromised) `clear()` is the only
local way to stop serving the cached keys without a successful re-fetch:
after it, every `resolve()` returns `undefined` and verification fails
closed with `KEY_RESOLUTION_FAILED`, until a `refresh()` re-fetches or a
snapshot is restored into the cleared store. One limit: `clear()` does not
cancel a refresh already in flight — that fetch still installs its snapshot
when it settles, so clear again after it lands if the keys must stay
retired. `npm run demo` shows the whole sequence in its JWKS clear segment.

Fetch timeout (opt-in): `new JwksKeyStore(url, { fetchTimeoutMs: 10_000 })`
bounds each fetch of the default fetch implementation — a hung JWKS endpoint
would otherwise leave `refresh()` unsettled forever (and stall every waiter
merged by the single-flight mechanism). On expiry `refresh()` throws
`JwksKeyStore: JWKS fetch timed out after 10000ms`, the previous snapshot and
`lastRefreshedAt` are untouched (fail-closed, counted as a refresh failure).
The option takes a positive integer (milliseconds) and is unset by default, so
no configuration change is zero behavior change; it applies to the default
fetch only — a custom `fetchImpl` never receives an abort signal and must
implement its own timeout if it needs one.

Caller cancellation: `store.refresh({ signal })` lets the caller stop a
refresh it started — on shutdown, or when the endpoint is being replaced. A
signal already aborted when the call starts throws
`JwksKeyStore: JWKS refresh aborted` at once: no fetch is attempted, the
snapshot and `lastRefreshedAt` are untouched, and `stats()` does not move,
since no refresh was attempted. An abort while the refresh is running cancels
the default fetch through the same controller the timeout deadline uses (the
caller's abort wins over the deadline), interrupts a retry backoff wait at
once — including a `Retry-After` wait — and starts no new attempt; the refresh
throws the same aborted error, the previous snapshot and freshness timestamp
stay untouched, and it counts once as a refresh failure. A non-`AbortSignal`
`signal` is a configuration error, thrown before any fetch. Two honest
limits: a custom `fetchImpl` never receives the signal, so an in-flight
custom fetch runs to completion and the abort is honoured before the snapshot
is swapped (and before a `304` advances freshness), never by interrupting the
call; and a call that joins a refresh already in flight shares that refresh's
outcome, so its own signal is ignored. `refreshIfStale({ signal })` passes the
same signal through — a manual polling loop can be cancelled the same way —
except that a signal already aborted when the call starts returns `false`
without fetching instead of throwing, since no refresh was attempted.
`startAutoRefresh()` ticks still take no signal and never pass one through:
the timer itself has none. The full cancellation contract — check order,
what each abort landing point interrupts, and a worked rotation timeline —
is collected in "JWKS rotation under cancellation" below.

Response body limit: `new JwksKeyStore(url, { maxBodyBytes: 1_048_576 })`
caps the JWKS response body at 1 MiB by default (a positive integer in
bytes; the option takes any positive integer). A compromised or hostile
endpoint can otherwise return an unbounded JSON body that `refresh()`
would swallow whole into memory before shape validation fails. The
limit is enforced before any parse, in two layers: a `Content-Length`
precheck rejects an over-limit body without reading it, and the body
is then read as text and its UTF-8 byte length checked before
`JSON.parse`. An over-limit response throws
`JwksKeyStore: JWKS response from <url> exceeds the <max> byte body
limit (...)`, leaves the previous snapshot and `lastRefreshedAt`
untouched (fail-closed, counted as a refresh failure), and is terminal
for retries. The 1 MiB default is calibrated, not guessed: a three-key
JWKS document (ed25519 + P-256 + RSA-2048) is 645 bytes, 100 ed25519
keys are 9,800 bytes, and 20 RSA-2048 keys are 7,860 bytes (measured
2026-11-08), so the default is roughly 100x headroom over a 100-key
rotation set. One honest limit: the guarantee holds where the
response offers `text()` and `headers` (the default fetch's native
`Response` always does, as does a custom `fetchImpl` that provides
them); a custom `fetchImpl` whose response offers only `json()` cannot
have its body measured, so the limit is not enforced there and the
document is parsed via `json()` exactly as before.

Cache-Control max-age: after a successful `refresh()`, the snapshot's
effective TTL is `min(ttlSec, max-age)` when the fetched response
carries a parseable `Cache-Control: max-age` — a publisher declaring
`max-age=60` retires its keys from this store after 60 seconds instead
of the configured 300, so a key rotation the publisher announces is
honored promptly, while a publisher declaring `max-age=3600` is still
re-fetched every 300 seconds: a publisher may shorten the TTL, never
lengthen it. `store.effectiveTtlSec` exposes the TTL the current
snapshot is actually fresh for, and `isStale()` / `refreshIfStale()`
judge staleness against it. A missing header, a missing `max-age`, or
a malformed value (`max-age=abc`, `max-age=60abc`, a quoted value)
leaves `ttlSec` in force; multi-directive values (`public, max-age=60`)
and case/spacing variants (`MAX-AGE = 60`) parse. A failed refresh
never moves the effective TTL, and a later successful refresh
re-derives it from that response's own header. Restored snapshots
carry no cache headers (the snapshot format is this store's own), so
they always use `ttlSec`. One honest limit: `Expires` is not
consulted — only `max-age`.

Conditional refresh (ETag / If-None-Match): after a successful
`refresh()` whose response carried an `ETag`, the store remembers
that validator and sends it as `If-None-Match` on the next fetch, so
a publisher that supports conditional requests can answer `304 Not
Modified` instead of re-serving an unchanged key set. A 304 is a
success, never an error and never retried: the body is not read, the
snapshot is kept exactly as it was, and only `lastRefreshedAt`
advances to the fetch time. A 200 replaces the snapshot as usual and
updates the remembered `ETag` from its own response; a 200 without
an `ETag` (or with an empty one) clears the remembered validator, so
the next fetch is unconditional again. `clear()` and both snapshot
restores also clear it — a restored snapshot was never fetched with
a validator. The fetch is injectable (`fetchImpl`), so a custom
implementation receives the header as its second argument
(`{ headers: { "If-None-Match": "<etag>" } }`); with no remembered
`ETag` no second argument is passed at all, so a legacy
single-argument implementation keeps working untouched. `stats()`
counts the conditional path: `conditionalRefreshes` (successful
refreshes whose fetch carried `If-None-Match`, a 304 included) and
`notModified` (refreshes answered 304). `npm run demo` shows the path
end to end in its JWKS conditional refresh segment: a loopback endpoint
stamps its first 200 with an ETag, the second refresh sends it back as
`If-None-Match` and is answered 304, the snapshot's kid set is
unchanged, and a request signed under the kept key still verifies. One honest limit: a 304 that
lands over plaintext http is still rejected under `requireHttps` —
it carries no keys, but it must not extend a requireHttps store's
freshness.

Fetch retries (opt-in): `new JwksKeyStore(url, { fetchRetries: 2,
fetchBackoffMs: 1000 })` re-attempts a failed `refresh()` up to the
configured retry count, sleeping between attempts. Only transient
failures are retried — network errors, HTTP 5xx responses, and HTTP
429 (Too Many Requests), the one 4xx that says "try again later"
rather than "the request is wrong". A 429 or 503 that carries a
`Retry-After` header is waited out for the header's delay — either
delay-seconds (`Retry-After: 2`) or an HTTP-date measured against
the store's clock — capped at `fetchMaxRetryDelayMs` (default
60,000 ms, one minute), so an endpoint that asks for an hour of
silence never stalls a rotation past the caller's allowance. A
missing, unparseable, or negative `Retry-After` falls back to the
fixed `fetchBackoffMs` instead of throwing. Every other 4xx
response, a malformed JWKS document, and a `fetchTimeoutMs` abort
are terminal on the first attempt that sees them, and on exhaustion
`refresh()` throws the last attempt's error unchanged. The previous
snapshot and `lastRefreshedAt` are untouched until an attempt fully
succeeds, `resolve()` keeps serving the old snapshot while a retry
is waiting, and the `stats()` counters count one `refresh()` call
once however many attempts it made. `fetchRetries` defaults to `0`
(single attempt, the previous behavior); the sleep is injectable
(`sleepImpl`, default `setTimeout`) so tests can record the
requested delays without waiting for them.

HTTPS-only endpoints (opt-in): `new JwksKeyStore(url, { requireHttps: true })`
rejects a plaintext `http:` endpoint URL at construction with
``JwksKeyStore: `requireHttps` requires https: for the JWKS endpoint, got "http:"``,
before any fetch is attempted — whatever the endpoint serves becomes a
verification key, and over plaintext a path attacker could substitute the
entire key set, so this is the production posture when the endpoint is on
the public internet. `http:` stays allowed by default (loopback development,
tests). `requireHttps` also intercepts a fetch that is later
redirected from https to http: when the response reports a final URL
(the default fetch reports the native `Response.url`) whose protocol
is `http:`, `refresh()` throws
`JwksKeyStore: JWKS fetch redirected to insecure http: <url>` and leaves
the previous snapshot and `lastRefreshedAt` untouched, counted as a
refresh failure. A custom `fetchImpl` that does not report a final URL
cannot be checked on this path — such a response passes through
unchecked, not treated as verified — so the redirect guarantee holds
only where the final URL is actually reported.

A failed `refresh()` (HTTP error, non-JSON body, a malformed JWKS
document, or an entry carrying private `"d"` material) throws and leaves
the previous snapshot untouched, so a JWKS outage degrades to staleness
instead of becoming a verification outage; entries without a `kid` are
skipped, as are entries that declare a non-signing purpose (`use`
other than `"sig"`, or `key_ops` without `"verify"` — see below). The fetch is injectable (`fetchImpl`) and the staleness clock
is injectable (`now`, `ttlSec` default 300s). Trusting the endpoint is
the caller's responsibility — whatever it serves becomes a verification
key, with no TLS pinning or response-signature check here (see
SECURITY.md).

When a JWKS entry declares `alg`, `refresh()` checks it against its key
family and throws (leaving the previous snapshot untouched) on a
mismatch: OKP (ed25519) only accepts `EdDSA`, P-256 only `ES256`, P-384
only `ES384`, P-521 only `ES512`, RSA only `PS512` or `RS256` (the
two RSA algorithms the verify side supports), and `oct` only `HS256`
or `HS512`. An entry with no `alg`
is not checked — the field is optional in a JWKS document, and the
verify side keys off the signature-input `alg` anyway — and snapshot
restore does not re-check `alg`, since a snapshot is this store's own
export format and carries no `alg`. `buildJwksDocument` writes the
matching `alg` for every key it publishes (ed25519 → `EdDSA`, P-256 →
`ES256`, P-384 → `ES384`, P-521 → `ES512`, RSA → `PS512`), so a
document built here always passes that check; the RSA label names the
library default and does not fence the key to PSS.

When a JWKS entry declares `exp` (RFC 7517 §4.6) or `nbf` (§4.7),
`refresh()` checks the key's lifetime against the store's clock
(`now`, unix seconds) and throws (leaving the previous snapshot
untouched) when the key is expired or not yet valid: `exp` is
exclusive, so at exactly `exp` the key is already expired, while
`nbf` is inclusive, so at exactly `nbf` the key is already valid. A
non-finite-number `exp` or `nbf` is likewise rejected, not coerced.
An entry carrying neither field is unchecked, since both are optional
in a JWKS document, and snapshot restore does not re-check them: a
snapshot carries no `exp` / `nbf` (the exporters re-export keys from
the imported key, which holds no lifetime), so a restored key's
lifetime was enforced at fetch time and is re-enforced by the next
successful refresh.

Entries that declare a non-signing purpose are likewise skipped, not
fatal: `use` present and not `"sig"` (RFC 7517 §4.2), or `key_ops`
present and without `"verify"` (§4.3), means the key is not a
verification key — a JWKS document may legitimately publish encryption
keys alongside signing keys, and importing one would let `resolve()`
hand an encryption key to a verifier. Entries declaring neither field
are kept, and snapshot restore does not re-apply the filter (a
snapshot carries no `use` / `key_ops`).

Snapshot export/restore: a single process can carry its fetched keys
across its own restart — `store.exportSnapshot()` returns a detached,
JSON-serializable `{ v: 1, fetchedAtSec, keys }` of JWKs (public keys
for the five asymmetric shapes, the shared secret itself for an `oct`
entry — each tagged with its `kid`), and `JwksKeyStore.restore(snapshot, url)`
(or `store.restoreSnapshot(snapshot)`) rebuilds a store that resolves
offline, with no fetch:

```ts
const persisted = JSON.parse(fs.readFileSync("jwks-snapshot.json", "utf8"));
const store = JwksKeyStore.restore(persisted, "https://gateway.example.com/.well-known/jwks.json");
const result = verifyRequest(signed, { keyResolver: store.resolve }); // works before any refresh()
```

Staleness counts from the snapshot's original `fetchedAtSec` —
restoring never renews freshness, so the caller's refresh loop should
still run. Restore is fail-closed, deliberately stricter than
`refresh()`: a malformed snapshot, an entry carrying private `"d"`
material, an unsupported `kty`, or a kid-less entry (skipped by
`refresh()`, fatal here — a snapshot is this store's own export format,
so a kid-less entry means corrupt data) throws and leaves any existing
snapshot untouched. For an integrity-protected form, use the opt-in
signed envelope instead: `store.exportSignedSnapshot(secret)` wraps
the same snapshot in `{ v: 1, snapshot, mac }`, where `mac` is
HMAC-SHA256 over the canonical JSON of the snapshot (object keys
sorted, so a JSON round-trip that reorders keys still verifies) under
the caller's secret, and `store.restoreSignedSnapshot(envelope,
secret)` rejects a tampered key, a tampered `fetchedAtSec`, or a
wrong secret with the old snapshot untouched — checking authenticity
before snapshot parsing, so a MAC-valid but malformed snapshot still
fails on validation, never partially installs. Either call accepts an
optional expiry — `exportSignedSnapshot(secret, { expiresAt })` or
`{ maxAgeMs, now }` — written into the envelope as `expiresAt` and
covered by the MAC, so a stolen envelope cannot resurrect retired
keys: restore rejects it once `now` is past `expiresAt` (restoring
at exactly `expiresAt` still succeeds), before any snapshot parsing,
and the old snapshot stays untouched; `restoreSignedSnapshot` takes
an optional `{ now }` clock override (unix seconds, default this
store's own clock). An envelope without `expiresAt` never expires.
The snapshot container itself is tabulated field by field under
[JWKS key store snapshot types](#jwks-key-store-snapshot-types)
below, the signed envelope that wraps it under [JWKS signed
snapshot envelope types](#jwks-signed-snapshot-envelope-types), the
six key shapes it can carry under [JWKS snapshot key
types](#jwks-snapshot-key-types) below, and
both option shapes are tabulated field by field under [JWKS signed
snapshot option types](#jwks-signed-snapshot-option-types) below,
including the export-side millisecond `now` versus the
restore-side seconds clock. For a
cold start with no store yet, `JwksKeyStore.fromSignedSnapshot(envelope,
secret, url, opts?)` builds the store and restores the envelope in one
call — the signed counterpart to `JwksKeyStore.restore(snapshot, url)` —
so a process restarting from a persisted signed envelope needs no empty
store as a restore target: `opts` is the new store's configuration
(`fetchImpl`/`ttlSec`/`maxStaleSec`/`now`/…, validated like the
constructor's), its `now` clock also judges the envelope's `expiresAt`,
the endpoint is retained for later `refresh()` calls, and any defect
(tampered envelope, wrong or empty secret, expired envelope, malformed
snapshot, invalid url or options) throws with no store produced. The secret is never
written into the envelope, and the envelope is integrity protection
only, not encryption (the public keys inside are public; an
`oct` entry inside is a shared secret and stays readable — see
[JWKS snapshot key types](#jwks-snapshot-key-types)). Honest
caveats: the *unsigned* snapshot is **not signed** — treat that
persisted form as trusted configuration, since whoever can rewrite it
can substitute their own verification keys — and either form covers
one process across its own restart only; two processes restoring the
same snapshot diverge immediately afterwards. Exporting before any
successful `refresh()` throws rather than persisting a keyless
placeholder, signed or not.

Receiving signed webhooks with Node's `http` server — the receive→verify
chain via `fromNodeRequest`:

```ts
import { createServer } from "node:http";
import { fromNodeRequest, verifyRequest } from "./dist/src/index.js";

const server = createServer((req, res) => {
  const chunks: Buffer[] = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    // IncomingMessage is a stream: the body must be buffered first and
    // passed in — the adapter never reads it. Pass the raw bytes, never a
    // re-serialized object, so the Content-Digest check sees exact bytes.
    const body = Buffer.concat(chunks);
    const result = verifyRequest(fromNodeRequest(req, body), {
      key: gatewayPublicKey, // or keyResolver for keyid-based lookup
    });
    if (!result.ok) {
      res.writeHead(401).end(`bad signature: ${result.code}`);
      return;
    }
    res.writeHead(200).end("ok"); // result.nonce / result.keyId available here
  });
});
```

What `fromNodeRequest` does: rebuilds the absolute URL as
`<scheme>://<host><path>` (the `host` header, port included, is preserved
verbatim), lowercases header names, and joins multi-value headers with
`", "` — the same convention `signRequest`/`getHeader` use. The scheme
defaults to `https` on a TLS socket, `http` otherwise; behind a
TLS-terminating proxy pass `{ scheme: "https" }` explicitly, because signer
and verifier must agree on the exact URL (`@scheme`/`@authority`/`@path`
are covered components). HTTP/2 (Node's `http2` compatibility API)
carries no `host` header: the host falls back to the `:authority`
pseudo-header and the scheme to `:scheme` (an h2c socket is never TLS,
so without it the scheme would misread as `http`); an explicit
`{ scheme }` option still wins over `:scheme`. Pseudo-headers are
transport framing, not HTTP fields, so they are stripped from the
normalized headers map — a covered component never resolves against
`:method` / `:path` / `:authority` / `:scheme` as a header. Missing
`method`/`url`/`host` (and `:authority` as the HTTP/2 fallback) throws a
configuration `Error` instead of silently defaulting. The effective
scheme must be `http` or `https` (case-insensitive): an empty, `ftp`, or
otherwise non-HTTP `{ scheme }` option or `:scheme` pseudo-header throws
the same kind of configuration `Error` before the URL is assembled, so a
signature is never built or verified over a non-HTTP scheme. The adapter also
carries the message's trailers into `RequestLike.trailers` (from
`req.rawTrailers` when present, else `req.trailers`; names lowercased,
multi-values joined with `", "` — the header conventions), so covered
`;tr` components verify on a real server; note trailers only exist on
chunked messages and are complete only after the request's `end`
event, which is when the example above calls the adapter. A message
with no trailers produces no `trailers` field at all.

Receiving signed requests in a fetch-style server — the same chain via
`fromFetchRequest`:

```ts
import { fromFetchRequest, verifyRequest } from "./dist/src/index.js";

// A fetch-style handler (undici / WinterCG / edge runtime) receives a
// standard Request instead of an http.IncomingMessage:
async function handler(req: Request): Promise<Response> {
  // A fetch body is a one-shot stream: read it first and pass the
  // bytes in — the adapter never consumes req.body itself.
  const body = Buffer.from(await req.arrayBuffer());
  const result = verifyRequest(fromFetchRequest(req, body), {
    key: gatewayPublicKey,
  });
  if (!result.ok) {
    return new Response(`bad signature: ${result.code}`, { status: 401 });
  }
  return new Response("ok"); // result.nonce / result.keyId available here
}
```

What `fromFetchRequest` does: takes the absolute `Request.url`
verbatim (the port in `https://api.example.com:8443/…` survives, so a
covered `@authority` binds exactly what the signer signed), lowercases
header names and joins multi-value headers with `", "` (the same
convention as `fromNodeRequest`), and passes the already-read body
through untouched (a `Uint8Array` body is copied into a `Buffer`; a
string or `Buffer` passes through as-is). A `Request` always carries an
absolute URL, so there is no scheme inference — an absolute URL with
no host, or one that does not parse, throws a configuration `Error`
instead of silently defaulting. The absolute URL's scheme must be
`http` or `https` (case-insensitive, so `HTTPS://…` is accepted and its
`@scheme` resolves to `https`); any other scheme throws the same kind of
configuration `Error` before verification. An origin-form path (`/v1/charge`, as a
test double might carry) is rebuilt as `http://<host><path>` from the
`host` header, the `fromNodeRequest` convention; without a `host`
header that throws too. A fetch `Request` carries no trailers, so the
resulting `RequestLike` never gains a `trailers` field and a covered
`;tr` component cannot verify through this adapter — use
`fromNodeRequest` when trailers matter. The input shape behind this —
`FetchRequestLike`'s three fields, the missing-value fail-fast, the
origin-form rebuild, and the header grouping rules — is tabulated
with the adapter option types below.

The same receive→verify chain as a ready-made handler — use
`createVerifiedHandler` instead of hand-rolling the buffer→adapt→verify→401
steps, so a missed step cannot let an unverified request into the business
logic:

```ts
import { createServer } from "node:http";
import { createVerifiedHandler } from "./dist/src/index.js";

// The business handler only ever runs for a verified request: it gets
// the raw Node pair plus the VerifyResult (result.keyId / result.alg /
// result.nonce / result.created are available for logging and audit).
const server = createServer(
  createVerifiedHandler(
    { key: gatewayPublicKey }, // any VerifyOptions: key, keyResolver, …
    (req, res, result) => {
      res.writeHead(200).end("ok");
    },
    { maxBodyBytes: 1_048_576 }, // default cap; a larger body gets 413
  ),
);
```

What the wrapper does per request: it streams the body into memory up to
`maxBodyBytes` (default 1 MiB, `DEFAULT_MAX_BODY_BYTES`); past the cap it
stops reading, answers 413 `{ error: "request body too large", code:
"BODY_TOO_LARGE" }`, and never calls the key resolver. It then runs
`fromNodeRequest` + `verifyRequest` — or `verifyAllLabels` when the
opt-in `verifyAllLabels` is set (see below); a verification failure is answered 401
with exactly `{ error: "signature verification failed", code }` — the
`VerifyResult.code` (`SIGNATURE_MISMATCH`, `EXPIRED`,
`MISSING_SIGNATURE_INPUT`, …), no `reason`, no stack, no key material —
and the business handler is never called. A request that cannot even be
adapted (missing method/url/host) gets 400 `MALFORMED_REQUEST`; a
misconfigured `verifyOpts` throws at handler-creation time instead (see
below) — the per-request 500 `INTERNAL_ERROR` only remains as
defense-in-depth, e.g. if the caller mutates the `verifyOpts` object after
creation. Honest limits: TLS is the caller's job, the body is held in
memory up to the cap, and replay protection still needs an opt-in
`VerifyOptions.replayCache` (see SECURITY.md).

When the signing key lives behind an async lookup, use
`createVerifiedHandlerAsync` instead — the same loop with the key
lookup awaited (`verifyRequestAsync`, or `verifyAllLabelsAsync` when
`verifyAllLabels` is set), so a JWKS endpoint fetched on demand, a
Vault, or a KMS can be handed to the handler directly:

```ts
import { createVerifiedHandlerAsync } from "./dist/src/index.js";

const server = createServer(
  createVerifiedHandlerAsync(
    {
      keyResolver: async (keyId) => (await vault.getKey(keyId)) ?? undefined,
      now: Math.floor(Date.now() / 1000),
    },
    (req, res, result) => {
      res.writeHead(200).end("ok");
    },
  ),
);
```

The single-label `verifyOpts` is a `VerifyOptionsAsync` and
`opts.verifyAllLabels` an `Omit<VerifyAllOptionsAsync, "label">`; a
synchronous resolver keeps working here unchanged. The 400/401/413
mapping, the freshness window, `requiredComponents`, the creation-time
validation (errors name `createVerifiedHandlerAsync`), and the opt-in
response signing are all identical to the sync factory — response
signing stays synchronous, only the request-side key lookup is
awaited — and a resolver that throws, or resolves to a value that is
not a `KeyObject`, is contained to `VERIFICATION_ERROR` without its
error text, exactly as `verifyRequestAsync` documents it. There is no
timeout on the resolver: bound its latency in your own layer (see
SECURITY.md). See the "Async verification" section above for the
underlying entry points. The CLI demo (`npm run demo`) closes with
a segment for this factory: the same counting async resolver
through a keyid rotation over a real loopback Node `http` server
— the old keyid's signed request reaches the business handler,
the new keyid's does after the rotation, the retired old keyid
is refused with `KEY_RESOLUTION_FAILED`, a one-byte body tamper
is refused with `BODY_DIGEST_MISMATCH`, an over-large body is
refused with `BODY_TOO_LARGE` before any verification, and an
expired request is refused with `EXPIRED`.

The `verifyOpts` are validated when the handler is built, at the same
level as the `maxBodyBytes` check: a dry-run `verifyRequest` over a
synthetic unsigned request exercises every configuration check the
verifier runs (key selection, candidate lists, freshness windows, header
limits, required components, allowed algorithms, Structured Field types,
clock options), and a verifier with no key source at all is rejected with
the same wording `verifyRequest` uses. A misconfiguration throws
`createVerifiedHandler: invalid verifyOpts: …` at creation, never on the
first live request. The dry run has no side effects: it never calls the
key resolver and never fetches (a JWKS store stays untouched until a real
request needs a key).

Multi-label verification — a dual-signed webhook (a merchant signature
plus a payment-gateway signature on the same request) is received
through the same handler with opt-in `verifyAllLabels` (exactly
`VerifyAllOptions` minus `label` — per-label keys, resolvers,
candidate lists, and pins work as `verifyAllLabels` documents them):

```ts
const server = createServer(
  createVerifiedHandler(
    { key: gatewayPublicKey }, // still required and validated, but unused per request in this mode
    (req, res, result) => {
      // The result is an aggregate: ok is true, label is "" (no single
      // label owns it), and result.perLabelResults carries each label's
      // own VerifyResult in wire order, for logging and audit.
      res.writeHead(200).end("ok");
    },
    {
      verifyAllLabels: {
        keys: { merchant: merchantPublicKey, gateway: gatewayPublicKey },
        requiredLabels: ["merchant", "gateway"],
      },
    },
  ),
);
```

Every label must pass before the business handler runs: with
`requiredLabels` set, a missing required label is a 401
`MISSING_REQUIRED_LABEL`; without it, every label present on the wire
must pass, and a request carrying no signature at all is a 401
`MISSING_SIGNATURE_INPUT` — an unsigned request never slips through
an empty-results pass. A failure is answered 401 with exactly
`{ error: "signature verification failed", code }`, where `code` is
the first failing label's code, the same body shape as the
single-label path. A `requiredLabels` subset is a real policy choice:
list only the signatures you depend on — a label left out of the list
is not checked at all, and an empty `requiredLabels` array is rejected
at handler creation (omit the field to require every label on the
wire). The multi-label options are validated at handler-creation time
by a dry run over a synthetic signed request — the unsigned dry run
cannot reach the per-label map checks, because `verifyAllLabels`
returns early for a request with no `signature-input` header — so a
bad per-label key, resolver, candidate list, or pin throws
`createVerifiedHandler: invalid verifyAllLabels: …` when the handler
is built, never on the first live request. Honest limits: two labels
do not prove two independent signers — if both keys come from the same
holder, the handler cannot tell — and multi-signature is not key
distribution (see SECURITY.md).

Opt-in response signing — the other half of mutual authentication: pass
`signResponse` and the wrapper signs the business handler's response
before it is sent, bound to the request it just verified:

```ts
const server = createServer(
  createVerifiedHandler(
    { key: gatewayPublicKey },
    (req, res, result) => {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true }));
    },
    {
      signResponse: {
        key: merchantPrivateKey, // this side's response-signing key
        alg: "ed25519",
        keyId: "merchant-key",
        coveredComponents: ["@status", "@method;req"], // bind the response to the request it answers
      },
    },
  ),
);
```

`signResponse` takes exactly the `signResponse` options, minus
`request` — the wrapper supplies the request it just verified, so a
covered `;req` component (e.g. `@method;req`) resolves against it and
the response signature cannot be transplanted onto a different
request. Without it the response is sent exactly as the handler wrote
it. The options are validated at handler-creation time (a bad key
shape, alg, or label throws when the handler is built, never on the
first live request) by a dry-run sign; only a covered header the
handler sets per response is forgiven there. The response is buffered
in full until the handler ends it — `writeHead` / `write` /
`flushHeaders` are held, not sent — then signed and flushed in one go;
a signing failure at request time (e.g. a covered header the handler
did not set) is answered 500 `INTERNAL_ERROR` with nothing unsigned
on the wire, and the wrapper's own 400/401/413/500 rejections are never
signed. Leave `created` / `expires` / `nonce` unset unless you rotate
them: the same options sign every response, so a pinned `created` ages
out of the verifier's freshness window and a pinned `nonce` repeats on
every response. See SECURITY.md for the key-custody limit.

For a dual-signed response — the merchant signature plus the payment
gateway's on the same response — pass `signResponses` instead, one
entry per label, in the order they should appear on the wire:

```ts
const server = createServer(
  createVerifiedHandler(
    { key: gatewayPublicKey },
    (req, res, result) => {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true }));
    },
    {
      signResponses: [
        { key: merchantPrivateKey, alg: "ed25519", keyId: "merchant-key", label: "merchant" },
        { key: gatewaySecret, alg: "hmac-sha256", keyId: "gateway-key", label: "gateway" },
      ],
    },
  ),
);
```

The first entry is signed with `signResponse`, each later entry is
appended with `addResponseSignature`, and every entry gets the
just-verified request attached as `request`, so a covered `;req`
component binds each label to it. `signResponses` is mutually
exclusive with `signResponse` (both set throws when the handler is
built); an empty array throws, and two entries with the same label
(an omitted label counts as `"sig1"`) throw too. Each entry is
validated at creation by the same dry-run sign, and a failure in any
label at request time is answered 500 `INTERNAL_ERROR` with nothing
on the wire — including the labels that signed fine. Verify the
result with `verifyAllResponseLabels` (per-label keys, `requiredLabels`
to fail closed on a stripped co-signature). Two labels are not proof
of two signers — see SECURITY.md.

Fetch servers — the same receive→verify chain as a ready-made handler
for WinterCG / edge runtimes, where the handler receives a standard
`Request` instead of an `IncomingMessage`. `createVerifiedFetchHandler`
is the fetch twin of `createVerifiedHandler`: same options
(`maxBodyBytes`, `verifyAllLabels`, `signResponse`, `signResponses`),
same 400/401/413/500 answers, but it returns `(req: Request) =>
Promise<Response>`:

```ts
// An edge function, a WinterCG service worker, an undici-based server:
// the runtime calls this with the incoming Request and sends back the
// returned Response — no Node http server involved.
const verifiedFetchHandler = createVerifiedFetchHandler(
  { key: gatewayPublicKey }, // any VerifyOptions: key, keyResolver, …
  async (req, result) => {
    // The business handler only ever runs for a verified request: it
    // gets the received Request plus the VerifyResult (result.keyId /
    // result.alg / result.nonce / result.created are available for
    // logging and audit).
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  },
  { maxBodyBytes: 1_048_576 }, // default cap; a larger body gets 413
);
```

What the wrapper does per request: it streams the body through the
request's reader up to `maxBodyBytes` (default 1 MiB,
`DEFAULT_MAX_BODY_BYTES`); past the cap it cancels the reader, answers
413 `{ error: "request body too large", code: "BODY_TOO_LARGE" }`, and
never calls the key resolver. It then runs `fromFetchRequest` +
`verifyRequest` — or `verifyAllLabels` when the opt-in
`verifyAllLabels` is set (same semantics as the Node handler: every
label must pass, an unsigned request is a 401
`MISSING_SIGNATURE_INPUT`, the first failing label's code is the 401
code); a verification failure is answered 401 with exactly
`{ error: "signature verification failed", code }` — no `reason`, no
stack, no key material — and the business handler is never called. A
request that cannot even be adapted (missing method/url/host) gets 400
`MALFORMED_REQUEST`; a misconfigured `verifyOpts` throws at
handler-creation time (`createVerifiedFetchHandler: invalid verifyOpts:
…`). With opt-in `signResponse` / `signResponses` the wrapper reads
the handler's `Response` in full, signs it bound to the request it
just verified, and returns a fresh `Response` with the same status,
headers, and body plus the signature headers — a signing failure at
request time, or a business handler that throws, is answered 500
`INTERNAL_ERROR` with nothing unsigned returned. Honest limits: TLS
is the caller's job, the body is held in memory up to the cap, a fetch
`Request` carries no trailers so a covered `;tr` component cannot
verify through this handler (use `createVerifiedHandler` when trailers
matter), and the request body stream is consumed by verification — the
`Request` the business handler receives cannot be re-read for its body
(see SECURITY.md).

When the signing key lives behind an async lookup, use
`createVerifiedFetchHandlerAsync` instead — the same loop with the key
lookup awaited (`verifyRequestAsync`, or `verifyAllLabelsAsync` when
`verifyAllLabels` is set), so a JWKS endpoint fetched on demand, a
Vault, or a KMS can be handed to the fetch handler directly. The
single-label `verifyOpts` is a `VerifyOptionsAsync` and
`opts.verifyAllLabels` an `Omit<VerifyAllOptionsAsync, "label">`; a
synchronous resolver keeps working here unchanged. The 400/401/413/500
mapping, the creation-time validation (errors name
`createVerifiedFetchHandlerAsync`), and the opt-in response signing
are all identical to the sync factory — response signing stays
synchronous, only the request-side key lookup is awaited — and a
resolver that throws, or resolves to a value that is not a `KeyObject`,
is contained to `VERIFICATION_ERROR` without its error text. There is
no timeout on the resolver: bound its latency in your own layer (see
SECURITY.md).

The shapes behind the Node verified-handler factories
(`createVerifiedHandler` / `createVerifiedHandlerAsync`) — the
handler callback, the option bags, and the response types the
signing paths exchange. The fetch twins carry the same four option
keys under their own names (`CreateVerifiedFetchHandlerOptions` /
`CreateVerifiedFetchHandlerOptionsAsync`, with a
`VerifiedFetchHandler` callback of `(req: Request, result:
VerifyResult) => Response | Promise<Response>`); the field rules
below apply to them unchanged, with the fetch wrapper returning a
fresh `Response` instead of flushing a buffered `ServerResponse`:

| Type | Shape | Notes |
| --- | --- | --- |
| `VerifiedRequestHandler` | `(req: IncomingMessage, res: ServerResponse, result: VerifyResult) => void` | The business handler. `result.ok` is always `true` here — a failed verification is answered 401 by the wrapper and never reaches this callback. In multi-label mode the result is an aggregate: `label` is empty and `result.perLabelResults` carries each label's own `VerifyResult` in wire order. |
| `CreateVerifiedHandlerOptions` | `maxBodyBytes?: number`, `signResponse?: VerifiedHandlerSignResponseOptions`, `signResponses?: VerifiedHandlerSignResponseOptions[]`, `verifyAllLabels?: Omit<VerifyAllOptions, "label">` | The `opts` bag of `createVerifiedHandler`. Field rules below. |
| `CreateVerifiedHandlerOptionsAsync` | `Omit<CreateVerifiedHandlerOptions, "verifyAllLabels">` plus `verifyAllLabels?: Omit<VerifyAllOptionsAsync, "label">` | The `opts` bag of `createVerifiedHandlerAsync`, whose `verifyOpts` is a `VerifyOptionsAsync`. Only the multi-label verifier's shape changes — per-label `keyResolvers` may be asynchronous; `maxBodyBytes`, `signResponse`, and `signResponses` keep their sync meaning, and response signing stays synchronous. |
| `VerifiedHandlerSignResponseOptions` | `Omit<SignResponseOptions, "request">` | Everything `signResponse` takes except `request` — the wrapper supplies the request it just verified, so covered `;req` components bind the response signature to it. |

Field rules for the option bags:

- `maxBodyBytes` defaults to `DEFAULT_MAX_BODY_BYTES` (1,048,576
  bytes, 1 MiB). It must be a positive integer; anything else throws
  a configuration `Error` at handler-creation time, never per
  request. A body larger than the cap is rejected with 413 before
  any verification runs — the key resolver is never called — and a
  body exactly at the cap still verifies.
- `signResponse` and `signResponses` are mutually exclusive: both
  set throws when the handler is built. `signResponses` signs once
  per entry in array order (the first entry with `signResponse`,
  each later entry appended with `addResponseSignature`); an empty
  array throws, and two entries with the same label — an omitted
  label counts as `"sig1"` — throw at creation. Every entry is
  validated at creation by a dry-run sign. With either option set,
  the handler's response is buffered in full, signed, and flushed
  in one go; a signing failure at request time is answered 500
  `INTERNAL_ERROR` with nothing unsigned on the wire, and the
  wrapper's own 401/400/413/500 rejections are never signed. Leave
  `created` / `expires` / `nonce` unset unless you rotate them:
  the same options sign every response, so a pinned `created` ages
  out of the verifier's freshness window and a pinned `nonce`
  repeats.
- `verifyAllLabels` is `VerifyAllOptions` minus `label` — there is
  no single label to verify, and the per-label maps (`keys`,
  `keyResolvers`, `candidateKeysByLabel`, `expectedKeyIds`,
  `expectedTags`, `requiredLabels`, …) work exactly as
  `verifyAllLabels` documents them. Every label must pass before
  the business handler runs: a missing required label is a 401
  `MISSING_REQUIRED_LABEL`, a request carrying no signature at all
  is a 401 `MISSING_SIGNATURE_INPUT`, and a failure's 401 `code`
  is the first failing label's `VerifyResult.code`. The
  `verifyOpts` argument is still required and still validated at
  creation time, but it is not consulted per request while this
  option is set. An empty `requiredLabels` array is rejected at
  creation — omit the field to require every label present on the
  wire.

The response types the signing and verifying paths exchange:

| Type | Fields | Notes |
| --- | --- | --- |
| `HttpResponseLike` | `status: number`, `headers: Record<string, string \| string[] \| undefined>`, `body?: string \| Buffer \| Uint8Array \| undefined`, `trailers?: Record<string, string \| string[] \| undefined> \| undefined` | The input shape `signResponse` and `verifyResponse` accept. Header names are case-insensitive and multi-value fields are arrays, the `RequestLike` conventions; `trailers` is consulted only by covered `;tr` components. |
| `SignedHttpResponse` | `status: number`, `headers: Record<string, string>`, `body?: string \| Buffer \| Uint8Array \| undefined`, `trailers?: Record<string, string \| string[] \| undefined>`, `coveredComponents?: string[]` | The output shape: the input response with `Signature-Input` / `Signature` attached (and `Content-Digest` when the body is covered). The input response is not mutated, and `body` / `trailers` appear only when the input carried them. |
| `IncomingResponseLike` | `statusCode?: number \| undefined`, `headers: Record<string, string \| string[] \| undefined>`, plus inherited `trailers?: Record<string, string \| string[] \| undefined> \| undefined` and `rawTrailers?: string[] \| undefined` from `IncomingTrailersLike` | The `IncomingMessage` fields `fromNodeResponse` actually reads. A real `http.IncomingMessage` satisfies it, and plain test doubles do too, without importing `node:http`. `statusCode` is the field a covered `@status` binds; a non-empty `rawTrailers` takes precedence over `trailers` because it is the lossless form, and the normalized output lowercases trailer names exactly like headers. |

Reading rules for the response shapes:

- Input headers may carry arrays and `undefined` values;
  `SignedHttpResponse` headers are narrowed to
  `Record<string, string>` — after signing, every header value is
  a single string.
- `coveredComponents` is the list actually written to
  `signature-input`, as a detached copy: read it to audit what
  the signature covers instead of parsing the header a second
  time. It is typed optional, and on `signResponse` output it
  carries that signature's list; after `addResponseSignature` it
  is the appended signature's own list, not the merged list of
  both labels.
- The plain-object side names the status `status`; the Node side
  names it `statusCode`. `fromNodeResponse` bridges the two, so a
  covered `@status` binds the same code on both sides.

Verifying signed *responses* with a Node `http` client — the
receive→verify chain via `fromNodeResponse`:

```ts
import { get } from "node:http";
import { fromNodeResponse, verifyRequest } from "./dist/src/index.js";

// The request the client actually sent — the response signature can be
// bound to it (see ";req" below), so keep it around.
const request = { method: "GET", url, headers: { host } };

get(url, (res) => {
  const chunks: Buffer[] = [];
  res.on("data", (c) => chunks.push(c));
  res.on("end", () => {
    // A response has no method/url of its own: they describe the request
    // it answers, so they come from `opts.request` (attached as
    // RequestLike.request, enabling covered ";req" components such as
    // "@method";req) or from an explicit `opts.method` + `opts.url` pair.
    const result = verifyRequest(fromNodeResponse(res, Buffer.concat(chunks), { request }), {
      key: gatewayPublicKey,
      requiredComponents: ["@status"], // insist the signer bound the status
    });
    if (!result.ok) {
      throw new Error(`bad gateway signature: ${result.code}`);
    }
  });
});
```

What `fromNodeResponse` does: takes the response `statusCode` (a covered
`@status` binds it; a missing `statusCode` throws a configuration `Error`
instead of silently defaulting, and so does a non-integer or out-of-range
(100-599) one — a string `"200"` would otherwise verify as status 200,
while `signResponse`/`verifyResponse` reject non-integer statuses outright),
lowercases header names and joins
multi-value headers with `", "` (the same convention as
`fromNodeRequest`), passes the buffered body through untouched, and
carries trailers into `RequestLike.trailers` (from `res.rawTrailers`
when present, else `res.trailers`). On a real client the trailers are
complete only after the response's `end` event — which is when the
example above calls the adapter.

Verifying signed *responses* with the global `fetch` API — the
receive→verify chain via `fromFetchResponse`:

```ts
import { fromFetchResponse, verifyRequest } from "./dist/src/index.js";

// The request the client actually sent — the response signature can be
// bound to it (see ";req" below), so keep it around.
const request = { method: "GET", url, headers: { host } };

const res = await fetch(url);
// A fetch body is a one-shot stream and verification needs the exact
// raw bytes, so read it first and pass the bytes in — the adapter
// never consumes res.body itself.
const body = Buffer.from(await res.arrayBuffer());
const result = verifyRequest(fromFetchResponse(res, body, { request }), {
  key: gatewayPublicKey,
  requiredComponents: ["@status"], // insist the signer bound the status
});
if (!result.ok) {
  throw new Error(`bad gateway signature: ${result.code}`);
}
```

What `fromFetchResponse` does: takes the response `status` (a covered
`@status` binds it; a missing status throws a configuration `Error`
instead of silently defaulting, and so does a non-integer or out-of-range
(100-599) one — the same boundary rule as `fromNodeResponse`), lowercases
header names and joins
multi-value headers with `", "` (the same convention as
`fromNodeResponse`), passes the already-read body through untouched (a
`Uint8Array` body is copied into a `Buffer`; a string or `Buffer` passes
through as-is), and takes the triggering request from `opts.request`
(attached as `RequestLike.request`, enabling covered `;req` components)
or from an explicit `opts.method` + `opts.url` pair. A fetch `Response`
carries no trailers, so the resulting `RequestLike` never gains a
`trailers` field and a covered `;tr` component cannot verify through
this adapter — use `fromNodeResponse` when trailers matter.

The option bags behind the four adapters. `fromFetchRequest` takes
none — its `(req, body)` signature has no options parameter, because a
fetch `Request` already carries the absolute URL the scheme and host
come from. The other three adapters each take one options type, and
the body is never among the options: it is the second positional
argument on every adapter, and trailers are read from the message
itself (the Node adapters) or never exist (the fetch adapters) — no
option field overrides either.

`FetchRequestLike` — the `req` of `fromFetchRequest(req, body?)`. A
real fetch `Request` satisfies it as-is (`Request.method` and
`Request.url` are always set, and `Request.headers` is a `Headers`
instance, which iterates as `[name, value]` pairs); a test double
only needs the same three fields. Fields beyond the three are never
read — `req.body` in particular is not consumed, because the body is
the second positional argument:

| Field | Default when absent | Rules |
| --- | --- | --- |
| `method?: string` | None — a missing method fails | Optional in the type only so a missing value fails fast instead of silently defaulting: `undefined` or `""` throws `fromFetchRequest: req.method is missing`. Presence is the only check; the value is otherwise taken verbatim (never case-folded or trimmed), so it must be the method actually sent. A real `Request.method` is always set, so this only bites hand-built doubles. |
| `url?: string` | None — a missing URL fails | The same fail-fast shape: `undefined` or `""` throws `fromFetchRequest: req.url is missing`. An absolute-form URL (a `scheme://` prefix, as a real `Request` always carries) passes through verbatim, port included, after three checks: the raw authority must be non-empty (`https:///v1/charge` throws `fromFetchRequest: req.url has no host — @authority verification needs a host`, rather than letting URL parsing promote `v1` to the host), the URL must parse (`… is not a valid absolute URL, got …`), and its scheme must be `http` or `https`, case-insensitive (`fromFetchRequest: req.url scheme must be "http" or "https", got "ftp"`). Anything without a `scheme://` prefix is treated as an origin-form path and rebuilt as `http://<host><path>` — the path appended verbatim, the host read from the normalized `host` header (so the header name's case does not matter), and a missing or empty `host` throws `fromFetchRequest: cannot rebuild the request URL without a host header`. The rebuilt scheme is always `http`: this adapter has no scheme option, so behind a TLS-terminating proxy pass the absolute public URL instead of an origin-form path. |
| `headers: Iterable<[string, string]>` | Required | `[name, value]` pairs in iteration order. A real `Headers` instance, a literal array of pairs, and any other iterable of pairs (a generator included) are equivalent — there is no dependency on the DOM `Headers` type. A `null`, missing, plain-record, or string value throws `fromFetchRequest: headers must be an iterable of [name, value] pairs` (a string is iterable, but its entries are characters, not pairs). Entries are grouped by lowercased name in first-seen order, and every group — singletons included — is combined with `joinHeaderValues`: each value trimmed, then joined with `", "`. |

Reading rules for `FetchRequestLike`:

- Guard order: the `req` shape guard first (`fromFetchRequest: req
  must be an object` for a `null`, non-object, or array `req`), then
  the headers-iterable guard, then the `method` and `url` presence
  checks, then header normalization, then the URL branch — so a bad
  `headers` value is reported before a missing `method`, and the
  origin-form rebuild reads the already-normalized `host` header.
- `set-cookie` is the one grouping exception to keep in mind: a real
  `Headers` instance combines repeated fields itself but yields
  `set-cookie` as separate entries, and the adapter then groups and
  joins those entries like any other field. Two cookies therefore
  join into one string that cannot be split back into the original
  cookies (a `Set-Cookie` value contains commas of its own) — cover
  `set-cookie` only when it carries a single value.
- The adapted result never gains a `trailers` field (a fetch
  `Request` carries no trailers), so a covered `;tr` component
  cannot verify through this adapter; the body rules are the shared
  ones below (a `Uint8Array` body is copied into a `Buffer`, a
  string or `Buffer` passes as-is, an omitted body stays
  `undefined`).

```ts
// A hand-built double needs no Headers instance — literal pairs and an
// origin-form path adapt exactly like a real Request would:
fromFetchRequest(
  {
    method: "POST",
    url: "/v1/charge",
    headers: [
      ["host", "api.example.com:8443"],
      ["x-tenant", "acme"],
      ["X-Tenant", "globex"],
    ],
  },
  body,
);
// → url "http://api.example.com:8443/v1/charge",
//   headers { host: "api.example.com:8443", "x-tenant": "acme, globex" }
```

`FromNodeRequestOptions` — the `opts` of `fromNodeRequest(req, body,
opts?)`:

| Field | Default when absent | Rules |
| --- | --- | --- |
| `scheme?: string` | The `:scheme` pseudo-header when present; else `"https"` when `req.socket.encrypted` is exactly `true`, else `"http"` | An explicit value wins over both fallbacks. Case-insensitive and lowercased into the rebuilt URL (`"HTTPS"` rebuilds as `https://…`), but never trimmed — `" https"` is rejected. Only `http` / `https` pass: an empty string, `"ftp"`, or a non-string from a JS caller throws `fromNodeRequest: scheme must be "http" or "https", got …` before the URL is assembled. Set it explicitly behind a TLS-terminating proxy, where the socket Node sees is plain HTTP but the signer signed the public `https` URL. |

Reading rules for `scheme`:

- The check runs even when `req.url` is already absolute-form: the
  URL then passes through verbatim (the option does not rewrite its
  scheme), but a non-HTTP option still throws, and the `host` /
  `:authority` requirement is enforced first either way.
- An empty `:scheme` pseudo-header does not fall back to the socket
  inference — it reaches the same check and throws. The socket
  inference itself only ever yields `http` or `https`, so only the
  option and the pseudo-header can trip the check.

`FromNodeResponseOptions` — the `opts` of `fromNodeResponse(res,
body, opts?)`. A response has no method or URL of its own, so the
options name the request it answers:

| Field | Default when absent | Rules |
| --- | --- | --- |
| `request?: RequestLike` | None — fall through to the `method` + `url` pair | The request actually sent. Supplies the adapted `method` / `url` and is attached unchanged as `RequestLike.request` (the same object), so covered `;req` components resolve against it and bind the response signature to that request. Takes precedence over the pair: when `request` is present (not `undefined`), `method` / `url` are ignored entirely and not even type-checked. A `null`, array, or non-object `request` throws `fromNodeResponse: opts.request must be an object`. Its `method` / `url` are trusted as a `RequestLike` and not re-type-checked, but a missing or empty `method` or `url` on it still fails with the cannot-determine error below. |
| `method?: string` | None | Explicit request method, used only when `request` is absent; must be paired with `url`. A provided non-string throws `fromNodeResponse: opts.method must be a non-empty string, got …`; an empty string is left to the cannot-determine check. Taken verbatim — never parsed, case-folded, or trimmed — so it must be the method actually sent. |
| `url?: string` | None | Explicit request URL, paired with `method`; the same string rule, with the error naming `opts.url`. Also verbatim and unparsed: the adapter does not check that it is an absolute URL, so pass the URL actually sent. |

`FromFetchResponseOptions` — the `opts` of `fromFetchResponse(res,
body, opts?)`. The first three fields carry the same shapes and
rules as their `FromNodeResponseOptions` counterparts, with
`fromFetchResponse` in the error messages:

| Field | Default when absent | Rules |
| --- | --- | --- |
| `request?: RequestLike` | None — fall through to the pair | As `FromNodeResponseOptions.request`: supplies `method` / `url`, attached unchanged as `RequestLike.request` for `;req` binding, takes precedence over the pair (which is then not type-checked), `null` / array / non-object throws `fromFetchResponse: opts.request must be an object`, and a missing or empty bound `method` / `url` still lands on the cannot-determine error. |
| `method?: string` | None | As `FromNodeResponseOptions.method`: pair-only, non-string throws `fromFetchResponse: opts.method must be a non-empty string, got …`, empty string falls to the cannot-determine check, value taken verbatim. |
| `url?: string` | None | As `FromNodeResponseOptions.url`: pair-only, same string rule naming `opts.url`, value verbatim and unparsed. |
| `finalUrl?: string` | The triggering request's URL (from `request` or the pair) | The URL the response was actually fetched from — the post-redirect landing URL, as `Response.url` reports it. When provided it replaces the adapted message's `url` (over `request.url` or the pair's `url`), so the message records where the response came from; the `method` is unchanged and the `;req` binding is untouched — covered `;req` components still resolve against `opts.request`, the request actually sent. Type-guarded even when a `request` is bound: a non-string throws `fromFetchResponse: opts.finalUrl must be a non-empty string, got …`, an empty string falls to the cannot-determine check, and a `finalUrl` with no method source (no `request`, no pair) still cannot determine the request. The value is not parsed or validated as a URL — pass `Response.url`, not a hand-typed string. |

Shared rules for the two response option bags:

- With neither `request` nor a complete `method` + `url` pair, the
  adapter throws `<adapter>: cannot determine the request this
  response answers — pass opts.request, or the opts.method +
  opts.url pair`. One half of the pair alone lands on the same
  error.
- The pair path attaches no `request`, so a covered `;req`
  component has nothing to resolve against and verification fails
  with `SIGNATURE_BASE_BUILD_FAILED`. Use `opts.request` whenever
  the signer may cover `;req` components:

  ```ts
  // Pair form, when the sent request object is gone but its method
  // and URL are known — no ;req binding is possible on this path:
  fromNodeResponse(res, body, { method: "GET", url });
  // Fetch form after redirects: keep the ;req binding on the sent
  // request, record where the response actually came from:
  fromFetchResponse(res, body, { request, finalUrl: res.url });
  ```

- Guard order: the message / headers shape guards run first, then
  the status check (missing, non-integer, or out of the 100–599
  range), then the `request` / pair type guards, then `finalUrl`
  (fetch only), then the cannot-determine check — so a status
  error wins over a bad option type.
- The `opts` bag itself is unguarded: an omitted bag and a `null`
  bag behave identically (the scheme fallback on
  `fromNodeRequest`, the cannot-determine error on the response
  adapters), and unknown extra fields are ignored at runtime.

Body and trailers, for completeness: the body is the second
positional argument on every adapter — passed through untouched by
the Node adapters, and by the fetch adapters with a `Uint8Array`
copied into a `Buffer` (a string or `Buffer` passes as-is).
Trailers come from the message (`rawTrailers` when non-empty, else
`trailers`, names lowercased) on the Node adapters, and the fetch
adapters' result never gains a `trailers` field.

Client one-call: `verifiedFetch` — sign the request, fetch it, verify
the signed response, in one call (the client twin of
`createVerifiedHandler`):

```ts
import { verifiedFetch } from "./dist/src/index.js";

const { response, body, verifyResult } = await verifiedFetch(
  "https://gateway.example/v1/settlement",
  { method: "POST", headers: { "content-type": "application/json" }, body: REQ_BODY },
  {
    sign: { keyId: "client-key", alg: "ed25519", key: clientPrivateKey },
    verify: { key: gatewayPublicKey },
  },
);
// `verifyResult.ok` is always true here: a failed verification throws
// `VerifyError` (same code/reason/label fields as
// `verifyRequestOrThrow`) instead of returning. A non-2xx response is
// still verified and returned, never rejected on status alone.
```

`opts.sign` is exactly the `signRequest` options, `opts.verify` exactly
the `verifyResponse` options minus `request` — the helper anchors
`;req` components to the request it just signed, so a peer covering
`"@method";req` binds its response signature to that request and the
caller never passes a `request` (a caller-supplied one is a
configuration error). `opts.fetchImpl` injects a transport (defaults to
the global `fetch`); `opts.maxBodyBytes` caps the response body
(default `DEFAULT_MAX_BODY_BYTES`, 1 MiB, the same value as
`createVerifiedHandler`) — an over-long body is rejected before any
verification runs, never truncated into a digest check. Redirects are
not followed by default: `opts.redirect` defaults to `"error"`, so a
3xx makes the fetch reject instead of silently carrying the signed
request headers to another origin; pass `"follow"` to allow following
or `"manual"` to receive the 3xx response itself for verification, and
`allowCrossOriginRedirect: true` to also accept a followed redirect
that lands on a different origin — without it, a response whose final
URL has a different origin than the requested URL is refused before
any verification runs. Pass `opts.maxRedirects` with `"follow"` to
cap how many hops the helper follows itself: it passes `"manual"` to
the fetch implementation and walks the chain hop by hop, rejecting
with `verifiedFetch: redirect limit exceeded after <n> redirect(s) —
…` once the cap is hit instead of silently truncating the chain —
the same signed request is re-sent unchanged to each hop, and
verification still anchors on the request this call signed. A 3xx
with no `location` header, or one whose `location` cannot be parsed,
ends the chain and is verified as the final response; a
`maxRedirects` passed with `"error"` or `"manual"` is a
configuration error, and omitting it keeps the implementation's own
limit (the default fetch follows up to 20). A configured `timeoutMs`
bounds the whole redirect chain, not each hop. The result exposes
that final URL as `finalUrl` (the requested URL when no redirect
was followed). The CLI
demo (`npm run demo`) shows the policy end to end in its
verified-fetch redirect segment: the default refuses a 302 before
the signed request reaches the target, `"follow"` follows a
same-origin 302 and verifies the landing response, a cross-origin
landing is refused before verification, and `"manual"` hands the
unsigned 302 back for the caller to inspect. A
caller-supplied `init.redirect` is a configuration error: the policy
lives on `opts.redirect`, never in `init`. Invalid sign or
verify configuration throws before any network happens; fetch-layer
errors pass through untouched. `init.signal` carries an `AbortSignal`
for the whole call: it is forwarded to the fetch implementation (the
default global `fetch` and any injected `fetchImpl` receive it), a
signal already aborted throws `verifiedFetch: request aborted` before
any network happens, an abort in flight passes the fetch's own abort
error through untouched (never wrapped as a verification failure), and
an abort while the response body streams cancels the reader and throws
the signal's abort reason. A non-`AbortSignal` value is a configuration
error. Without a signal, `opts.timeoutMs` bounds the fetch instead:
once the deadline elapses the fetch is aborted and the call rejects
with `verifiedFetch: request timed out after <timeoutMs>ms` — a hung
gateway peer can no longer hold a signal-less caller forever. With
both, whichever fires first ends the fetch, and a caller abort is
reported as the fetch's own abort error, never as a timeout. The
deadline bounds the fetch only (time to first response), not the body
read, and the timer is cleared as soon as the fetch settles, so a
settled call leaves no handle behind; it is a client-side bound only
and does not extend the server's verification window. A
non-positive-integer `timeoutMs` is a configuration error, thrown
before any network happens. The CLI demo (`npm run demo`) shows
all three shapes in its verified-fetch timeout segment: a hung
peer under a tiny deadline, the same signed settlement response
verified inside a generous deadline, and the illegal deadlines
rejected before any fetch. The body is returned as a UTF-8 string by default; pass
`opts.responseBody: "bytes"` when the peer answers with binary (a
PDF statement, a protobuf settlement receipt) and the raw `Buffer`
is returned instead, byte-for-byte, with no decode at all.
Verification itself runs over the exact raw bytes in both modes, so
a lossy decode can never make an unverified body look verified. The
`maxBodyBytes` cap is enforced on the raw byte count in both modes.
This helper does not replace TLS, and the signing key stays the
caller's. See SECURITY.md for the honest limits.

Multi-label responses: set `verify.verifyAllLabels` (exactly the
`verifyAllResponseLabels` options, minus `request`) to verify every
signature on the response in the same one call — the merchant-ed25519
/ gateway-hmac settlement flow, without hand-rolling the four-step
path. It is fail-closed: every label must pass, and the first failing
label's code / reason / label is thrown as the `VerifyError`, with the
full per-label array attached to the error as `verifyResults` (and to
a successful result as `verifyResults`, with `verifyResult` as the
aggregate — `ok: true`, empty `label`, `perLabelResults` — exactly as
`createVerifiedHandler` reports it). An unsigned response throws
`MISSING_SIGNATURE_INPUT`, never passes vacuously. `requiredLabels`
inside `verifyAllLabels` names the labels that must be present; a
stripped co-signature is a synthetic `MISSING_REQUIRED_LABEL`
failure. Every verification option goes inside `verifyAllLabels` — any
other field left on the outer `verify` object is rejected before any
network happens, because the multi-label path never reads it. Without
`verifyAllLabels`, the single-label behavior above is unchanged.

Asynchronous key resolution: set `verify.verifyAsync` (exactly the
`verifyResponseAsync` options, minus `request`) when the response key
comes from an async lookup — a JWKS endpoint fetched on demand, a
Vault, a KMS — with an optional `verifyAllLabels` inside it for the
multi-label async path (the `verifyAllResponseLabelsAsync` options,
minus `request`). A synchronous resolver keeps working there too.
Setting `verifyAsync` means every verification option goes inside
it: any other field left on the outer `verify` object is rejected
before any network happens, and `verifyAsync` beside the sync
`verifyAllLabels` is rejected the same way — the async multi-label
options go inside `verifyAsync.verifyAllLabels`. The pre-flight dry
run is awaited the same way the live call is: the single-label dry
run never calls the resolver, and the multi-label dry run may consult
the dry-run label's resolver once for the bogus signature, as the
sync multi-label dry run may. The library sets no timeout on the
resolver — bound its latency in the resolver's own layer (see the
async-verification section). Without `verifyAsync`, the sync behavior
above is unchanged.

The verified-fetch type surface, for callers wiring the options
without reading the source (every type below is exported from the
package entry point):

| Type | Key fields | Purpose |
| --- | --- | --- |
| `VerifiedFetchOptions` | `sign`, `verify` (both required); `fetchImpl?`, `timeoutMs?`, `maxBodyBytes?`, `responseBody?`, `redirect?`, `allowCrossOriginRedirect?`, `maxRedirects?` | The third argument to `verifiedFetch`: what to sign with, how to verify the response, and the transport bounds around the call. |
| `VerifiedFetchSignOptions` | Alias of `SignOptions`: `key` and `alg` required; `keyId?`, `created?`, `expires?`, `expiresInSec?`, `label?`, `nonce?`, `autoNonce?`, `tag?`, `signatureAgent?`, `coveredComponents?`, `contentDigestAlg?`, `structuredFieldTypes?` | Signing options for the outgoing request, passed to `signRequest` unchanged. |
| `VerifiedFetchVerifyOptions` | `VerifyResponseOptions` minus `request`, plus `verifyAllLabels?` and `verifyAsync?` (each also minus `request`; `verifyAsync` may nest its own `verifyAllLabels`) | Verification options for the response; the helper supplies the request it just signed, so callers never pass one. |
| `VerifiedFetchInit` | `method?` (default `"GET"`), `headers?`, `body?` (`string \| Buffer \| Uint8Array`), `signal?` | The request `verifiedFetch` builds and signs; there is deliberately no `redirect` field here — the policy lives on `opts.redirect`. |
| `VerifiedFetchRedirect` | `"follow" \| "error" \| "manual"` | The redirect policy forwarded to the fetch implementation; `"error"` is the default on `opts.redirect`. |
| `VerifiedFetchFn` | `(url, { method, headers, body?, signal?, redirect? }) => Promise<VerifiedFetchResponse>` | The fetch implementation `verifiedFetch` calls; defaults to the global `fetch`, inject a double to test without a network. |
| `VerifiedFetchResponse` | Extends `FetchResponseLike`: `status: number` (required here), `headers` as `[name, value]` pairs, `arrayBuffer()`, `url?`, `body?: Response["body"]` | The `fetch()` `Response` fields the helper actually reads; a real `Response` satisfies it, and so does a plain test double. |
| `VerifiedFetchResult<Body = string>` | `response`, `finalUrl`, `body: Body`, `verifyResult`, `verifyResults?` (multi-label mode only) | What a successful call returns; `Body` is `string` in text mode and `Buffer` with `responseBody: "bytes"`, and `response`'s body stream is already consumed — read `body`. |
| `VerifiedFetchHandler` | `(req: Request, result: VerifyResult) => Response \| Promise<Response>` | The business handler `createVerifiedFetchHandler` / `createVerifiedFetchHandlerAsync` call after verification; the `Request` body was already read for verification, so it cannot be re-read. |
| `CreateVerifiedFetchHandlerOptions` | `maxBodyBytes?`, `signResponse?`, `signResponses?`, `verifyAllLabels?` (`VerifyAllOptions` minus `label`) | Handler-wrapper options: body cap, opt-in response signing (single- or multi-label, mutually exclusive), and multi-label verification. `CreateVerifiedFetchHandlerOptionsAsync` is the same shape with the async `verifyAllLabels`. |

Signing responses directly, without assembling a `RequestLike` —
`signResponse` / `verifyResponse` (thin wrappers, zero new
cryptography):

```ts
import { signResponse, verifyResponse } from "./dist/src/index.js";

// Gateway side: sign the settlement response. `@status` is covered
// by default (plus `content-digest` when the response has a body), so
// the status code is bound without the caller naming it.
const signed = signResponse(
  { status: 200, headers: { "content-type": "application/json" }, body },
  { key: gatewayPrivateKey, alg: "ed25519", created },
);

// Client side: verify it as a response. The result is the same
// `VerifyResult` shape as `verifyRequest`, so one code path audits
// both directions.
const result = verifyResponse(signed, { key: gatewayPublicKey });
if (!result.ok) {
  throw new Error(`bad gateway signature: ${result.code}`);
}

// Prefer exceptions over result-branching? `verifyResponseOrThrow`
// is the throwing twin: it returns the verified identity (`label`,
// `keyid`, `alg`, `nonce`, `tag`, `created`, `expires`,
// `coveredComponents`) on success and throws a `VerifyError` carrying
// the stable `.code` on failure — the same shape
// `verifyRequestOrThrow` returns.
const identity = verifyResponseOrThrow(signed, { key: gatewayPublicKey });
```

A legacy gateway that still sends RFC 3230 `Digest` instead of
`Content-Digest` gets its body bound the same way: cover `"digest"`
and supply the header yourself with `digest(body, alg)` —
`signResponse` never invents a `Digest` header, and Content-Digest
stays preferred for new integrations. `verifyResponse` (and
`verifyAllResponseLabels`, per label) then checks the Digest value
against the body under the same rules as the request side: a covered
Digest that is missing, md5-only, an unknown algorithm, or
mismatched against the body fails with `BODY_DIGEST_MISMATCH`; an
uncovered Digest header is not checked. See Limitations for the
algorithm rules.

A dual-signed settlement response — merchant ed25519, gateway hmac
appended with `addResponseSignature` — verifies both labels at once
with `verifyAllResponseLabels`, the response-side twin of
`verifyAllLabels` (one result per label in wire order,
`requiredLabels` fail-closed, per-label `keys`):

```ts
import { signResponse, addResponseSignature, verifyAllResponseLabels } from "./dist/src/index.js";

const signed = signResponse(
  { status: 200, headers: { "content-type": "application/json" }, body },
  { key: merchantPrivateKey, alg: "ed25519", created, label: "merchant" },
);
const dual = addResponseSignature(signed, {
  key: gatewaySecret, alg: "hmac-sha256", created, label: "gateway",
});

// A bad gateway label never blocks the merchant result. Require both
// co-signatures or fail closed on the missing one.
const results = verifyAllResponseLabels(dual, {
  keys: { merchant: merchantPublicKey, gateway: gatewaySecret },
  requiredLabels: ["merchant", "gateway"],
});
if (!results.every((r) => r.ok)) {
  throw new Error(`bad settlement signature: ${results.find((r) => !r.ok)?.code}`);
}

// The throwing twin, `verifyAllResponseLabelsOrThrow`, returns the
// per-label results when every label verifies and otherwise throws a
// `VerifyError` carrying the first failing label's stable `.code`,
// with the full per-label array attached as `.verifyResults` — so the
// merchant label that verified stays visible when the gateway label
// fails. An unsigned response returns `[]` without throwing, exactly
// as `verifyAllResponseLabels` does.
const allResults = verifyAllResponseLabelsOrThrow(dual, {
  keys: { merchant: merchantPublicKey, gateway: gatewaySecret },
  requiredLabels: ["merchant", "gateway"],
});
```

When the signing keys live behind an async lookup — a JWKS endpoint
fetched on demand, a Vault, a KMS — the response side has async twins
of the same entry points: `verifyResponseAsync` /
`verifyAllResponseLabelsAsync` (plus `VerifyResponseOptionsAsync` /
`VerifyAllResponseOptionsAsync` types), with
`verifyResponseOrThrowAsync` / `verifyAllResponseLabelsOrThrowAsync`
as the throwing twins. They are the response-side mirror of
`verifyRequestAsync` / `verifyAllLabelsAsync`: the same option keys
(no new option is introduced), the same verdict codes in the same
check order, the same `;req` binding against the attached triggering
request, and the same containment — an unknown `keyid` fails with
`KEY_RESOLUTION_FAILED`, a resolver that throws (or resolves to a
value that is not a `KeyObject`) is contained to
`VERIFICATION_ERROR` without leaking the resolver's error into the
result, per label on the multi-label path. A synchronous resolver
keeps working here unchanged.

```ts
const result = await verifyResponseAsync(signed, {
  keyResolver: async (keyId) => (await vault.getKey(keyId)) ?? undefined,
});
const results = await verifyAllResponseLabelsAsync(dual, {
  keyResolvers: {
    merchant: async (keyId) => merchantStore.get(keyId),
    gateway: async (keyId) => gatewayStore.get(keyId),
  },
});
```

The CLI demo (`npm run demo`) closes with a response-side twin of the request async-keyResolver segment: the same keyid rotation shape over `verifyResponseAsync` on a signed settlement response — the old keyid verifies, the new keyid verifies after the rotation, and the retired old keyid is refused with `KEY_RESOLUTION_FAILED`.

Honest limit, with one opt-in exception: response signing covers
response components only, unless the caller attaches the triggering
request as the `request` option on both sides
(`signResponse(res, { ..., request })` /
`verifyResponse(signed, { ..., request })`). With a request attached,
a covered `;req` component (`"@method";req`, `"@authority";req`, or a
request header field with `;req`) resolves against that request, so
the response signature is bound to the request that triggered it and
cannot be transplanted onto another request — the gateway-callback
shape where the response alone proves nothing about which charge it
answers. A `;req` component with no request attached still throws a
configuration error instead of inventing a method or URL, and a
request-derived component WITHOUT `;req` (`@method`, `@scheme`, …)
is always rejected here even with a request attached: without `;req`
it would resolve against the response itself, which has no method or
URL, so cover the `;req` form instead. The direction of the binding
matters: a response `;req` component reads the triggering request
itself (its method, authority, headers), not the request's signature
values. Without a request to bind to, keep using the request-side API
(`signRequest` / `verifyRequest` with `RequestLike.request` set, or
`fromNodeResponse` with `opts.request`).

## Signing client SDK

`createSigningClient` is the release-grade client surface over the
low-level `signRequest` / `verifyRequestAsync` pair: one configured
client carrying a key resolver, signing defaults, verification
defaults, and a retry policy, with typed `SigningClientError`
failures instead of string-matched messages.

**Install (honest boundary):** this demo package is not published to
the public npm registry. Build it from a checkout
(`npm install && npm run build`, Node ≥ 20) and depend on the
checkout or on an `npm pack` tarball. `npm run pack:check` verifies
the tarball carries both entry points and no test/bench output.
Both module systems resolve by package name: ESM
`import { createSigningClient } from "@toniadreal/rfc9421-signing-demo"`
and CJS `const { createSigningClient } = require("@toniadreal/rfc9421-signing-demo")`
(the `exports` map routes `import` to `dist/src/`, `require` to
`dist/cjs/src/`, and `types` to the ESM declarations; `main` /
`module` mirror the CJS / ESM entries for older resolvers). The two
entries are distinct module instances in one process, so pick one
entry per process and use it consistently.

```ts
import {
  createSigningClient,
  generateEd25519KeyPair,
  isSigningClientError,
} from "@toniadreal/rfc9421-signing-demo";

const { publicKey, privateKey } = generateEd25519KeyPair();

const client = createSigningClient({
  // Async keyid -> key lookup (a JWKS fetch, a Vault, a KMS).
  // Return undefined for a definitively unknown keyid; throw only
  // for infrastructure failures — those are the retryable ones.
  keyResolver: async (keyId) => (keyId === "my-key" ? publicKey : undefined),
  signingKey: privateKey,
  signDefaults: { alg: "ed25519", keyId: "my-key" },
  verifyDefaults: { requireNonce: true },
  retry: { maxAttempts: 3, baseDelayMs: 100, maxDelayMs: 2000, jitterMs: 100 },
});

const signed = client.sign({
  method: "POST",
  url: "https://api.example.com/v1/payments",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ amount: 100 }),
}, { autoNonce: true });

try {
  const result = await client.verifyOrThrow(signed);
  // result.ok === true; result.keyId === "my-key"
} catch (e) {
  if (isSigningClientError(e)) {
    // e.code is stable: a verdict code (SIGNATURE_MISMATCH, EXPIRED,
    // NONCE_REPLAY, ...) or a client code (KEY_RESOLVER_UNAVAILABLE,
    // KEY_RESOLVER_TIMEOUT, SIGNING_CONFIGURATION_ERROR,
    // CLIENT_CONFIGURATION_ERROR). e.attempts counts resolver tries.
  }
  throw e;
}
```

`client.verify(req, opts?)` returns the `VerifyResult` verdict for
every cryptographic or policy outcome and throws only for
non-verdict failures; `client.verifyOrThrow` is its throwing twin.
`client.sign(req, opts?)` is synchronous. Per-call options merge
over the client defaults field by field, and an explicit
`undefined` never clobbers a configured default. Verification
options exclude the key-selection trio (`key`, `candidateKeys`,
`singleKeyFallback`): the client always resolves through its own
`keyResolver`, so callers who need those shapes use
`verifyRequestAsync` directly.

### Retry semantics

Retries exist for exactly one failure class: transient
key-resolution infrastructure failures. The split is drawn at the
resolver boundary:

| Resolver outcome | Client behaviour |
| --- | --- |
| Throws / rejects (JWKS fetch failure, KMS outage) | Retried with exponential backoff + jitter up to `retry.maxAttempts` total attempts; exhaustion throws `KEY_RESOLVER_UNAVAILABLE` with the last error as `cause` |
| Exceeds `retry.resolverTimeoutMs` (when set > 0) | Same retry path; exhaustion on deadlines throws `KEY_RESOLVER_TIMEOUT` |
| Returns `undefined` (unknown `keyid`) | Definitive answer: `KEY_RESOLUTION_FAILED` verdict, zero retries |
| Returns a non-`KeyObject` | Contained `VERIFICATION_ERROR` verdict, zero retries |
| Returns a key, signature verdict fails (`SIGNATURE_MISMATCH`, `EXPIRED`, `NONCE_REPLAY`, …) | Verdict returned/thrown as-is, zero retries — re-verifying cannot change a cryptographic answer |

The wait before retry `n` (1-based) is
`min(maxDelayMs, baseDelayMs * 2^(n-1)) + floor(randomImpl() * jitterMs)`
(defaults: 3 attempts, 100 ms base, 2000 ms cap, 100 ms jitter, no
per-attempt deadline). `retry.sleepImpl` and `retry.randomImpl` are
injectable so tests can pin the exact backoff sequence; a
`sleepImpl` that throws stops retries as
`KEY_RESOLVER_UNAVAILABLE`. Signing never retries: it is local
cryptography, so a signing failure is a configuration error
(`SIGNING_CONFIGURATION_ERROR`) and surfaces immediately.

### Client error codes

`SigningClientError.code` reuses the verdict codes from
[Error codes](#error-codes) verbatim — a code learned from
`verifyRequest` means the same thing here — plus four client-level
codes for failures that are not verdicts. The full stable list is
exported as `SIGNING_CLIENT_ERROR_CODES`.

| `code` | meaning |
|--------|---------|
| any `VerifyFailureCode` | the verdict `verifyOrThrow` converted to a throw; the full result rides along as `.verifyResult` |
| `KEY_RESOLVER_UNAVAILABLE` | the resolver threw on every attempt (or the injected sleep threw); `.cause` is the last error, `.attempts` the attempt count |
| `KEY_RESOLVER_TIMEOUT` | every attempt hit `retry.resolverTimeoutMs` |
| `SIGNING_CONFIGURATION_ERROR` | `sign` failed inside `signRequest` (bad key/alg pairing, malformed options); `.cause` is the original error |
| `CLIENT_CONFIGURATION_ERROR` | the client or call is misconfigured (invalid retry policy, missing signing key/alg, verify on a sign-only client, invalid merged verify options) |

## What it implements

- **Signature base** (§2.5): `"id": value` lines for each covered component,
  then the `"@signature-params"` line. Covered components: `@method`,
  `@scheme`, `@authority`, `@path`, `@query`, `@query-param`, `@status`, `@target-uri`, `@request-target`, `@created`,
  `@expires`, plus any HTTP header field (case-insensitive, multi-values joined).
  `@status` (response verification, e.g. webhook callbacks or signed API
  responses) binds the response status code: set `RequestLike.status` on
  both `signRequest` and `verifyRequest` — a covered `@status` with no status
  is a caller configuration error (fail-fast on the sign side,
  `SIGNATURE_BASE_BUILD_FAILED` on the verify side).
- **Request target (§2.2.5 `@request-target`)**: `"@request-target"` binds
  the request target in its origin form — the path plus, when present,
  `?` and the query, exactly as it appears in an HTTP/1.1 request line
  (no trailing `?` when there is no query). That is the component a
  legacy gateway that signed the request line needs: unlike
  `@target-uri` it contains no scheme or authority, and unlike `@path`
  it does not drop the query, so any path or query change breaks the
  signature while a scheme/authority change alone does not. A caller
  that needs a non-origin form — the absolute-form URI, the
  authority-form (`host[:port]`), or the asterisk-form (`*`) as a
  proxy or gateway saw it on the request line — sets
  `RequestLike.requestTarget` explicitly, and that exact string
  becomes the component value instead of the reconstruction (an empty
  string is a caller configuration error). `fromNodeRequest` never
  sets it: a server only ever sees the origin form, so an override is
  always the caller's explicit choice. A URL fragment never
  participates. It combines with `;req` like the other derived
  components (resolving against the associated request's override).
- **Query component (§2.2.7 `@query`)**: `"@query"` binds the query string
  including the leading `?`. When the request has no query string the
  value is the bare `?` character alone, not the empty string, exactly
  as RFC 9421 §2.2.7 directs, so a signature covering `@query` on a
  query-less request interoperates with compliant implementations. A
  signature minted under the old empty-string value no longer verifies
  and must be re-signed. A bare trailing `?` (empty query) binds `?`
  the same way. `@request-target` keeps its own rule: no trailing `?`
  when there is no query.
- **Single query parameters (§2.2.8 `@query-param`)**: `"@query-param";name="amount"`
  binds one named query parameter instead of the whole query string —
  the payment-callback shape where only `amount` must be tamper-proof
  while unrelated parameters may be added, removed, or reordered by
  intermediaries. The `;name` parameter is required and holds the
  parameter's name in percent-encoded form. The query is parsed as
  `application/x-www-form-urlencoded`; the bound value is the decoded
  value re-encoded with the RFC's percent-encode-after-encoding rules
  (UTF-8, only unreserved bytes left literal), so `%20` and `+`
  spellings of a space canonicalize identically on both sides. A
  parameter present with an empty value binds the empty string; a
  parameter that does not occur is an error on both sides (fail-fast
  when signing, `SIGNATURE_BASE_BUILD_FAILED` when verifying), and a
  name that occurs more than once must not be covered this way — the
  RFC directs that case to `@query`, and this library throws instead
  of picking a winner. `;name` combines with `;req` (canonical wire
  form `;req;name="…"`); combining it with `;bs`/`;sf`/`;key`/`;tr`
  is rejected.
- **Request binding for response signatures (§2.4 `;req`)**: any covered
  component may carry the `;req` component parameter — `"@method";req`,
  `"@authority";req`, `"content-digest";req`, … — which resolves that
  component against the *associated request* (`RequestLike.request`)
  instead of the response carrying the signature. That is what binds a
  signed response (e.g. a payment gateway's settlement callback) to the
  request that triggered it: transplanting the response onto a different
  request fails verification. Set `request` on both `signRequest` and
  `verifyRequest` (the signed object carries it through); using `;req`
  with no associated request fails fast on the sign side and with
  `SIGNATURE_BASE_BUILD_FAILED` on the verify side. A plain component and
  its `;req` twin may coexist in one signature (`"@method"` and
  `"@method";req` are distinct lines).
- **Byte-sequence header values (§2.1.2 `;bs`)**: a header field
  component may carry `;bs` — `"x-charge-ref";bs` — in which case the
  field value enters the signature base as its raw bytes serialized
  `:base64:`, with no whitespace trimming or normalization. That binds
  bytes a plain string component would erase: a value and the same
  value with its trailing space stripped verify identically without
  `;bs`, but are different signatures with it. `;bs` combines with
  `;req` (either order; canonical wire form `;req;bs`), is rejected on
  derived components (`"@method";bs` fails fast on the sign side and
  with `SIGNATURE_BASE_BUILD_FAILED` on the verify side), and other
  component parameters still fail closed. For a
  multi-value field, `;bs` joins the raw (untrimmed) elements with
  ", " before encoding.
- **Strict Structured Field serialization (§2.1.1 `;sf`)**: a header
  field component may carry `;sf` — `"x-quota";sf` — in which case the
  field value is parsed as an HTTP Structured Field (RFC 9651) and
  re-serialized with the strict rules of RFC 9651 §4 before entering
  the signature base: separator whitespace collapses to the canonical
  form and decimals gain their three-digit fraction, so a value and
  its re-spaced wire twin verify identically under `;sf` (without it
  they are different signatures). Honest scope: the RFC 9651 types
  are supported (Dictionary, List, Item and Inner List; Integer,
  Decimal, String, Token, Byte Sequence, Boolean, Date, Display
  String, and parameters), and a value that parses as no supported
  type fails closed on both sides. Dates are `@` + an integer number
  of seconds from the epoch (RFC 9651 §3.3.7 — a negative delta is a
  valid pre-epoch timestamp, and a Decimal Date fails closed);
  Display Strings are `%` + a double-quoted run whose non-ASCII
  content travels as percent-encoded UTF-8 (§3.3.8 — percent-escapes
  take lowercase hex only, the bytes must decode as strict UTF-8,
  and there are no backslash escapes, so `"` and `\` inside a value
  travel as `%22` / `%5c`). RFC 9421 expects the application to know the field's
  type; by default the parser tries Dictionary, then List, then
  Item and takes the first type that consumes the whole value,
  which yields the RFC's strict bytes for every well-typed value
  (ambiguous shapes such as a lone token serialize identically
  under each candidate type). A caller that knows a field's type
  pins it with the opt-in per-field registry
  (`SignOptions.structuredFieldTypes` /
  `VerifyOptions.structuredFieldTypes`, a field name →
  `"dictionary" | "list" | "item"` map): a registered field is
  parsed only as its registered type, so a value that only parses
  as another type fails closed on the sign side and with
  `SIGNATURE_BASE_BUILD_FAILED` on the verify side instead of
  being rescued by the trial order; unregistered fields keep the
  trial order, and the registry is caller configuration, never
  wire data. The CLI demo closes with a structured-field type
  registry segment that calls the registry helpers directly: three
  registered fields resolve under differently-cased spellings
  (field names match case-insensitively), an unregistered field
  and a no-registry lookup both return `undefined` and keep the
  trial order, the legal registry passes validation, an illegal
  type (`"dict"`) is refused by name both at validation time and
  on a direct lookup (which fails closed instead of falling
  back), and one field mapped under two spellings is refused.
  In `verifyAllLabels`, `structuredFieldTypesByLabel`
  maps a label to its own registry, replacing the global registry
  for that label (not merged); unmapped labels fall back to the
  global registry. `;sf` combines
  with `;req` (canonical wire form `;req;sf`), is rejected on derived
  components like `;bs`, and is incompatible with `;bs` (raw bytes
  vs. parsed value — the pair fails closed). The strict serializer
  is also exported as `canonicalizeStructuredFieldValue`.
- **Dictionary member selection (§2.1.1 `;key`)**: a header field
  component may carry `;key="<name>"` — `"x-dict";key="b"` — in which
  case the field value is parsed as a Dictionary Structured Field and
  only the named member enters the signature base, serialized
  strictly as an Item or Inner List *without* the key itself
  (RFC 8941 §4.1.2; a bare key serializes as `?1`). The other members
  are deliberately not bound: editing an unselected member leaves
  the signature valid, while editing, re-parameterizing, or deleting
  the selected member fails verification — the fine-grained binding
  gateways use for structured fields such as `content-digest`
  (`"content-digest";key="sha-512"`). A member that does not exist
  fails fast on the sign side and with
  `SIGNATURE_BASE_BUILD_FAILED` on the verify side — never an
  empty-string component value. The parameter value must be a quoted
  string naming a valid Dictionary key (missing, unquoted, or
  non-key values fail closed). A field the caller registered as a
  List or an Item (`SignOptions.structuredFieldTypes` /
  `VerifyOptions.structuredFieldTypes`, the same registry `;sf`
  uses) fails fast on the sign side and with
  `SIGNATURE_BASE_BUILD_FAILED` on the verify side under `;key` —
  the registry and `;key` agree on the field's type, so a
  List-registered field is never silently parsed as a Dictionary; a
  Dictionary-registered or unregistered field behaves as before (in
  `verifyAllLabels`, `structuredFieldTypesByLabel` applies per
  label). `;key` combines with `;req`
  (canonical wire form `;req;key="…"`), is rejected on derived
  components, and is incompatible with both `;bs` and `;sf` (raw
  bytes / whole-field serialization vs. one strictly serialized
  member — the pairs fail closed). The member extractor is also
  exported as `serializeDictionaryMemberValue`.
- **Trailer fields (§2.1.4 `;tr`)**: a header field component may
  carry `;tr` — `"x-checksum";tr` — in which case the field value is
  taken from the message's trailers (`RequestLike.trailers`, same
  shape as `headers`) instead of its headers, with the same
  multi-value join and normalization. Without `;tr`, trailers never
  participate: a header and a trailer sharing a field name are
  independent, and a plain component and its `;tr` twin may coexist
  in one signature. Set `trailers` on both `signRequest` and
  `verifyRequest` (the signed object carries it through). A covered
  `;tr` field with no matching trailer fails fast on the sign side
  and with `SIGNATURE_BASE_BUILD_FAILED` on the verify side — never
  an empty-string component value. `;tr` is orthogonal to the value
  transforms: it combines with `;req` (the trailer is then read from
  the associated request; canonical wire form `;req;tr`), with
  `;bs`, with `;sf`, and with `;key` (each still subject to its own
  incompatibilities — `;bs` with `;sf`/`;key` still fails closed),
  and is rejected on derived components like the other field-only
  parameters.
- **Sign-side input guards**: `signRequest` fails fast with a descriptive
  configuration error instead of minting a broken signature — `expires`
  earlier than `created` (a signature that is expired at birth), an empty
  `coveredComponents` list (would sign nothing), a malformed
  `coveredComponents` list (not an array, or an entry that is not a
  non-empty string — without this a JS caller passing `"content-digest"`
  or `[123]` crashed the signer with a bare `TypeError` instead of a
  configuration error; an explicit `null` is rejected the same way, while
  `undefined` still means "use the default list"), a covered component listed
  twice (`"@method"` + `"@method"`, or case/quoting variants of the same
  identifier — it would mint a base with the identical line twice, which
  the verifier also rejects as `MALFORMED_SIGNATURE_INPUT` (see
  Limitations); the comparison counts
  the parameter suffix, so `"@method"` + `"@method";req` is not a
  duplicate — `;req` reroutes the component to the associated request and
  the two bind different values), and non-integer or negative
  `created`/`expires` (the verifier's `signature-input` parser only
  recognizes integer seconds, so a fractional value would silently diverge
  between signer and verifier; a negative value is before the Unix epoch,
  so a negative `created` with no `expires` would verify as a signature
  that never expires), and a non-token `label` (commas/spaces
  would corrupt the `signature-input` dictionary; the label is the member
  key `verifyAllLabels` splits on), and a covered `"@status"` (RFC 9421
  §2.2.9: `"@status"` MUST NOT be used in a request message — sign the
  response with `signResponse` instead; `addSignature` inherits the
  refusal through `signRequest`, and the check matches by base name so
  `"@STATUS"` and `"@status";req` are refused the same way). An `alg` that does not match the shape
  of `key` (ed25519 needs an Ed25519 key, `hmac-*` a secret key, each
  `ecdsa-p*-*` the EC key on the matching curve, `rsa-*` an RSA key) is
  rejected the same way, before the signature base is built or any crypto
  runs — so a swapped key or alg is a clear configuration error instead
  of a cryptic node:crypto complaint. The shape predicate is shared with
  the verify side, which checks every wire-carried `alg` against the
  resolved key's shape before any crypto runs — a mismatch reports
  `ALG_NOT_ALLOWED` (under the `algFallback: "infer"` opt-in it throws
  a configuration error instead) — so the two sides can never disagree
  about which alg goes with which key. `expires === created` is allowed.
  A `null` / non-object request, response, or options object is a caller
  bug in the same class: the six sign/verify entry points
  (`signRequest`, `verifyRequest`, `verifyAllLabels`, `signResponse`,
  `verifyResponse`, `verifyAllResponseLabels`), the two multi-party
  append entry points (`addSignature`, `addResponseSignature`), and the
  exported `getHeader` / `getHeaderRaw`
  helpers reject it with a named `Error` (`"<fn>: req/res/opts/headers
  must be an object"` — the append entry points name their
  `signedReq` / `signedRes` parameter) before any option check runs — previously the
  first dereference escaped as a bare `TypeError` (`reading 'headers'`,
  `reading 'body'`, `reading 'status'`). The guard runs first because
  the option checks dereference `opts` themselves; the throwing
  (`OrThrow`) variants inherit it through delegation, and a malformed
  wire signature is still a `{ ok: false, code }` result, never a throw.
  The Node HTTP adapters follow the same rule: `fromNodeRequest` /
  `fromNodeResponse` reject a `null` / non-object message, headers map,
  or trailers map — and a `null` / non-object `opts.request` on the
  response side — with the same named `Error` before the
  `method` / `statusCode` checks. `opts` itself is left unguarded on
  purpose: every `opts` read is optional-chained, so `null` opts
  behaves exactly like omitted opts.
- **Relative expiry (`expiresInSec`)**: `SignOptions.expiresInSec` is the
  relative form of `expires` — `expiresInSec: 300` mints a signature whose
  wire `expires` is exactly `created + 300` (explicit `created`, or the
  defaulted now when `created` is omitted), so a caller wanting "valid
  for five minutes" never computes `now + 300` by hand. It must be a
  positive integer (0, negative, fractional, `NaN`, and `Infinity` are
  rejected) and is mutually exclusive with `expires` — setting both is a
  configuration error. The wire value is still the absolute `expires`
  parameter, so verifiers need no change; `signResponse`,
  `addSignature`, and `addResponseSignature` inherit it through
  delegation.
- **Optional `keyid`**: RFC 9421 leaves `keyid` optional — `signRequest`'s
  `keyId` is too, and omitting it emits no `keyid` parameter on the wire.
  The verifier reports `keyId: undefined`, and pinning/resolution flows
  treat it as a missing claim (e.g. `keyResolver` → `KEY_RESOLUTION_FAILED`,
  `expectedKeyId` → `KEYID_MISMATCH`). An empty-string `keyId` is rejected
  outright, like an empty `nonce` or `tag`: the verifier treats an empty
  `keyid` as missing, so an empty value would mint a signature no
  key-resolution flow can ever resolve.
- **Algorithms**: `ed25519`, `ecdsa-p256-sha256` (NIST P-256; ECDSA
  signature values are the raw concatenation of the two integers r and
  s, each padded to 32 octets — 64 octets total — exactly as RFC 9421
  §3.3.4 defines; see [Interoperability](#interoperability)),
  `ecdsa-p384-sha384` (NIST P-384; the same raw r‖s form with each
  integer padded to 48 octets — 96 octets total — per RFC 9421 §3.3.5),
  `ecdsa-p521-sha512` (NIST P-521; the same raw r‖s form with each
  integer padded to 66 octets — 132 octets total — per RFC 9421 §3.3.6),
  `rsa-pss-sha512` (RSASSA-PSS with
  SHA-512, MGF1 with SHA-512, 64-byte salt per RFC 9421 §3.3.1),
  `rsa-v1_5-sha256` (RSASSA-PKCS1-v1_5 with SHA-256 per RFC 9421 §3.3.2 —
  deterministic signatures, same RSA key material as PSS, ≥ 2048-bit
  modulus enforced on both sides; included for legacy gateway/webhook
  interoperability, PSS or ed25519 preferred for new deployments),
  `hmac-sha256` (≥ 32-byte secrets) and `hmac-sha512` (≥ 64-byte secrets;
  constant-time compare; floors paired with the algorithm per RFC 2104
  §3). The eight members form the `SignAlg` union — see
  [SignAlg types](#signalg-types) for the per-member key pairing,
  signature forms, and dispatch rules.
- **Body binding**: `Content-Digest: sha-512=:…:` is computed when the body
  is covered, and the verifier recomputes it — a swapped body fails even if
  the signature itself is valid. The digest is computed whenever any covered
  component binds this message's header: the bare `content-digest` form and
  the value-parameter forms `content-digest;bs`, `;sf`, and `;key="…"` (backlog
  #1271); a `;req` form binds the associated request's field and a `;tr` form
  binds a trailer, so neither triggers the computation and a missing target
  still fails fast. The verifier prefers `sha-512` but falls
  back to `sha-256` when the header carries no `sha-512` entry (for foreign
  signers that only send `sha-256`); signing emits `sha-512` by default and
  `sha-256` when `SignOptions.contentDigestAlg` is set to `"sha-256"` (for
  peers that only accept sha-256 digests). The legacy RFC 3230 `Digest`
  header is bound the same way when `digest` is covered: `digest(body, alg)`
  emits the value, the verifier checks it against the body, and a missing
  header, an md5/unknown algorithm, or a mismatched value fails with
  `BODY_DIGEST_MISMATCH`. Content-Digest stays preferred; Digest is
  legacy-gateway interop only (see Limitations). For bodies too large to
  hold whole in memory, `contentDigestStream` (and the legacy
  `digestStream`) hash an `AsyncIterable<Uint8Array>` chunk by chunk —
  a Node `Readable` qualifies — and return exactly the value
  `contentDigest` / `digest` would emit over the same bytes; an empty
  stream hashes like an empty body. The streaming functions are
  signing-side primitives only: `signRequest` and `verifyRequest` still
  need the whole body, and `verifiedFetch` does not stream-verify.
  Bodies are `BodyInput` (`string | Buffer | Uint8Array`) everywhere a
  body is taken — `contentDigest`, `digest`, `signRequest`,
  `verifyRequest` — and the three forms hash the same bytes for the
  same content: a string encodes as UTF-8, a `Buffer` passes through
  untouched, and a `Uint8Array` contributes exactly its viewed bytes
  (a subarray hashes its slice, never the whole backing store), so a
  request signed with one form verifies against any other form of the
  same bytes, and binary payloads a UTF-8 string cannot express hash
  identically as `Buffer` or `Uint8Array`. The equivalence is pinned
  per form and per algorithm against golden values in
  `test/bodyInputDigest.test.ts`. The binding above only
  runs when a `content-digest` header is present at all — a signed request
  with a body and no digest header verifies against headers alone, so the
  body can be swapped freely after signing. A verifier that must never
  accept an unbound body sets the opt-in `requireContentDigest: true`:
  a non-empty body (`string` / `Buffer` / `Uint8Array`) with no
  `content-digest` header then fails fast with `MISSING_CONTENT_DIGEST`,
  before the signature base is rebuilt and before any crypto work (a
  forged signature on a digest-less body reports this code, not
  `SIGNATURE_MISMATCH` — it is a policy violation, not an authenticity
  verdict). An empty or absent body passes (there is nothing to bind), a
  legacy `Digest` header does not satisfy the requirement, and a present
  `content-digest` header defers to the digest check above (a mismatched
  body still reports `BODY_DIGEST_MISMATCH`). Unlike
  `requiredComponents: ["content-digest"]`, which additionally forces the
  signer to cover the header, this only demands that a digest be present
  — the caller's choice when the signer is a third party whose
  covered-component list the verifier does not control. It composes
  with `verifyAllLabels` via `requireContentDigestByLabel` (below) and
  with `verifyResponse` / `verifyAllResponseLabels`, which delegate to
  the same functions.
- **Freshness**: `created` enforced with a configurable clock-skew
  tolerance (`clockSkewToleranceSec`, default 60s); `expires` enforced
  strictly by default, with an optional grace period
  (`expiredToleranceSec`, default 0s). A verifier can also demand the
  timestamps exist at all: `requireCreated` / `requireExpires` reject
  signatures that omit them (`MISSING_CREATED` / `MISSING_EXPIRES`) —
  for signers you control, `signRequest` always sends `created`. And an
  opt-in maximum age (`maxSignatureAgeSec`, unset by default) rejects a
  signature whose `created` is older than the window with
  `SIGNATURE_TOO_OLD` — the webhook-timestamp-window analog (cf.
  Stripe's few-minutes tolerance), bounding replayability of long-lived
  signed messages without a nonce replay cache. The age check fires
  only when `created` is present (orthogonal to `requireCreated`).
- **Required components**: `verifyRequest` can demand the signature
  cover specific components (`VerifyOptions.requiredComponents`) — a
  signature covering only `"@method"` is cryptographically valid but
  protects nothing, so a payment-gateway verifier typically requires
  `content-digest` (body cannot be swapped) and/or `@path` (request
  target cannot be changed). The check is opt-in, case-insensitive,
  and fails fast *before* any crypto work with
  `MISSING_REQUIRED_COMPONENT`; it compares by component base name,
  so a signature covering `"content-digest";bs` (a strictly stronger,
  byte-level body binding) satisfies a `content-digest` requirement,
  while `;req` must match exactly — a signature covering only
  `"content-digest";req` binds the associated request's body, not
  this message's, so it does not satisfy a plain `content-digest`
  requirement. It composes with `verifyAllLabels` (checked per
  label).
- **Response status binding**: `signResponse` covers `@status` by
  default, but a foreign signer can explicitly drop it — and a
  signature that binds only `content-digest` verifies under any
  status code, so a 200-signed body can be replayed onto a 500
  response. A response receiver that must never accept a status-less
  signature opts into `VerifyResponseOptions.requireStatus`:
  `verifyResponse` / `verifyResponseAsync` reject such a signature
  with `MISSING_STATUS`, checked before the signature base is
  rebuilt and before any crypto work, like `requiredComponents` —
  a forged status-less signature reports this code rather than
  `SIGNATURE_MISMATCH`. The check compares by component base name,
  so a quoted `"@status"` from a foreign signer counts, while
  `@status;req` does not: it binds the triggering request's status,
  not the response's. A non-boolean value is a caller configuration
  error (fail-fast). It composes with `verifyAllResponseLabels` /
  `verifyAllResponseLabelsAsync` via the global `requireStatus` and
  the per-label `requireStatusByLabel` map (a mapped value overrides
  the global flag in both directions, exactly like
  `requireNonceByLabel`), and with `verifiedFetch`, whose
  `opts.verify` is `VerifyResponseOptions` — the same opt-in enforces
  the rule on the fetched response. There is no request-side twin:
  a request signature can never cover `@status`.
- **Empty covered-component list**: a signature covering no
  components at all (`sig1=();…`) is rejected by default with
  `EMPTY_COVERED_COMPONENTS` — the base is just the
  `"@signature-params"` line, so such a signature would otherwise
  verify as `ok: true` while binding nothing, and the sign side
  already refuses to mint one. The check runs after the header
  parses and before any crypto work, before the `requiredComponents`
  check, and before the replay cache is consulted, so a rejected
  empty signature never records its nonce. Opt out per call with
  `VerifyOptions.allowEmptyCoveredComponents` when a signer
  legitimately signs nothing; the canonical case is RFC 9421
  Appendix B.2.1, the RFC's own empty-coverage example, whose
  end-to-end tests pass the opt-in explicitly. It composes with
  `verifyAllLabels` (only the empty label fails) and `verifyResponse`;
  in multi-party verification the per-label
  `VerifyAllOptions.allowEmptyCoveredComponentsByLabel` map overrides
  the global flag for the labels it names, in both directions — a
  legacy label can be tolerated without weakening the rejection for
  the others, and a mapped `false` keeps its label strict even when
  the global escape hatch is open (the response side inherits the
  map through `VerifyAllResponseOptions`).
- **Algorithm whitelist**: `verifyRequest` can restrict which
  algorithms it accepts (`VerifyOptions.allowedAlgs`) — a gateway
  that only takes ed25519 sets `allowedAlgs: ["ed25519"]` instead of
  hand-rolling a pre-check whose answer for a missing or misspelled
  `alg` varies by caller. A signature outside the list fails fast
  *before* any crypto work with `ALG_NOT_ALLOWED`; an alg-less
  signature is judged by its effective algorithm (the legacy
  `ed25519` default, or the key-shape inference under
  `algFallback: "infer"`), never by the absence of the parameter. It
  composes with `verifyAllLabels` via
  `VerifyAllOptions.allowedAlgsByLabel` (a mapped list replaces the
  global list for that label; unmapped labels fall back to it).
- **Nonce (RFC 9421 §2.3)**: pass `nonce` to `signRequest` and it is
  emitted as a `nonce` signature-input parameter — part of the signed
  `@signature-params` line, so a forged nonce fails with
  `SIGNATURE_MISMATCH`. Generate the value with `generateNonce()`
  (CSPRNG-backed base64url, default 128 bits): a hand-rolled
  `Math.random()` nonce is predictable and makes the replay-cache
  defense below meaningless. Or pass `autoNonce: true` and let the
  signer mint a fresh UUID v4 nonce (`crypto.randomUUID()`) per
  signature — the same wire shape, covered by the signature, echoed on
  `result.nonce`, and recorded by the replay cache; it is mutually
  exclusive with an explicit `nonce`, and `signResponse` /
  `addSignature` inherit it, so each appended label gets its own fresh
  nonce. Reusing one fixed nonce across signatures defeats replay
  detection (see SECURITY.md), so prefer `autoNonce` or a fresh
  `generateNonce()` per signature. `verifyRequest` returns it as `result.nonce`
  (the wire-seen value, reported before authenticity is established).
  For replay detection, pass a `ReplayCache` via
  `verifyRequest(req, { key, replayCache })`: a nonce already seen within
  the cache TTL fails with `NONCE_REPLAY` (fresh nonces are recorded only
  *after* the signature fully verifies, so forgeries can't pollute the
  cache). A failed single-label attempt leaves the nonce unrecorded, so
  the genuine request carrying it still verifies first time and only
  then replays (pinned by `test/nonceNotConsumedOnFailure.test.ts`).
  Entries are scoped by the signature's wire `keyid`, so two
  signers sharing one cache no longer collide on the same nonce string:
  a tenant's nonce cannot be consumed by another tenant's signature,
  and an attacker cannot plant a victim's nonce with their own key
  (their signature is legitimate, but it records the nonce under their
  own `keyid`). A keyid-less signature uses the empty scope, the old
  single-namespace behavior among keyid-less signers. The cache is only
  consulted when a signature actually carries
  a nonce, so a nonce-less signature bypasses it silently — set
  `requireNonce: true` alongside it when such signatures must be
  rejected instead: they then fail with `MISSING_NONCE` (an empty-string
  nonce counts as missing), checked after the cryptographic check and
  before the cache query. Replay-lifetime consistency: a cache only
  protects a signature while it still remembers the nonce, so a
  nonce-carrying signature verified with a cache must have a lifetime
  bounded inside the cache TTL — set `maxSignatureAgeSec` no larger
  than the TTL, or have the signer send an `expires` no more than the
  TTL past `created` (the tighter of the two governs), and the signature
  must carry `created` at all, since the lifetime cannot be anchored
  without it. Otherwise `verifyRequest` throws a caller configuration
  `Error`: after the cryptographic and freshness checks, so a forgery
  still reports `SIGNATURE_MISMATCH` and an already-dead signature keeps
  its clean verdict, but before the nonce is recorded, so a rejected
  verification never pollutes the cache. The check runs per label in
  `verifyAllLabels` (bound each label with `maxSignatureAgeSecByLabel`
  against its own store's TTL; a throwing label propagates out of the
  call) and for responses through `verifyResponse`. `ReplayCache`
  exposes its window as a read-only `cache.ttlSec`; a custom `NonceStore`
  that exposes no TTL is only checked for the unbounded cases. Without
  a cache configured nothing changes, and a nonce-less signature never
  consults the cache, so the check does not apply to it. A nonce longer than `MAX_NONCE_LENGTH`
  (256 characters) is rejected by `signRequest` as a configuration
  error; the cap is sign-side fail-fast only (see the tag bullet for
  the rationale). By default the cache is shared across
  `verifyAllLabels` labels, while `requireNonce` is judged per label. The
  shared store is keyed by (`keyid`, nonce) with no per-label
  partitioning, so callers have a hard contract: **one nonce per
  (`keyid`, label)** — if two labels on the same request carry the
  *same* nonce under the *same* `keyid` (e.g. a gateway reusing the
  merchant's nonce while appending its own signature under the same
  key), the first label records it and every later label is rejected
  with `NONCE_REPLAY`, even though both signatures are cryptographically
  valid. Two labels under *different* `keyid`s reusing the same nonce
  string no longer block each other — each records its own scoped
  entry. This is the intentional fail-closed semantic (pinned by
  `test/replay.test.ts`), not a bug: the store has no per-label
  partitioning, only per-`keyid` scoping, so a custom `NonceStore`
  must incorporate the `scope` argument into its own key the same way
  `ReplayCache` does — a store that ignores it silently keeps the old
  bare-nonce behavior. The CLI demo (`npm run demo`) shows the
  contract end to end with a plain `Map`-backed store: the same nonce
  under two keyids verifies twice with one entry per scope, the same
  keyid's second presentation is `NONCE_REPLAY`, and a forged
  signature records nothing, so the genuine signature still verifies
  first time (see the custom nonce store segment).
  Generate a fresh `generateNonce()` value for each label you sign —
  unless you deliberately partition the namespace with
  `replayCacheByLabel` (see the per-label replay stores section above),
  which gives each label its own store and lifts the one-nonce-per-label
  contract for labels in the map.
  Multi-verifier deployments still need a shared nonce store (see the
  Limitations and SECURITY.md). Call `cache.stats()` for observability:
  it returns a `{ size, hits, misses, evictions }` snapshot (expired-entry
  reclamation and LRU eviction both count as evictions); `cache.clear()`
  also resets the counters. For a read-only probe that must not change
  the verdict, `cache.has(nonce)` reports whether the nonce was already
  seen within the TTL — without recording an unseen nonce, refreshing
  the recency of a seen one, reclaiming expired entries, or touching
  the counters (an expired nonce reports as unseen, at the same TTL
  boundary `check()` uses). A clock that jumps backwards (an NTP
  correction, a VM restore) does not reopen the replay window: the
  replay test is `now - seenAt < ttlSec`, so a rewound `now` still
  reports a seen nonce as a replay, `has()` / `size` /
  `exportSnapshot()` keep the entry live, and `prune()` never drops a
  future-dated entry as expired — the entry only expires once the clock
  has advanced `ttlSec` past its first-seen time (pinned by
  `test/replayClockRewind.test.ts`). When a verified request's downstream
  processing fails and the client should retry the *same* request
  verbatim instead of minting a fresh nonce, `cache.release(nonce)`
  forgets exactly that nonce (returns `true` when it was tracked and
  is now forgotten, `false` when it was unseen or already expired, in
  which case nothing changes): after a release `has()` reports `false`
  and a later `check()` records it as first-seen, `stats().size` drops
  by one while the other counters are untouched, the released nonce no
  longer appears in `exportSnapshot()`, and sibling nonces keep their
  LRU recency. Only release a nonce whose request was *never executed*:
  releasing a nonce after its request ran reopens the replay window for
  that signed request, which is why the library never releases anything
  on its own. A single process can carry the cache across
  its own restart: `cache.exportSnapshot()` returns a detached,
  JSON-serializable `{ v: 2, entries }` snapshot of the live nonces with
  their original first-seen timestamps — entries are `[keyId, nonce,
  seenAt]` triples, so the scope travels with each nonce — and
  `ReplayCache.restore(snapshot, opts)` reloads it after strictly
  validating the shape (a corrupt snapshot throws a configuration error
  at startup instead of silently disabling replay protection). A `v: 1`
  snapshot (the old `[nonce, seenAt]` pairs) still restores, migrated
  to the empty scope, so its nonces block only keyid-less replays, never
  a keyed signer's same nonce; any other version is rejected. Expired
  entries are dropped at load, an over-capacity snapshot keeps the
  newest entries, TTLs keep counting from first sight rather than from
  the restore, and the observability counters restart at zero. A
  non-object `opts` (`null`, a string, a number) is rejected at the
  constructor and at both signed-restore entry points with
  `ReplayCache: opts must be an object` before any field is read, so a
  mis-shaped options object fails as a named configuration error
  instead of a bare `TypeError`. The three fields themselves —
  defaults, refusals and their order, LRU capacity, the exact
  TTL boundary, and the clock contract — are tabulated under
  [Replay cache option types](#replay-cache-option-types)
  below. The
  unsigned snapshot is trusted configuration only — anyone who can
  rewrite the persisted file can delete tracked nonces and reopen the
  replay window. For an integrity-protected form, use the opt-in signed
  envelope instead: `cache.exportSignedSnapshot(secret)` returns
  `{ v: 1, snapshot, mac }` (HMAC-SHA256 over the snapshot's canonical
  JSON; the secret is never written into the envelope), and
  `ReplayCache.restoreSignedSnapshot(envelope, secret, opts)` verifies
  the MAC before parsing the snapshot, so a tampered entry, a tampered
  `seenAt`, or a wrong secret is rejected at restore and installs
  nothing (a MAC-valid but structurally broken snapshot still fails
  the strict snapshot validation). Either export accepts an optional
  expiry — `exportSignedSnapshot(secret, { expiresAt })` or
  `{ maxAgeMs, now }` — written into the envelope as `expiresAt` and
  covered by the MAC, so a stolen envelope cannot resurrect an expired
  nonce set: restore rejects it once `now` is past `expiresAt`
  (restoring at exactly `expiresAt` still succeeds), before any
  snapshot parsing. An envelope without `expiresAt` never expires. A multi-signature deployment
  keeps one cache per label in `replayCacheByLabel`, so the same
  treatment exists per label: `exportSignedSnapshotsByLabel(caches,
  secret)` returns one signed envelope per label, and
  `ReplayCache.restoreSignedSnapshotsByLabel(envelopes, secret,
  opts)` MAC-verifies and restores every label atomically — any
  label failing rejects the whole batch and installs nothing. The
  unsigned per-label snapshot is trusted configuration only, like
  the single-cache one. `opts.expectedLabels` optionally pins the
  label set: an unknown/extra label (including a copied envelope
  filed under a label the deployment never had — the MAC covers a
  label's snapshot, not its name) or a missing expected label fails
  the restore. Both option shapes are tabulated field by field
  under [Replay cache signed snapshot option
  types](#replay-cache-signed-snapshot-option-types) below,
  including the export-side millisecond `now` versus the
  restore-side seconds clock, the snapshot the envelope wraps
  is tabulated field by field under [Replay cache snapshot
  types](#replay-cache-snapshot-types), and the envelope
  container itself — its four fields, MAC coverage, and restore
  validation order — is tabulated under [Replay cache signed
  snapshot envelope
  types](#replay-cache-signed-snapshot-envelope-types).
- **Application tag (RFC 9421 §2.3)**: pass `tag` to `signRequest` and it
  is emitted as a `tag` signature-input parameter — part of the signed
  `@signature-params` line, so a forged tag fails with
  `SIGNATURE_MISMATCH`. The tag binds the signature to one application
  protocol (e.g. `"payment-webhook-v1"`), which is the cross-protocol
  replay defense: protocols that share a key (a payment webhook and an
  admin API signed with the same gateway key, say) cannot replay each
  other's signatures when the verifier pins its protocol with
  `verifyRequest(req, { key, expectedTag: "payment-webhook-v1" })` —
  a different tag, or no tag at all, then fails with `TAG_MISMATCH`,
  checked after the cryptographic check so forgeries still report
  `SIGNATURE_MISMATCH`. `verifyRequest` returns the wire tag as
  `result.tag`; in `verifyAllLabels` the same expectation is judged
  per label, and each label can pin its own protocol via the optional
  `expectedTags` map (label→tag) — a label missing from it falls back
  to the global `expectedTag` (unset means no check for it). An
  empty-string tag is rejected by `signRequest` as a
  configuration error (it would bind nothing). Separately,
  `requireTag: true` rejects tag-less signatures outright with
  `MISSING_TAG` (an empty-string tag counts as missing) when no tag
  is pinned — for verifiers that must refuse protocol-agnostic
  signatures rather than merely pinning one protocol. It is checked
  alongside `requireCreated`/`requireExpires`, after the
  cryptographic check, and per label in `verifyAllLabels`; a
  signature that also fails a pinned `expectedTag` still reports
  `TAG_MISMATCH`.
- Minimal `Signature-Input` / `Signature` field parsing for verification.
- **Node http server adapter**: `fromNodeRequest(req, body, opts?)`
  normalizes an `http.IncomingMessage` into a `RequestLike` (absolute URL
  rebuilt from the `host` header, lowercased header names, multi-value
  headers joined with `", "`), so `verifyRequest` plugs straight into a
  webhook receiver — see the Quickstart receive→verify example. An
  `http2` compatibility-API request works too: the host falls back to
  the `:authority` pseudo-header, the scheme to `:scheme`, and
  pseudo-headers are stripped from the normalized headers map.
- **Fetch server adapter**: `fromFetchRequest(req, body)` normalizes a
  fetch-style server's `Request` (undici / WinterCG / edge runtime)
  into a `RequestLike` (absolute URL passed through verbatim, port
  included; same header conventions as `fromNodeRequest`; body read by
  the caller and passed in as `string | Buffer | Uint8Array`), so
  `verifyRequest` plugs straight into verifying signed requests where
  there is no `IncomingMessage`. An origin-form path is rebuilt as
  `http://<host><path>` from the `host` header, and a missing
  method/url/host throws a configuration `Error`. A fetch `Request`
  carries no trailers, so `;tr` components cannot verify through this
  adapter. See the Quickstart fetch receive→verify example.
- **Node http verified handler**: `createVerifiedHandler(verifyOpts,
  handler, opts?)` returns a standard `http.RequestListener` that
  buffers the body (default cap 1 MiB, `DEFAULT_MAX_BODY_BYTES`),
  verifies it, and only then calls `handler(req, res, result)` — a
  verification failure is answered 401 with exactly `{ error, code }`
  and the handler is never called, an oversized body is answered 413
  before any verification runs. `verifyOpts` is validated at
  handler-creation time by a dry-run verification (a misconfigured
  verifier throws `createVerifiedHandler: invalid verifyOpts: …` when
  the handler is built, never on the first live request), and the dry
  run never calls the key resolver or fetches. With opt-in
  `opts.signResponse` the wrapper also signs the handler's response
  before sending it, bound to the request it just verified. See the
  Quickstart handler example.
- **Fetch verified handler**: `createVerifiedFetchHandler(verifyOpts,
  handler, opts?)` is the fetch-API twin of `createVerifiedHandler`
  for WinterCG / edge runtimes: it returns `(req: Request) =>
  Promise<Response>`, streams the request body through the reader up
  to the same default cap (1 MiB, `DEFAULT_MAX_BODY_BYTES`, 413 past
  it before any verification runs), verifies it with `verifyRequest`
  (or `verifyAllLabels` when opt-in), and only then calls
  `handler(req, result)` — a verification failure is answered 401
  with exactly `{ error, code }` and the handler is never called.
  With opt-in `opts.signResponse` / `opts.signResponses` the wrapper
  also signs the handler's `Response` before returning it, bound to
  the request it just verified. The request body stream is consumed
  by verification, and a fetch `Request` carries no trailers, so a
  covered `;tr` component cannot verify through this handler. See the
  Quickstart fetch handler example. `createVerifiedFetchHandlerAsync`
  is the same loop with the key lookup awaited (`verifyRequestAsync` /
  `verifyAllLabelsAsync`), for keys behind an async lookup.
- **Node http client adapter**: `fromNodeResponse(res, body, opts?)`
  normalizes a client's received `http.IncomingMessage` into a
  `RequestLike` (response `statusCode` bound via `@status`, same header
  and trailer conventions), so `verifyRequest` plugs straight into
  verifying gateway-signed responses — pass `opts.request` (the request
  you sent) to enable covered `;req` request-binding components. See
  the Quickstart response receive→verify example.
- **Fetch client adapter**: `fromFetchResponse(res, body, opts?)`
  normalizes a `fetch()` `Response` into a `RequestLike` (response
  `status` bound via `@status`, same header conventions as
  `fromNodeResponse`, body read by the caller and passed in as
  `string | Buffer | Uint8Array`), so `verifyRequest` plugs straight
  into verifying gateway-signed responses fetched with the global
  `fetch` — pass `opts.request` (the request you sent) to enable
  covered `;req` request-binding components. A fetch `Response` carries
  no trailers, so `;tr` components cannot verify through this adapter.
  See the Quickstart fetch receive→verify example.
- **Verified fetch client**: `verifiedFetch(input, init?, opts)` signs
  the request (`opts.sign`, the `signRequest` options), fetches it
  (`opts.fetchImpl`, defaulting to the global `fetch`), reads the
  response body under `opts.maxBodyBytes` (default
  `DEFAULT_MAX_BODY_BYTES`, 1 MiB), and verifies it with
  `verifyResponse` — returning `{ response, body, verifyResult }` and
  throwing `VerifyError` on a failed verification, so the four-step
  manual path cannot be half-remembered. `opts.verify` is the
  `verifyResponse` options minus `request` (the helper anchors `;req`
  to the request it just signed); a non-2xx response is still verified
  and returned. With `verify.verifyAllLabels` the same one call
  verifies every signature on a multi-label response
  (`verifyAllResponseLabels`, fail-closed, `requiredLabels`,
  per-label results on `verifyResults`). The body is returned as a
  UTF-8 string by default, or as the raw `Buffer` with
  `responseBody: "bytes"`. See the Quickstart
  client example and SECURITY.md.
- **Response signing entry points**: `signResponse(res, opts)` /
  `verifyResponse(res, opts)` wrap the request-side API for the
  response shape (`{ status, headers, body? }`), covering `@status`
  by default (plus `content-digest` with a body). Response
  components only, except `;req` components when the triggering
  request is attached via the `request` option on both sides —
  request-derived components without `;req` are always rejected
  with a pointer to the request-side API. `verifyAllResponseLabels(res, opts)`
  is the multi-label twin: one `VerifyResult` per label in wire
  order, `requiredLabels` fail-closed, per-label `keys` — the
  multi-party settlement shape (`signResponse` + `addResponseSignature`).
  Both have throwing twins: `verifyResponseOrThrow(res, opts)` returns
  the verified identity on success and throws a `VerifyError` carrying
  the stable `.code` on failure, and
  `verifyAllResponseLabelsOrThrow(res, opts)` returns the per-label
  results when every label verifies and otherwise throws the first
  failing label's `VerifyError` with the full per-label array attached
  as `.verifyResults`. See the Quickstart response-signing example.
- **Multi-signature verification**: `verifyAllLabels(req, { key, keys })`
  parses every label from the `Signature-Input` header and verifies each
  one with `verifyRequest`, returning one `VerifyResult` per label in wire
  order. A failing label never blocks the remaining labels — built for
  multi-party flows (e.g. a merchant signature plus a payment-gateway
  signature on the same request). Pass per-label keys via the optional
  `keys` map; labels missing from it fall back to `key`. When each party
  signs with a different key id, pin them per label via the optional
  `expectedKeyIds` map (label→keyid); labels missing from it fall back to
  the global `expectedKeyId`. When each party signs for a different
  application protocol, pin the tags per label via the optional
  `expectedTags` map (label→tag); labels missing from it fall back to
  the global `expectedTag`. For resolver-based verification, pass
  per-label resolvers via the optional `keyResolvers` map
  (label→`(keyId) => KeyObject | undefined`) — handy when the parties'
  key ids live in separate keystores (merchant store vs gateway store);
  labels missing from it fall back to the global `keyResolver`.
  When each party rotates its own HMAC secret independently (merchant
  fixed ed25519 key, gateway mid-rollover with old and new secrets), pass
  per-label rotation lists via the optional `candidateKeysByLabel` map
  (label→`KeyObject[]`) — each label's list is tried in order with
  first-full-pass semantics, exactly like the global `candidateKeys`,
  and labels missing from it fall back to the global `candidateKeys`.
  A per-label list is never tried against another label, so a stale
  merchant candidate cannot widen the gateway's rotation surface.
  `keys`/`key` cannot be combined with either resolver or with any
  candidate list (configuration error). Duplicate labels are verified once (first occurrence); a
  request with no `Signature-Input` header yields an empty array — and
  an empty array passes a bare `results.every((r) => r.ok)` check, so
  a receiver policy that requires a co-signature must opt into the
  `requiredLabels` list (see below): each missing required label is
  appended as a `{ ok: false, code: "MISSING_REQUIRED_LABEL", label }`
  failure instead of being silently absent.
  First occurrence wins in full: the second occurrence's covered
  components and signature bytes are never verified, so tampering with
  them alone cannot change the verdict (and a duplicate label on the
  wire is not rejected, unlike `addSignature` at sign time).
  A repeated signature-input parameter (e.g. two `created=` values, case
  variants included) is ambiguous authenticated input and is rejected as
  `MALFORMED_SIGNATURE_INPUT` before any crypto runs — the parser never
  silently lets the later value win. The same fail-closed rule covers
  malformed values of known parameters: a `created`/`expires` that is not
  a bare integer (`1700000000.5`, `abc`, `"1700000000"`), a `keyid`/`alg`/
  `nonce`/`tag` that is not a quoted string (`keyid=123`), a parameter
  without a value, or trailing garbage after the last parameter are all
  rejected as `MALFORMED_SIGNATURE_INPUT` before any crypto runs — the
  parser never silently truncates a timestamp, drops a parameter, or
  skips leftover text. Unknown parameters are still ignored per RFC 9421
  §2.4, but only as well-formed `;name=value` pairs. The response side has the same
  entry point: `verifyAllResponseLabels(res, opts)` verifies every
  label on a signed response with the same per-label semantics
  (`keys`, `keyResolvers`, `expectedKeyIds`, `requiredLabels`, …)
  while keeping the response binding — `@status` still binds the
  status code, `;req` components still resolve against the attached
  triggering request — so a dual-signed settlement response
  (`signResponse` + `addResponseSignature`) needs no hand-assembled
  `RequestLike` to audit both parties.

```ts
import { verifyAllLabels } from "./dist/src/index.js";

const results = verifyAllLabels(signed, {
  key: merchantPublicKey,
  keys: { gateway: gatewayPublicKey },
});
for (const r of results) {
  console.log(r.label, r.ok ? "OK" : `FAILED (${r.code})`);
}
```

- **Multi-party signing**: `addSignature(signedReq, opts)` appends a second
  party's signature to an already-signed request, producing a genuine
  multi-label RFC 9421 §2.4 dictionary — the sign-side twin of
  `verifyAllLabels`. Both parties sign the same original request content
  (the existing `Signature-Input` / `Signature` headers are stripped
  before the second base is built, so dictionaries are never re-signed).
  Duplicate or empty labels fail fast with a clear error; appending to an
  unsigned request fails fast too. The input request is never mutated.
  A signed response's `status` is preserved on the returned object and
  passed through to the appended signature, so multi-party signing also
  works when `@status` is covered (merchant signs a response, gateway
  appends its own label over the same status).

```ts
import { addSignature, signRequest } from "./dist/src/index.js";

// merchant signs first with its own key
const merchantSigned = signRequest(req, {
  keyId: "merchant-key-1",
  alg: "ed25519",
  key: merchantPrivateKey,
  label: "merchant",
});
// payment gateway appends its own label without touching the merchant's
const dual = addSignature(merchantSigned, {
  keyId: "gateway-key-7",
  alg: "hmac-sha256",
  key: gatewaySecret,
  label: "gateway",
});
```

  The response side mirrors it: `addResponseSignature(signedRes, opts)`
  appends a second party's signature to an already-signed response, with
  the same rules — unique label, existing signature required, the wire
  `content-digest` algorithm wins over `opts.contentDigestAlg`, input
  never mutated. Each label verifies independently through
  `verifyResponse` (one `label` at a time) or together through
  `fromNodeResponse` + `verifyAllLabels`.

```ts
import { addResponseSignature, signResponse } from "./dist/src/index.js";

// merchant signs the settlement response first with its own key
const merchantSigned = signResponse(res, {
  keyId: "merchant-key-1",
  alg: "ed25519",
  key: merchantPrivateKey,
  label: "merchant",
});
// payment gateway appends its own label without touching the merchant's
const dual = addResponseSignature(merchantSigned, {
  keyId: "gateway-key-7",
  alg: "hmac-sha256",
  key: gatewaySecret,
  label: "gateway",
});
```

  The verify side has a throwing twin: `verifyAllLabelsOrThrow(req, opts)`
  returns the per-label success results (label, keyid, alg, nonce, tag,
  created, expires, coveredComponents) when every label verifies, and
  otherwise throws a `VerifyError` carrying the first failing label's
  stable `code` and `label`, with the full per-label array attached as
  `.verifyResults` on the thrown error — for a webhook receiver that rejects the
  whole request on the first bad signature instead of reporting
  per-signer outcomes. An unsigned request returns `[]` without
  throwing, exactly as `verifyAllLabels` does, and caller configuration
  errors (mutually exclusive key options) still throw a plain `Error`.
  The response side mirrors it: `verifyResponseOrThrow(res, opts)` and
  `verifyAllResponseLabelsOrThrow(res, opts)` throw the same way over
  `verifyResponse` / `verifyAllResponseLabels` (the multi-label one
  attaches the full per-label array as `.verifyResults` on the thrown
  error, so a bad gateway co-signature never hides the merchant label
  that verified).

## Exported constants

Every public constant exported from the package entry point, with its
current value. The numeric caps are fail-closed bounds: exceeding one is
rejected before signature-base construction or cryptographic work, never
silently truncated.

| Constant | Value | Purpose |
| --- | --- | --- |
| `DEFAULT_MAX_SIGNATURE_INPUT_LENGTH` | `65_536` | Default cap on the `signature-input` header, in UTF-8 bytes (`VerifyOptions.maxSignatureInputLength` overrides it). |
| `DEFAULT_MAX_SIGNATURE_LENGTH` | `65_536` | Default cap on the `signature` header, in UTF-8 bytes (`VerifyOptions.maxSignatureLength` overrides it). |
| `DEFAULT_MAX_BODY_BYTES` | `1_048_576` | Default request-body cap (1 MiB) for the verified-handler paths; oversized bodies are rejected with 413 before verification. |
| `MAX_COVERED_COMPONENTS` | `64` | Hard cap on covered components per signature, enforced symmetrically by signer and verifier parser. |
| `MAX_TAG_LENGTH` | `256` | Longest `tag` the signer will emit, in characters (sign side only; the verifier imposes no per-field tag cap). |
| `MAX_NONCE_LENGTH` | `256` | Longest `nonce`, in characters, enforced on both sides — the verifier rejects longer nonces with `NONCE_TOO_LONG` because the replay cache stores them verbatim. |
| `MAX_KEY_ID_LENGTH` | `256` | Longest `keyid` the signer will emit, in characters (sign side only; the verifier imposes no per-field keyid cap). |
| `MIN_RSA_MODULUS_BITS` | `2048` | RSA modulus floor for `rsa-pss-sha512` and `rsa-v1_5-sha256`, enforced on sign and verify. |
| `MIN_HMAC_SECRET_BYTES` | `32` | Minimum HMAC shared-secret length for `hmac-sha256`, enforced wherever a secret is consumed. |
| `MIN_HMAC_SHA512_SECRET_BYTES` | `64` | Minimum HMAC shared-secret length for `hmac-sha512`, enforced wherever a secret is consumed. |
| `SIGN_OPTION_KEYS` | 14 keys | The `SignOptions` field names the fail-closed unknown-option check accepts: `keyId`, `alg`, `key`, `created`, `expires`, `expiresInSec`, `label`, `nonce`, `autoNonce`, `tag`, `signatureAgent`, `coveredComponents`, `contentDigestAlg`, `structuredFieldTypes`. |
| `VERIFY_OPTION_KEYS` | 25 keys | The `VerifyOptions` field names the unknown-option check accepts: `key`, `keyResolver`, `singleKeyFallback`, `candidateKeys`, `label`, `now`, `clockSkewToleranceSec`, `expiredToleranceSec`, `requireCreated`, `requireExpires`, `requireNonce`, `requireTag`, `requireContentDigest`, `maxSignatureAgeSec`, `maxSignatureInputLength`, `maxSignatureLength`, `expectedKeyId`, `expectedTag`, `expectedSignatureAgent`, `algFallback`, `allowedAlgs`, `replayCache`, `requiredComponents`, `allowEmptyCoveredComponents`, `structuredFieldTypes`. |
| `VERIFY_ALL_OPTION_KEYS` | 47 keys | The `VerifyAllOptions` field names the unknown-option check accepts: `VERIFY_OPTION_KEYS` minus `label`, plus `keys`, `expectedKeyIds`, `expectedTags`, `expectedSignatureAgentByLabel`, `keyResolvers`, `candidateKeysByLabel`, `maxSignatureAgeSecByLabel`, `maxSignatureInputLengthByLabel`, `maxSignatureLengthByLabel`, `clockSkewToleranceSecByLabel`, `expiredToleranceSecByLabel`, `requiredComponentsByLabel`, `requiredLabels`, `algFallbackByLabel`, `allowedAlgsByLabel`, `requireCreatedByLabel`, `requireExpiresByLabel`, `requireNonceByLabel`, `replayCacheByLabel`, `requireTagByLabel`, `requireContentDigestByLabel`, `structuredFieldTypesByLabel`, `allowEmptyCoveredComponentsByLabel`. |

The CLI demo (`npm run demo`) walks three segments over these caps.
The length-limit segment walks three of them: a 256-character `keyid`
and `nonce` sign and verify at exactly `MAX_KEY_ID_LENGTH` /
`MAX_NONCE_LENGTH`, one character past either is refused at signing by
name, and a `signature` header one byte past
`DEFAULT_MAX_SIGNATURE_LENGTH` is refused at verification with
`SIGNATURE_TOO_LARGE`. The default-limit segment then walks the two
defaults: a `signature-input` header of exactly 65,536 bytes (a covered
header name padded to reach the cap) verifies at
`DEFAULT_MAX_SIGNATURE_INPUT_LENGTH` and one byte past it is refused
with `SIGNATURE_INPUT_TOO_LARGE`, and the `DEFAULT_MAX_BODY_BYTES`
boundary is shown at a scaled-down explicit `maxBodyBytes` of 64 bytes
through `createVerifiedFetchHandler` — a signed 64-byte body reaches
the business handler, a 65-byte body is answered 413 `BODY_TOO_LARGE`
before verification. The header-length precheck segment then calls
`checkSignatureHeaderLengths` itself — the gate the other two
segments reach only through `verifyRequest` — at explicit 96-byte
caps: both headers exactly at the caps pass with an `undefined`
verdict, one byte over either returns its named too-large verdict
(`SIGNATURE_INPUT_TOO_LARGE` / `SIGNATURE_TOO_LARGE`) instead of
throwing, the input header wins when both are over, a
96-character input carrying one two-byte `é` measures 97 bytes,
missing headers pass untouched, and the real 65,536-byte default
boundary is walked at the gate.

An option key outside these lists is a caller configuration error and
throws before any other validation runs, so a misspelled safety option
(for example `requireNonces` for `requireNonce`) can never be silently
ignored.

## Signature-Input parse types

The shapes behind the verifier-side parse layer: `parseSignatureInput`
turns one member of a `Signature-Input` field value into the
`ParsedSignatureInput` every verify path rebuilds the signature base
from, and `ResolveComponentOptions` carries the caller's
structured-field registry into `resolveComponent` /
`buildSignatureBase`. The Quickstart and the CLI demo walk the parse
end to end; this section collects the exact field sets and the
absent-value rules so a receiver debugging a signature can read the
parsed shape without opening the source.

`ParsedSignatureInput` — the return value of
`parseSignatureInput(fieldValue, label)`. It has exactly these three
fields, in this order:

| Field | Type | Notes |
| --- | --- | --- |
| `label` | `string` | The requested label, echoed verbatim (case included). Only that member is parsed: other members' components and parameters never leak into the result, and a label that is not present throws instead of returning a shape. |
| `componentIds` | `string[]` | The covered components in wire order. Each identifier's base and component-parameter names are lowercased, parameter values are kept verbatim (case included), and parameters stay in listed order — `"@method";bs;req` and `"@method";req;bs` are distinct stored forms (the signature-base rebuild canonicalizes the order). An empty inner list (`sig1=();…`) parses to `[]` at this layer; rejecting it is verifier policy (`EMPTY_COVERED_COMPONENTS` unless `allowEmptyCoveredComponents` opts out). |
| `params` | `SignatureParams` | The member's signature parameters (table below). Keys appear in wire order. |

`SignatureParams` — the parameter half of the shape. Every field is
optional, and an absent parameter means the key is not present at
all: reading it yields `undefined`, but `"tag" in params` is `false`
and `Object.keys(params)` never lists it. A member with no parameters
parses to `params: {}`.

| Field | Wire form | Notes |
| --- | --- | --- |
| `created?: number` | bare integer (`;created=1700000000`) | Unix seconds as read, sign included: the parser carries the integer, freshness judgement (`requireCreated`, `maxSignatureAgeSec`) is the verifier's. Parameter names match case-insensitively (`;Created=` lands here). |
| `expires?: number` | bare integer | Same parse-layer rule as `created`; expiry judgement is the verifier's. |
| `keyid?: string` | quoted string (`;keyid="k1"`) | Backslash escapes are unescaped (`"a\"b\\c"` reads as `a"b\c`); the value's case is preserved. |
| `alg?: string` | quoted string | The signature algorithm name as carried; allowlist checks are the verifier's. |
| `nonce?: string` | quoted string | The replay nonce as carried; length and replay-window checks are the verifier's. |
| `tag?: string` | quoted string | The application tag as carried. |

Unknown parameters are ignored per RFC 9421 §2.4: they are consumed
as one well-formed `;name=value` pair (so malformed input cannot hide
behind an unknown name) but never surface in `params`. Each parse
returns fresh objects — mutating a returned `componentIds` or
`params` affects neither another parse nor the next parse of the same
field value — and whitespace around the member, the inner list, and
the parameters does not change the resulting shape.

`ResolveComponentOptions` — the options argument of
`resolveComponent(id, req, params, options?)` and
`buildSignatureBase(componentIds, req, params, options?)`. It has a
single field:

| Field | Default | Notes |
| --- | --- | --- |
| `structuredFieldTypes?: Record<string, StructuredFieldType>` | unset (no registry) | A field-name → `"dictionary" \| "list" \| "item"` registry (RFC 9651 types). Field names match case-insensitively. It affects only `;sf` and `;key` components: a registered field is parsed only as its registered type under `;sf` (a value that only parses as another type fails closed instead of being rescued by the Dictionary → List → Item trial order), and under `;key` a field registered as a List or an Item fails closed naming the registered type, while a Dictionary registration behaves exactly as unregistered. Plain components and `;bs` ignore the registry (`;bs` binds raw bytes, so a registry entry changes nothing there), and `;sf` combined with `;bs` / `;key` still fails closed before any serialization runs. Omitting the options, passing `{}`, and passing an empty registry are equivalent: unregistered fields keep the trial order. The registry is caller configuration, never wire data — the same map the sign/verify options carry as `structuredFieldTypes`. |

## Key generation

Every key-material generator exported from the package entry point. The
asymmetric generators take no arguments and return
`{ publicKey, privateKey }` as `node:crypto` `KeyObject`s; the `alg`
column is the RFC 9421 signature-algorithm value the pair is minted for,
and the JWK column is the shape the matching public-key exporter emits
(the private exporter adds the private members).

| Generator | Key material | `alg` | Public JWK |
| --- | --- | --- | --- |
| `generateEd25519KeyPair()` | Ed25519 | `ed25519` | `exportPublicKeyJwk` → `{ kty: "OKP", crv: "Ed25519", x }` |
| `generateP256KeyPair()` | NIST P-256 (secp256r1) | `ecdsa-p256-sha256` | `exportPublicKeyJwkP256` → `{ kty: "EC", crv: "P-256", x, y }` |
| `generateP384KeyPair()` | NIST P-384 (secp384r1) | `ecdsa-p384-sha384` | `exportPublicKeyJwkP384` → `{ kty: "EC", crv: "P-384", x, y }` |
| `generateP521KeyPair()` | NIST P-521 (secp521r1) | `ecdsa-p521-sha512` | `exportPublicKeyJwkP521` → `{ kty: "EC", crv: "P-521", x, y }` |
| `generateRsaPssKeyPair()` | RSA, 2048-bit modulus | `rsa-pss-sha512` | `exportPublicKeyJwkRsa` → `{ kty: "RSA", n, e }` |
| `generateRsaV15KeyPair()` | RSA, 2048-bit modulus | `rsa-v1_5-sha256` | `exportPublicKeyJwkRsa` → `{ kty: "RSA", n, e }` |
| `generateHmacSecret(alg?, bytes?)` | Random shared secret (`Buffer`) | `hmac-sha256` (default) or `hmac-sha512` | `exportSymmetricKeyJwk` → `{ kty: "oct", k }` (secret material) |

The two RSA generators mint identical plain RSA key material: one RSA
key can serve both `rsa-pss-sha512` and `rsa-v1_5-sha256`, because
padding and hash are chosen per signature by the `alg` parameter, never
by the key — and the shared JWK carries no `alg`, so the two are
distinguished solely by the `alg` in `signature-input`. 2048 bits is
the enforced floor (`MIN_RSA_MODULUS_BITS`); production deployments
should prefer 3072 bits or more, and prefer `rsa-pss-sha512` or
`ed25519` over the legacy v1.5 padding for new deployments.
`generateHmacSecret` defaults to the per-algorithm length floor (32
bytes for `hmac-sha256`, 64 for `hmac-sha512`) and refuses an explicit
length below it; wrap the returned `Buffer` with `secretKey()` before
signing or verifying.

## SignAlg types

`SignAlg` is the closed union of signature algorithms this library
implements — the value `SignOptions.alg` accepts on the sign side
(plus the `"infer"` derivation below), the value written verbatim as
the `alg` parameter in `signature-input`, the value
`VerifyOptions.allowedAlgs` whitelists, and the value echoed back as
`VerifyResult.alg`. Dispatch on both sides is by the declared
algorithm, never by guessing from the key: the sign side checks the
pairing before any crypto runs, and the verify side runs exactly the
branch the wire `alg` names. The eight members:

| Member | Sign key (`SignOptions.key`) | Verify key | Signature form and pairing rule |
| --- | --- | --- | --- |
| `"ed25519"` | Ed25519 private `KeyObject` (`generateEd25519KeyPair`) | Ed25519 public `KeyObject` | Pure Ed25519 over the signature base (RFC 9421 §3.3.7); 64-byte signature. |
| `"hmac-sha256"` | Secret `KeyObject` of ≥ 32 bytes (`secretKey(generateHmacSecret())`) | The same secret | HMAC-SHA-256 (RFC 9421 §3.3.3); 32-byte MAC, compared in constant time after a length check. The 32-byte floor is enforced on both sides — a shorter secret is a configuration error, never a signature. |
| `"hmac-sha512"` | Secret `KeyObject` of ≥ 64 bytes (`secretKey(generateHmacSecret("hmac-sha512"))`) | The same secret | HMAC-SHA-512; 64-byte MAC, constant-time compare as above. The floor is paired with the hash (RFC 2104 §3): a 32–63 byte secret that satisfies `hmac-sha256` is refused here on both sides, and the differing MAC lengths mean the two HMAC algorithms can never be confused with each other. |
| `"ecdsa-p256-sha256"` | P-256 private `KeyObject` (`generateP256KeyPair`) | P-256 public `KeyObject` | ECDSA with SHA-256; the signature value is the raw r‖s concatenation, each integer padded to 32 octets (64 total, RFC 9421 §3.3.4) — not DER, and there is no DER fallback on either side. |
| `"ecdsa-p384-sha384"` | P-384 private `KeyObject` (`generateP384KeyPair`) | P-384 public `KeyObject` | ECDSA with SHA-384; raw r‖s at 48 octets per integer (96 total, §3.3.5). |
| `"ecdsa-p521-sha512"` | P-521 private `KeyObject` (`generateP521KeyPair`) | P-521 public `KeyObject` | ECDSA with SHA-512; raw r‖s at 66 octets per integer (132 total, §3.3.6). The three EC limb widths are pinned separately on both sides, so a signature from one curve can never be re-read as another's. |
| `"rsa-pss-sha512"` | RSA private `KeyObject`, ≥ 2048-bit modulus (`generateRsaPssKeyPair`) | RSA public `KeyObject` | RSASSA-PSS with SHA-512, MGF1-SHA-512, fixed 64-byte salt (§3.3.1); probabilistic — the same base signs to different bytes every time, so verifiers re-verify rather than re-sign-and-compare. The modulus floor is enforced on both sides. |
| `"rsa-v1_5-sha256"` | RSA private `KeyObject`, ≥ 2048-bit modulus (`generateRsaV15KeyPair` — the same RSA material as PSS) | RSA public `KeyObject` | RSASSA-PKCS1-v1_5 with SHA-256 (§3.3.2); deterministic — same base and key always produce the same bytes. Included for legacy gateway/webhook interoperability; prefer PSS or ed25519 for new deployments. The shared RSA JWK carries no `alg`, so the two RSA algorithms are distinguished solely by the wire `alg`, and a signature minted under one padding never verifies under the other. |

The rules around the table:

- **Names match exactly, case included.** `"ED25519"` is not
  `"ed25519"`: the sign side throws `signRequest: unsupported alg
  "ED25519"` before building anything, and the verify side returns
  `UNSUPPORTED_ALG` for a miscased or unknown wire value. There is
  no case folding anywhere in the dispatch.
- **Key-shape mismatches fail before crypto.** On the sign side an
  `alg` paired with the wrong key shape (an Ed25519 `alg` with a
  P-256 key, a secret under an asymmetric `alg`, and so on) throws
  `signRequest: alg "…" is incompatible with the key (…)`. On the
  verify side the same mismatch on the default path is an
  `ALG_NOT_ALLOWED` verdict, not an exception — a foreign signer
  cannot force a throw by declaring a mismatched `alg`, and
  `verifyAllLabels` keeps its per-label isolation. (Under the
  `algFallback: "infer"` opt-in the mismatch is a caller
  configuration error and does throw, since the caller asked the
  library to trust the key's shape.)
- **`"infer"` is a derivation, not a ninth algorithm.**
  `SignOptions.alg: "infer"` resolves the member from the key's
  shape at signing time — secret → `hmac-sha256`, Ed25519 →
  `ed25519`, each NIST curve → its matching `ecdsa-p*-*`, RSA →
  `rsa-pss-sha512` — and writes the resolved value into
  `signature-input` exactly as an explicit `alg` would, so the wire
  shape is identical either way. A secret never infers
  `hmac-sha512` (a secret carries no signal naming the hash) and
  RSA never infers `rsa-v1_5-sha256`; name those explicitly. An
  unmappable shape (e.g. a secp256k1 key) is a configuration error
  thrown before the signature base is built. The verify side
  applies the same mapping only under `algFallback: "infer"` and
  only when the wire carries no `alg` at all; with no opt-in an
  `alg`-less signature defaults to `ed25519`.
- **`allowedAlgs` is a policy gate over the union.**
  `VerifyOptions.allowedAlgs` must be a non-empty array of `SignAlg`
  members — an entry naming anything else is a configuration error
  at call time. A signature whose wire `alg` is outside the
  whitelist fails with `ALG_NOT_ALLOWED` before any crypto work,
  and the gate also covers the effective algorithm of an `alg`-less
  signature (the `ed25519` default or the inferred member), so the
  whitelist cannot be bypassed by omitting `alg`.

## JWK key types

The plain-object JWK shapes the exporters above emit and the importers
accept (see the JWK distribution walkthrough in the Quickstart for the
export → wire → import flow). Every string member is base64url; the
byte lengths below are the decoded lengths. The public shapes carry
the optional `use` / `key_ops` members only when the exporter ran with
`includeUsage: true` (see `ExportPublicKeyJwkOptions` below) — by
default the bare shape is emitted. The private shapes are secret
material: they carry no `use` / `key_ops` members as exported, and
must only travel over a channel already trusted for the key itself.

| Type | Required members | Notes |
| --- | --- | --- |
| `Ed25519PublicJwk` | `kty: "OKP"`, `crv: "Ed25519"`, `x` (32-byte public key) | Optional `use: "sig"` and `key_ops: ["verify"]`, present only with `includeUsage: true`. |
| `Ed25519PrivateJwk` | `kty: "OKP"`, `crv: "Ed25519"`, `x` (32 bytes), `d` (32-byte private seed) | The public shape plus `d`; no `use` / `key_ops` members. |
| `P256PublicJwk` | `kty: "EC"`, `crv: "P-256"`, `x` and `y` (32-byte coordinates) | Optional `use` / `key_ops` as above. |
| `P256PrivateJwk` | `kty: "EC"`, `crv: "P-256"`, `x`, `y`, `d` (32-byte private scalar) | The public shape plus `d`; no `use` / `key_ops` members. |
| `P384PublicJwk` | `kty: "EC"`, `crv: "P-384"`, `x` and `y` (48-byte coordinates) | Optional `use` / `key_ops` as above. |
| `P384PrivateJwk` | `kty: "EC"`, `crv: "P-384"`, `x`, `y`, `d` (48-byte private scalar) | The public shape plus `d`; no `use` / `key_ops` members. |
| `P521PublicJwk` | `kty: "EC"`, `crv: "P-521"`, `x` and `y` (66-byte coordinates) | Optional `use` / `key_ops` as above. |
| `P521PrivateJwk` | `kty: "EC"`, `crv: "P-521"`, `x`, `y`, `d` (66-byte private scalar) | The public shape plus `d`; no `use` / `key_ops` members. |
| `RsaPublicJwk` | `kty: "RSA"`, `n` (modulus), `e` (public exponent, typically `"AQAB"` = 65537) | No `crv`, and the bare shape carries no `alg` — one JWK serves both RSA algorithms. Optional `use` / `key_ops` as above. |
| `RsaPrivateJwk` | `kty: "RSA"`, `n`, `e`, `d` (private exponent), `p`, `q` (prime factors), `dp` (`d mod (p-1)`), `dq` (`d mod (q-1)`), `qi` (`q^-1 mod p`) | The full CRT set is required; an `n`/`e`/`d`-only export is refused at import. No `use` / `key_ops` members. |
| `HmacJwk` | `kty: "oct"`, `k` (shared secret bytes, no padding) | Optional `kid` and `alg` (`"HS256"` \| `"HS512"`), recorded from the export options; optional `use` / `key_ops` as above. The JWK *is* the secret. |

The two exporter option shapes:

| Type | Fields | Notes |
| --- | --- | --- |
| `ExportPublicKeyJwkOptions` | `includeUsage?: boolean` | Shared by the five public-key exporters and `buildJwksDocument`. Defaults to `false`; when `true`, the exported JWK gains `use: "sig"` and `key_ops: ["verify"]` (RFC 7517 §4.2/§4.3). A JWK carrying neither field is still accepted on import. |
| `ExportSymmetricKeyJwkOptions` | `alg?: "HS256" \| "HS512"`, `kid?: string`, `includeUsage?: boolean` | `alg` sets the secret-length floor enforced at export (`"HS256"` → ≥ 32 bytes, `"HS512"` → ≥ 64 bytes) and is recorded as the JWK's `alg` member; when omitted it defaults to `"HS256"` semantics and the `alg` member is omitted. `kid` must be a non-empty string when given. `includeUsage` behaves as above. |

## JWKS document types

The document layer above the single-key shapes: `buildJwksDocument`
turns public keys into the `{ keys: [...] }` document (RFC 7517 §5) a
signer serves from `/.well-known/jwks.json`, and `JwksKeyStore` is the
consuming half that fetches it and resolves keys by `kid`. Serve
`JSON.stringify(doc)` over HTTPS (see SECURITY.md); rotation is a new
document with the new `kid` added, and the retired `kid` removed once
verifiers have re-fetched.

| Type | Fields | Notes |
| --- | --- | --- |
| `JwksDocument` | `keys: JwksDocumentKey[]` | The only member. Input order is preserved in `keys`, but resolution is by `kid`, so a reordered or JSON-round-tripped document verifies identically. An empty entries array builds `{ keys: [] }` — the builder enforces no minimum. |
| `JwksDocumentEntry` | `key: KeyObject`, `kid: string` | One entry to publish. `key` is a public `KeyObject` (the `.publicKey` half of a generated pair); `kid` is non-empty and unique across the document — the same identifier the signer puts in `signRequest`'s `keyId` and the verifier's store resolves by, so publish and consume must agree on it. A duplicate is refused at build time: it would make the published document ambiguous (the consuming store lets the later entry win, so the publisher must not ship one). |
| `BuildJwksDocumentOptions` | `includeUsage?: boolean` | Defaults to `false`. When `true`, every entry additionally carries `use: "sig"` and `key_ops: ["verify"]` (RFC 7517 §4.2/§4.3), forwarded to the per-key exporters — the same flag and semantics as `ExportPublicKeyJwkOptions` above. A non-object `opts` or a non-boolean `includeUsage` is refused at build time. |

`JwksDocumentKey` is the discriminated union of the five public shapes
above, each tagged with its `kid` and its JWA `alg` (RFC 7517 §4.4).
A document member is exactly the bare exporter output plus `kid` and
`alg`, in that member order — the base members first, then
`use` / `key_ops` when `includeUsage` is on, then `kid`, then `alg`:

| Member | Base shape | `alg` |
| --- | --- | --- |
| `Ed25519PublicJwk & { kid, alg }` | `kty: "OKP"`, `crv: "Ed25519"`, `x` (32-byte public key) | `"EdDSA"` |
| `P256PublicJwk & { kid, alg }` | `kty: "EC"`, `crv: "P-256"`, `x` and `y` (32-byte coordinates) | `"ES256"` |
| `P384PublicJwk & { kid, alg }` | `kty: "EC"`, `crv: "P-384"`, `x` and `y` (48-byte coordinates) | `"ES384"` |
| `P521PublicJwk & { kid, alg }` | `kty: "EC"`, `crv: "P-521"`, `x` and `y` (66-byte coordinates) | `"ES512"` |
| `RsaPublicJwk & { kid, alg }` | `kty: "RSA"`, `n` (modulus), `e` (public exponent, typically `"AQAB"` = 65537) | `"PS512"` |

The boundary rules around the union:

- The bare `exportPublicKeyJwk*` helpers emit no `alg` and no `kid`
  (they are also the snapshot-export shape, which stays `alg`-free);
  only the published document gains both. The private shapes and
  `HmacJwk` never appear in a document: no member carries `d` or `k`,
  so a built document never carries private material.
- RSA is labeled `PS512` because `rsa-pss-sha512` is the library's RSA
  default. The label does not fence the key to PSS: verification keys
  off the signature-input `alg`, and `JwksKeyStore.refresh()` accepts
  either `PS512` or `RS256` for an RSA entry, so an
  `rsa-v1_5-sha256` signature verifies under the same published key.
- Build-time refusals are configuration `Error`s, never verification
  results: a non-array `entries`, a non-object entry, an empty or
  duplicate `kid`, a secret key (publishing an `oct` entry would hand
  the shared secret to every verifier), a private key (pass the public
  half), and any key shape outside the five families above. The
  builder reads only `key`, `kid`, and `includeUsage`; extra
  properties on entry or options objects are ignored at runtime (the
  types do not declare them), and the inputs are never mutated.
- A document built here is exactly the shape `JwksKeyStore` consumes:
  it round-trips through `refresh()` and `resolve()` unchanged, with
  or without `includeUsage`.

## JWKS key store option types

The three option shapes behind the consuming half above:
`JwksKeyStoreOptions` configures the store at construction,
`JwksRefreshOptions` carries the per-call cancellation signal, and
`JwksAutoRefreshOptions` configures the opt-in polling timer. The
Quickstart walks the refresh, staleness, timeout, body-limit, retry,
and auto-refresh behaviour end to end; this section collects every
field with its default and its validation rule in one place. Every
illegal value below is a configuration `Error` thrown before any
fetch or timer exists — never a verification result — and the
constructor's `url` argument is checked the same way: a non-empty
string, a parseable URL, and an `http:` or `https:` scheme. The same
`JwksKeyStoreOptions` also configure the store built by
`JwksKeyStore.restore()` / `fromSnapshot()` / `fromSignedSnapshot()`,
validated exactly like the constructor's.

`JwksKeyStoreOptions`, from `new JwksKeyStore(url, opts)` — every
field is optional, and an omitted field is zero behavior change:

| Field | Default | Validation and semantics |
| --- | --- | --- |
| `fetchImpl?: JwksFetchImpl` | The global `fetch` | Must be a function when given. Receives `(url, init?)`, where `init` carries `If-None-Match` only when the store holds a remembered `ETag`, and resolves with a `JwksFetchResponse`. A custom implementation never receives an abort signal: `fetchTimeoutMs` and a `refresh({ signal })` abort apply to the default fetch only, an in-flight custom fetch runs to completion, and the abort is honoured before the snapshot is swapped (a retry wait between attempts is still cut short). The `maxBodyBytes` and `requireHttps` redirect guarantees also depend on what the custom response reports (`text()` / `headers` / final `url`). |
| `ttlSec?: number` | `300` | Must be a finite number > 0. Seconds a fetched snapshot counts as fresh for `isStale()` — advisory only: `resolve()` keeps serving the last good snapshot past the TTL until a refresh succeeds, unless `maxStaleSec` opts into the hard cutoff. A response's `Cache-Control: max-age` can only shorten it: the effective TTL is `min(ttlSec, max-age)`, a missing or malformed `max-age` leaves `ttlSec` in force, and `Expires` is not consulted. |
| `maxStaleSec?: number` | Unset (no cutoff) | Must be a finite number > 0 when set. The opt-in hard cutoff: once the snapshot's age is strictly greater than this bound, `resolve()` returns `undefined` for every `keyid` (verification fails closed as `KEY_RESOLUTION_FAILED`); an age exactly equal to the bound still resolves. A restored snapshot is judged from its `fetchedAtSec` the same way. Refusals count in `stats()` as `staleResolutions` and as `misses`. The cutoff only gates resolution — it never triggers a refresh — and while it is set, a non-finite clock reading throws from `resolve()`; with it unset, `resolve()` never reads the clock. |
| `now?: () => number` | The wall clock (`Math.floor(Date.now() / 1000)`) | Must be a function when given. Returns unix seconds, the same convention as the replay and memoizer clocks. Every reading must be finite: a `NaN` / `Infinity` / non-number reading throws a configuration `Error` before any state changes, instead of leaving `isStale()` false forever. |
| `fetchTimeoutMs?: number` | Unset | Must be a positive integer (milliseconds). Bounds each default-fetch attempt with an `AbortController`; a timeout throws `JwksKeyStore: JWKS fetch timed out after Nms`, leaves the previous snapshot and freshness untouched, counts once as a refresh failure, and is terminal for retries. A caller signal aborts the same controller and wins over the deadline, so the aborted error is thrown instead of the timeout one. A custom `fetchImpl` must implement its own timeout. |
| `maxBodyBytes?: number` | `1_048_576` (1 MiB) | Must be a positive integer (bytes). Enforced before any parse, in two layers: a `Content-Length` precheck rejects an over-cap body without reading it, and a post-read check measures the body's UTF-8 byte length before `JSON.parse`. An over-limit response throws `JwksKeyStore: JWKS response from <url> exceeds the <max> byte body limit (…)`, is fail-closed, and is terminal for retries. A custom response offering only `json()` cannot be measured, so the limit is not enforced on that path. |
| `requireHttps?: boolean` | `false` | Must be a boolean when given. When `true`, an `http:` endpoint is refused at construction, and a refresh whose response reports a final `url` on `http:` throws `JwksKeyStore: JWKS fetch redirected to insecure http: <url>` with the snapshot untouched. A custom `fetchImpl` that reports no final `url` cannot be checked and passes through unchecked, not verified. |
| `fetchRetries?: number` | `0` (single attempt) | Must be a non-negative integer. Only transient failures retry: network errors, HTTP 5xx, and HTTP 429. Every other 4xx, a malformed document, an over-limit body, and a `fetchTimeoutMs` abort are terminal. One `refresh()` call counts once in `stats()` however many attempts it made. |
| `fetchBackoffMs?: number` | `1000` | Must be a finite number >= 0; `0` retries immediately. The fixed delay between retry attempts — fixed, not exponential — used whenever a retryable failure carries no usable `Retry-After` header. |
| `fetchMaxRetryDelayMs?: number` | `60_000` | Must be a finite number >= 0. Caps the delay honoured from a `Retry-After` header on a 429 or 503 (delay-seconds, or an HTTP-date measured against the `now` clock): a longer ask waits exactly this long, never longer. A missing, unparseable, or negative header falls back to `fetchBackoffMs` instead of throwing. |
| `sleepImpl?: JwksSleepImpl` | A `setTimeout`-based sleep | Must be a function when given. `(ms) => Promise<void>`, awaited between fetch retries; inject a recording stub in tests to pin the requested delays without waiting for them. A caller abort interrupts the wait at once and starts no new attempt. |

`JwksRefreshOptions`, from `refresh(opts)` and
`refreshIfStale(opts)` — today a single field. A non-object options
value, or a `signal` that is not an `AbortSignal`, is a configuration
error thrown before any fetch is attempted:

| Field | Semantics |
| --- | --- |
| `signal?: AbortSignal` | Caller cancellation for this refresh. Already aborted when `refresh()` is called: throws `JwksKeyStore: JWKS refresh aborted` at once — no fetch, no joining a refresh already in flight, and `stats()` does not move. Firing mid-refresh: cancels the default fetch, interrupts any retry backoff wait, starts no new attempt, throws the same aborted error, and counts once as a refresh failure, with the previous snapshot untouched. Two limits: a custom `fetchImpl` never receives the signal, so its in-flight fetch runs to completion and the abort is honoured before the snapshot is swapped (and before a `304` advances freshness); and a call that joins a refresh already in flight shares that refresh's outcome, so its own signal is ignored. `refreshIfStale()` passes the signal through, with one difference: a signal already aborted when it is called returns `false` without fetching instead of throwing (a fresh snapshot also returns `false`; a stale one delegates and returns `true`). `startAutoRefresh()` ticks take no signal and never pass one through. |

`JwksAutoRefreshOptions`, from
`startAutoRefresh(intervalMs, opts)`. The `intervalMs` argument
itself must be a finite number > 0 — fractional and very large
finite values pass through to the interval implementation verbatim —
and validation runs in a fixed order, all before any timer is
created: `intervalMs` first, then `onError`, then
`setIntervalImpl`, and only then the already-running check, so a
malformed option reports its own error even while a timer is
running, and a rejected start leaves the store startable. An
explicit `undefined` field is exactly an absent one; `null` is not —
it fails the function check — and a `null` options object itself
throws a `TypeError` (after the `intervalMs` check, which runs
first). Starting a second auto-refresh while one is running throws —
stop the first one, or `clear()` the store, first; after either, a
fresh `startAutoRefresh()` restarts cleanly with its own interval,
and `stats()` keep counting across the restart. Each tick is a
`refreshIfStale()` call, so a fresh snapshot costs no fetch and no
`stats()` change. The call returns `stop()`: idempotent, it cancels
only its own timer (never one started by a later
`startAutoRefresh()`, including after `clear()`), `clear()` stops
the timer too, and a refresh already in flight when `stop()` runs
still installs its snapshot when it settles — `stop()` cancels
future ticks only:

| Field | Default | Validation and semantics |
| --- | --- | --- |
| `onError?: (err: Error) => void` | Unset | Must be a function when given. Called with the refresh error when a scheduled tick fails. Without it the failure is silently swallowed and the next tick retries as usual, so a JWKS outage degrades to staleness instead of crashing the process; an `onError` that itself throws is swallowed too — the timer never raises an uncaught exception, and the next tick still retries. The error handed to `onError` is always an `Error`: a refresh that rejects with a non-Error value (a custom `fetchImpl` surface throwing a raw string, say) is contained as `new Error(String(value))` for `onError`, even though a direct `refresh()` call rejects with the raw value. A successful tick never calls `onError`. |
| `setIntervalImpl?: JwksSetIntervalImpl` | The global `setInterval`, wrapped | Must be a function when given. `(callback, ms) => JwksAutoRefreshTimer`: the returned handle's `unref()` is called once at start when it is a function (so the timer never holds the process open on its own), and its `clear()` — which must be safe to call more than once — runs when `stop()` or `clear()` stops the timer. Inject a stub in tests to fire ticks deterministically without waiting for real time. A missing or non-function `unref` is skipped. If the implementation itself throws, or its handle's `unref()` throws, that error propagates out of `startAutoRefresh()` before the timer is stored — nothing is left running (a handle whose `unref()` threw is never cleared through the store), and a retry with a working implementation starts normally. |

## JWKS rotation under cancellation

Key rotation is the moment a verifier can least afford a torn
state: the old key set must keep serving until the new one has
fully arrived, and a cancelled rotation must leave the live set
exactly as it was. `JwksKeyStore` treats caller cancellation as a
first-class part of that contract. Every abort check sits *before*
a state change — before the snapshot swap, before a `304` advances
freshness, before the body is even read — so no interleaving of
"abort fired" and "fetch returned" can install half a rotation,
extend freshness on a response nobody accepted, or count a
refresh that never happened. Cancellation is how a gateway shuts
down cleanly or abandons a replaced endpoint without waiting out
a hung fetch, and the store's answer is always the same shape:
the previous snapshot keeps resolving, `lastRefreshedAt` does not
move, and `stats()` tells the truth about what was attempted.

The check order is fixed. Options are validated first (a
non-object options value, or a `signal` that is not an
`AbortSignal`, is a configuration `Error` before any fetch — and
for `refreshIfStale()` before the freshness shortcut, so a broken
options bag is reported even when no refresh was needed). Then
the pre-aborted check runs, before the single-flight join: a
signal already aborted when `refresh()` is called throws
`JwksKeyStore: JWKS refresh aborted` at once without fetching,
without joining a refresh already in flight, and without moving
any counter — no refresh was attempted, so there is no failure to
count. The same pre-aborted signal makes `refreshIfStale()`
return `false` instead of throwing, for the same reason: a
cancelled caller asked for no refresh, and `false` reports that
none happened. Only then does a call join or start the one
in-flight fetch.

Where the abort lands decides what it interrupts, never what it
corrupts:

| Abort lands | `refresh()` outcome | Snapshot and freshness | `stats()` |
| --- | --- | --- | --- |
| Before the call (signal already aborted) | Throws the aborted error synchronously; no fetch, no join | Untouched | Nothing moves |
| During the default fetch | The fetch is cancelled through the same controller the `fetchTimeoutMs` deadline uses (the caller's abort wins over the deadline); rejects with the aborted error | Untouched | `refreshFailures` +1 |
| During a custom `fetchImpl` | The in-flight call runs to completion (it never receives the signal), then the abort is honoured before any state change; rejects with the aborted error | Untouched — including a slow `304`, which does not advance freshness | `refreshFailures` +1; `notModified` and `conditionalRefreshes` do not move |
| During the body read | The read finishes, then the abort is honoured before the swap; rejects with the aborted error | Untouched | `refreshFailures` +1 |
| Before a fetch failure surfaces | The aborted error wins over the wrapped fetch failure, and the retry policy never starts | Untouched | `refreshFailures` +1 |
| During a retry backoff wait (including a `Retry-After` wait, and an abort landing inside the sleep itself) | The wait is cut short and no new attempt starts; rejects with the aborted error | Untouched | `refreshFailures` +1 |
| On a joiner (a call sharing another caller's in-flight refresh) | The joiner's own signal is ignored and the shared outcome is delivered; a *pre-aborted* joiner never joins (see above) | Follows the shared refresh | Counts once, with the shared flight |
| After the refresh settles | Nothing: the settled outcome and its counting stand | As the refresh left them | Unchanged; the spent signal refuses reuse as the pre-aborted case |

Two honest limits bound the guarantee. A custom `fetchImpl`
cannot be interrupted — only its *result* can be refused — so a
hung custom fetch still holds the refresh (and every joiner)
until it returns; give it its own timeout if that matters. And
cancellation is per-flight, not per-caller: cancelling a shared
fetch would cancel another caller's refresh, so the owner's
signal governs and joiners share the outcome, including the
aborted rejection, counted once however many callers shared it.
`startAutoRefresh()` ticks take no signal at all — the timer has
none — so scheduled rotation is cancelled by `stop()` or
`clear()`, not by signal. The options bag itself is read by
destructuring: an explicit `signal: undefined` is an absent
signal, and unknown keys are ignored, so a misspelled key means
*no* cancellation rather than an error — spell `signal` exactly.

Worked example — a rotation cancelled mid-flight, then retried
(injected clock, `ttlSec: 120`; the endpoint serves `ed-key-1`
with `ETag: "v1"`, then hangs on the rotation fetch):

```text
t=1700000000  refresh()                       -> 200, ETag "v1"
              size=1 keyIds=["ed-key-1"] lastRefreshedAt=1700000000
              stats: refreshes=1 refreshFailures=0
t=1700000500  isStale()                       -> true
              refresh({ signal })             -> fetch sends If-None-Match: "v1", endpoint hangs
              controller.abort()              -> refresh rejects "JwksKeyStore: JWKS refresh aborted"
              size=1 keyIds=["ed-key-1"] lastRefreshedAt=1700000000 isStale=true
              resolve("ed-key-1") -> key     resolve("ed-key-2") -> undefined
              stats: refreshes=1 refreshFailures=1
              refresh()                       -> 200, ETag "v2" (If-None-Match: "v1" sent again)
              size=1 keyIds=["ed-key-2"] lastRefreshedAt=1700000500 isStale=false
              stats: refreshes=2 refreshFailures=1 conditionalRefreshes=1
```

The aborted rotation installed nothing: the old key kept
resolving throughout, freshness stayed at the seed instant (so
the store honestly reported itself stale), and the remembered
`ETag` survived, making the retry conditional again. The
`JwksRefreshOptions` field table lives in "JWKS key store option
types" above; the Quickstart's caller-cancellation paragraph
walks the same contract from the caller's side.

## Memoize key resolver types

The two shapes behind the memoized key resolution in the Quickstart:
`MemoizeKeyResolverOptions` configures the wrapper at construction,
and `MemoizedKeyResolver` is the callable it returns, with cache
observability attached. The Quickstart walks the caching behaviour
end to end; this section collects every option field with its default
and validation rule, and the returned resolver's full surface, in one
place. The counting rules for the `stats()` snapshot itself are
tabulated under [Stats types](#stats-types) below. Every illegal
value here is a configuration `Error` thrown by `memoizeKeyResolver`
before any lookup happens — never a verification result — and the
`resolver` argument is checked the same way: it must be a function,
or the wrap throws `memoizeKeyResolver: \`resolver\` must be a function`.

`MemoizeKeyResolverOptions`, from
`memoizeKeyResolver(resolver, opts)` — every field is optional, and
an omitted field is zero behavior change:

| Field | Default | Validation and semantics |
| --- | --- | --- |
| `ttlSec?: number` | `300` | Must be a finite number > 0 (`memoizeKeyResolver: \`ttlSec\` must be a finite number > 0, got <value>`); fractional values are accepted. Seconds a successful resolution stays cached: an entry is stored with expiry lookup-time + `ttlSec` and is live while the clock reading is strictly before that expiry — a reading exactly at the expiry is already expired. A hit never extends the expiry, so traffic cannot keep a rotated-out key alive past its original expiry. Only non-`undefined` resolutions are ever stored (see the return shape below). |
| `maxEntries?: number` | `10_000` | Must be a positive integer (`memoizeKeyResolver: \`maxEntries\` must be a positive integer, got <value>`). The bound on cached entries per wrapper — the same default as `ReplayCache`, so a stream of one-off `keyid`s cannot grow the cache without bound. Room is made only when a new successful resolution is inserted into a full cache: expired entries are reclaimed first, in recency order, stopping as soon as one slot is free, and only then are least-recently-used entries evicted until there is room. A hit moves its entry to the most-recent position without changing its expiry. Inserting into a non-full cache sweeps nothing, so expired entries can sit unswept until a lookup reads them or a later full-cache insertion reclaims them (the raw `size` reading under [Stats types](#stats-types)). |
| `now?: () => number` | The wall clock (`Math.floor(Date.now() / 1000)`) | Must be a function when given (`memoizeKeyResolver: \`now\` must be a function returning unix seconds`). Returns unix seconds — the same convention as `ReplayCacheOptions.now` and `JwksKeyStoreOptions.now` — and fractional readings are accepted, but every reading must be finite. The clock is read on every lookup, `stats()`, and `clear()` through one validated helper: a `NaN` / `Infinity` / non-number reading throws `memoizeKeyResolver: clock must return a finite number of seconds since the epoch, got <value-or-type>` before any cache state is read or changed. A failed lookup therefore never calls the wrapped resolver, cached entries and counters survive a bad-clock episode untouched, and `stats()` / `clear()` throw instead of reporting stale counters or clearing. |

Construction checks run in a fixed order — `resolver` is a function,
then `ttlSec`, `maxEntries`, and `now` — so with several invalid
values the first failure in that order is the one thrown. An omitted
(or `undefined`) `opts` uses all defaults, and extra properties are
ignored at runtime; passing `null` is outside the TypeScript shape
and throws a `TypeError` from destructuring before any validation
runs. Each wrapper owns an independent cache and counters: two
wrappers over the same resolver share nothing, `clear()` on one
leaves the other untouched, and the cache is process-local, so
deployments with several verifier processes get one cache each and
`ttlSec` also bounds cross-instance key staleness.

`MemoizedKeyResolver`, returned by
`memoizeKeyResolver(resolver, opts?)` — a callable interface, still
directly usable as a `VerifyOptions.keyResolver`:

| Member | Shape | Semantics |
| --- | --- | --- |
| `(keyId)` | `(keyId: string) => KeyObject \| undefined` | One `keyid`→key lookup. The `keyId` is used verbatim as the cache key — case-sensitive, never trimmed or normalized — and passed unchanged to the wrapped resolver. A live hit returns the same `KeyObject` instance the resolver originally returned, refreshes the entry's recency, and never calls the resolver. A miss — no entry, or an expired entry reclaimed on read — is counted before the resolver runs, then the resolver is called: a non-`undefined` result is stored (making room first when the cache is full) and returned; `undefined` is returned and never cached, so a newly rotated-in `keyid` is discoverable on the very next lookup; a thrown error propagates unchanged, the miss stands, nothing is cached (an expired entry already reclaimed on that read stays reclaimed), and the next lookup retries the resolver. Passed to `verifyRequest`, an `undefined` return surfaces as `KEY_RESOLUTION_FAILED` and a throw converges to `VERIFICATION_ERROR` without the resolver's error text — the memoizer itself returns and throws exactly what the wrapped resolver did. |
| `stats()` | `() => MemoizeKeyResolverStats` | A fresh detached `{ size, hits, misses, evictions }` snapshot on every call — mutating the returned object never affects the counters it was read from. Reads the validated clock, so a broken clock throws instead of reporting stale or zero counters. The exact counting rules are tabulated under [Stats types](#stats-types). |
| `clear()` | `() => void` | Reads the validated clock first — a broken clock throws and leaves the cache and counters untouched — then empties the cache and resets every counter to zero. Safe on an empty cache; the next lookup re-resolves. The reset point for a key rotation or between tests. |

The async twin shares the shape: `MemoizeAsyncKeyResolverOptions`
carries the same three fields with the same defaults and validation
rules (the error messages carry the `memoizeAsyncKeyResolver`
prefix), and `MemoizedAsyncKeyResolver` is the same callable surface
returning `Promise<KeyObject | undefined>`, with the same `stats()`
and `clear()` signatures, for `VerifyOptionsAsync.keyResolver`. Its
differences are the async-only behaviours the Quickstart describes:
concurrent lookups for one `keyid` share a single underlying
resolution (single-flight, with joiners counting as misses), the TTL
runs from the moment the resolution completes — the clock is re-read
then, so a clock that breaks mid-flight rejects the lookup instead
of caching under a bogus timestamp — and `clear()` wins over a
resolution already in flight: the waiters still receive the result,
but it is not cached.

## Async key resolver types

`AsyncKeyResolver` is the `keyid`→key lookup type behind every
asynchronous verification in the Quickstart: it is the
`keyResolver` slot of `VerifyOptionsAsync` (for
`verifyRequestAsync`), the global `keyResolver` and the per-label
`keyResolvers` values of `VerifyAllOptionsAsync` (for
`verifyAllLabelsAsync`), and — through the response twins
`VerifyResponseOptionsAsync` / `VerifyAllResponseOptionsAsync` —
the resolver behind `verifyResponseAsync`,
`verifyAllResponseLabelsAsync`, the async verified handlers, and
`verifiedFetch`'s `verifyAsync`. It is exported from the package
entry point alongside the option types that carry it. The
Quickstart walks the rotation behaviour end to end; this section
collects the resolver contract itself — what it is called with,
what each return shape means, and how each failure is contained —
in one place. The synchronous twin is the `keyResolver` field of
`VerifyOptions`, `(keyId: string) => KeyObject | undefined`: it
shares every verdict below, including the non-`KeyObject`
containment — both paths test the resolver's return with the
same `instanceof KeyObject` check and contain a bad value as
`VERIFICATION_ERROR` instead of letting it reach the
cryptographic layer (see [Fail-closed key
resolution](#fail-closed-key-resolution) below). Everything
below is the async form, where the lookup may take time.

```ts
export type AsyncKeyResolver = (
  keyId: string,
) => KeyObject | undefined | Promise<KeyObject | undefined>;
```

| Case | Verdict and semantics |
| --- | --- |
| Called with `keyId` | The `keyid` claimed in the signature-input, passed as the parsed string, at most once per label being verified. The resolver is awaited at the same position the sync path resolves: after option validation, the header presence/length gates, parsing, and the signature-base rebuild, and before any cryptographic work — so a request that fails an earlier gate (a missing or malformed `signature-input`, an oversized header, a coverage refusal) never invokes the resolver at all. A signature carrying no `keyid` (or an empty one) has nothing to resolve: the resolver is not invoked and the verdict is `KEY_RESOLUTION_FAILED` with reason `signature carries no keyid to resolve` — unless the `singleKeyFallback` opt-in applies (below). |
| Returns a `KeyObject` synchronously | Accepted as-is: a synchronous resolver is assignable to `AsyncKeyResolver`, so an existing sync `keyResolver` (a `Map` lookup, `JwksKeyStore.resolve`, a memoized wrapper) keeps working through the async entry points unchanged. The resolved key is then verified exactly like a static `key`: the cryptographic check decides (`SIGNATURE_MISMATCH` for the wrong key), a key kind incompatible with the wire `alg` returns the `ALG_NOT_ALLOWED` verdict, `expectedKeyId` pinning is checked after the crypto step, and configuration-grade key refusals keep their sync behaviour (a resolved sub-floor HMAC secret throws the same configuration `Error` a static short secret throws — a misconfigured keystore is a caller bug, not a verdict). |
| Returns a `Promise<KeyObject>` | Awaited, then treated exactly as the synchronous return above. The library sets no timeout on the resolver: a slow lookup stalls the verification that awaits it, so bound the latency in the resolver's own layer (a timeout on its fetch / Vault / KMS call) and never perform an unbounded network fetch inside verification. |
| Returns or resolves `undefined` | The `keyid` is unknown to the resolver: `KEY_RESOLUTION_FAILED` with reason `` keyid "<keyid>" could not be resolved to a key ``. There is never a silent fallback to another key — a retired `keyid` fails closed exactly like a never-served one. The one opt-in exception is `singleKeyFallback`: for a keyid-less signature only, a `JwksKeyStore` holding exactly one key supplies that key, and the pairing is identity-checked (`keyResolver` must be exactly that store's `resolve`, or the call throws a configuration `Error`); a signature that does carry a `keyid` never takes the fallback. |
| Throws, or the promise rejects | Contained to `VERIFICATION_ERROR` with the fixed reason `key resolver threw an error`. A synchronous throw and an asynchronous rejection are indistinguishable in the verdict, and the resolver's own error is never copied into the result — no message, no stack, no backend URL — so a keystore outage cannot leak its internals into a verification verdict or an audit log built from one. At runtime a non-function value in the single-label `keyResolver` slot lands here too (the attempted call throws inside the containment); the per-label `keyResolvers` map is stricter and validates every entry as a function up front, throwing a configuration `Error` naming the label. |
| Resolves to a value that is not a `KeyObject` | Contained to `VERIFICATION_ERROR` with reason `` key resolver returned a non-KeyObject value for keyid "<keyid>" ``; the offending value is never copied into the result. The test is `instanceof KeyObject` against the `node:crypto` class — the same test `candidateKeys` validation applies — not a duck-typed shape check: a string, a number, `null`, an array, a plain object, and a shape lookalike such as `{ type: "public" }` all fail it and take the contained verdict, so no resolver return value can reach the cryptographic layer and surface as a bare `Error`. The synchronous `keyResolver` contains the same values the same way (see [Fail-closed key resolution](#fail-closed-key-resolution)). Containment is not a proof of key validity: a real `KeyObject` of the wrong kind still returns `ALG_NOT_ALLOWED`, and configuration-grade key refusals (a sub-floor HMAC secret) still throw. |

The rules around the table:

- **Exactly one key source, enforced before any lookup.**
  `key`, `keyResolver`, and `candidateKeys` are mutually
  exclusive: passing more than one — or none — throws a
  configuration `Error` ("… are mutually exclusive — pass
  exactly one" / "… one of `key`, `keyResolver`, or
  `candidateKeys` must be provided"), never a verdict. `candidateKeys` keeps its
  sync rotation walk unchanged (the candidates are
  already-resolved keys, so no resolver runs on that path), and
  the async entry points accept no new option key: the
  unknown-option check runs against the same key tables as the
  sync path, so a misspelled option throws instead of being
  silently ignored. On the multi-label path the same exclusivity
  applies per label (a label's `keys` entry, resolver, and
  candidate list cannot be combined).
- **Per-label independence.** `verifyAllLabelsAsync` resolves
  each label on its own: a per-label `keyResolvers` entry wins
  for its label, the global `keyResolver` is the fallback for
  unmapped labels, and one label's `KEY_RESOLUTION_FAILED` or
  `VERIFICATION_ERROR` is that label's result only — the other
  labels still verify, and the throwing twin
  (`verifyAllLabelsOrThrowAsync`) attaches the full per-label
  array as `.verifyResults` so a bad gateway co-signature never
  hides the merchant label that verified. The single-label
  throwing twin (`verifyRequestOrThrowAsync`) raises a
  `VerifyError` carrying the same stable `code` the table names;
  the `reason` texts above are the current wording (codes are
  stable across versions, reasons may be reworded).
- **Failed resolution leaves no trace in replay state.** The
  `replayCache` / `NonceStore` check stays synchronous and runs
  only after the cryptographic check passes, exactly as on the
  sync path: a request refused at resolution (unknown `keyid`,
  throwing resolver, non-key value) never records its nonce, so
  the genuine presentation of the same signature still verifies
  once the keystore recovers. Per-label stores
  (`replayCacheByLabel`) partition the same way.
- **Memoization composes without changing the contract.**
  `memoizeAsyncKeyResolver` returns a `MemoizedAsyncKeyResolver`
  that is itself an `AsyncKeyResolver`: successful resolutions
  are cached for its TTL, while `undefined` resolutions and
  throws/rejections are never cached, so the verdicts above are
  reproduced lookup for lookup (see [Memoize key resolver
  types](#memoize-key-resolver-types) above). Wrapping changes
  how often the underlying store is asked, never what a given
  answer means.

A worked example, over the Quickstart's two-key rotation
(`merchant-key-1` signed the request; the store no longer serves
it, and then the store itself goes down):

```ts
const retired = await verifyRequestAsync(signed, {
  keyResolver: async (keyId) => store.get(keyId), // no merchant-key-1
  now: CREATED,
});
// retired: { ok: false, code: "KEY_RESOLUTION_FAILED",
//            reason: 'keyid "merchant-key-1" could not be resolved to a key', ... }

const down = await verifyRequestAsync(signed, {
  keyResolver: async () => { throw new Error("vault token SECRET123 down"); },
  now: CREATED,
});
// down: { ok: false, code: "VERIFICATION_ERROR",
//         reason: "key resolver threw an error", ... }  // "SECRET123" appears nowhere
```

## Fail-closed key resolution

A `keyResolver` is a caller-injected surface: in a gateway it is
typically a `Map` lookup, a JWKS store's `resolve`, or a Vault /
KMS client — code whose return values the verifier does not
control. Fail-closed key resolution is the rule that bad input
from that surface can never change the *kind* of outcome a
verification produces: a resolver that misbehaves yields a
verdict, never an exception escaping the verification entry
points, and never a leak of the resolver's own error or return
value into the result. The containment is identical on the
synchronous and asynchronous paths, so sync/async parity holds
at key resolution too, not just in the gates around it.

| Resolver outcome | Sync `verifyRequest` | Async `verifyRequestAsync` |
| --- | --- | --- |
| Returns a real `KeyObject` | Verified like a static `key` (`SIGNATURE_MISMATCH` for the wrong key, `ALG_NOT_ALLOWED` for a kind incompatible with the wire `alg`) | Same |
| Returns `undefined` | `KEY_RESOLUTION_FAILED` | Same |
| Throws | `VERIFICATION_ERROR`, reason `key resolver threw an error` | Same (a rejection is indistinguishable) |
| Returns a non-`KeyObject` (string, number, `null`, array, plain object, `{ type: "public" }` lookalike) | `VERIFICATION_ERROR`, reason `key resolver returned a non-KeyObject value for keyid "<keyid>"` | Same |

The rules that make the table hold:

- **The key test is `instanceof`, not duck typing.** The
  resolver's return is tested with `instanceof KeyObject`
  against the `node:crypto` class. A shape lookalike such as
  `{ type: "public" }` carries the right `type` string but no
  key material; under a duck test it would pass containment and
  throw out of the cryptographic layer as a bare `Error`
  instead of returning a verdict. Under `instanceof` it takes
  the contained verdict like every other non-key value.
- **The offending value is never copied.** The verdict names
  the `keyid` only — no serialization of the returned value, no
  resolver error message or stack — so a keystore outage or a
  misbehaving lookup cannot leak backend internals into a
  verification result or an audit log built from one.
- **Containment stops at the resolver boundary.** Bad input
  the *caller* configures directly keeps its configuration-error
  behaviour: a non-`KeyObject` entry in `candidateKeys` (which
  is validated with the same `instanceof` test) throws
  ``verifyRequest: `candidateKeys[<i>]` must be a KeyObject``,
  a `null` static `key` throws, and a real but misconfigured
  resolved key (a sub-floor HMAC secret) throws exactly as a
  static one does. The division is deliberate: what the
  resolver *returns* is runtime data and becomes a verdict;
  what the caller *passes in* is a programming error and
  throws.
- **Per-label isolation.** Under `verifyAllLabels`, one
  label's resolver returning a non-`KeyObject` produces
  `VERIFICATION_ERROR` for that label only; the other labels
  verify normally, so a single broken keystore entry cannot
  fail a multi-party signature wholesale.

A worked example — a keystore bug returns a deserialized stub
instead of a key, and the verification still returns a clean
verdict:

```ts
const stub = verifyRequest(signed, {
  keyResolver: () => ({ type: "public" }), // a deserialized stub, not a key
  now: CREATED,
});
// stub: { ok: false, code: "VERIFICATION_ERROR",
//         reason: 'key resolver returned a non-KeyObject value for keyid "merchant-key-1"', ... }

const healthy = verifyRequest(signed, {
  keyResolver: (keyId) => store.get(keyId),
  now: CREATED,
});
// healthy: { ok: true, ... }  // the same request, a real key
```

## JWKS signed snapshot option types

The option shapes behind the signed JWKS-snapshot envelope in
the Quickstart above: `JwksSignedSnapshotExportOptions` bounds an
exported envelope's life, `JwksSignedSnapshotRestoreOptions`
carries the restore-side expiry clock, and
`JwksFromSignedSnapshotOptions` merges the restore shape with the
new store's configuration for the signed cold-start path. The envelope itself is
`{ v: 1, snapshot, mac }`, with an `expiresAt` member inserted
between `snapshot` and `mac` when an expiry is set; `mac` is the
lowercase hex HMAC-SHA256 over the canonical JSON of the snapshot —
or of `{ expiresAt, snapshot }` when an expiry is present, so the
timestamp is inside the MAC coverage and cannot be extended without
the secret. Envelopes exported before the expiry field existed
carry no `expiresAt` and MAC exactly as before, so they still
verify. The envelope container is tabulated field by field under
[JWKS signed snapshot envelope
types](#jwks-signed-snapshot-envelope-types) below. The secret is a non-empty string (UTF-8) or a non-empty
`Buffer` — the same input shapes as `secretKey`, but deliberately
without that helper's 32-byte floor: this MAC is integrity
protection for public keys, so a shorter caller secret is accepted
and is the caller's risk to take (use a long random secret; the
envelope never records how long it was). An empty secret throws
`JwksKeyStore: signed snapshot secret must not be empty` and any
other type throws `JwksKeyStore: signed snapshot secret must be a
non-empty string or Buffer, got <type>`, before any store state is
touched; the secret is never written into the envelope, and restore
rejects an envelope carrying any field other than `v`, `snapshot`,
`expiresAt`, and `mac`, so a secret cannot be smuggled past it
either. Every illegal value below is a configuration `Error` —
never a verification result.

`JwksSignedSnapshotExportOptions`, from
`store.exportSignedSnapshot(secret, opts)` — every field is
optional, and setting neither expiry field exports an envelope that
never expires:

| Field | Default | Validation and semantics |
| --- | --- | --- |
| `expiresAt?: string` | Unset (no expiry) | Absolute expiry for the envelope. Must be a canonical ISO-8601 UTC timestamp string — the `new Date(ms).toISOString()` form, so the string must parse and re-render to itself. A date-only string, a non-UTC offset form, a missing millisecond part, or any non-string throws `JwksKeyStore: exportSignedSnapshot option expiresAt must be a canonical ISO-8601 UTC timestamp string`. A past timestamp is accepted at export (the envelope is simply already expired at restore). Mutually exclusive with `maxAgeMs`. |
| `maxAgeMs?: number` | Unset (no expiry) | Relative expiry in milliseconds: the envelope's `expiresAt` is `new Date(now + maxAgeMs).toISOString()`, so a fractional value truncates to whole milliseconds in the rendered timestamp. Must be a positive finite number (`0`, negatives, `NaN`, `Infinity`, and non-numbers throw `JwksKeyStore: exportSignedSnapshot option maxAgeMs must be a positive finite number`). Mutually exclusive with `expiresAt`. |
| `now?: number` | `Date.now()` | Clock override in **milliseconds** since the epoch, used only to resolve `maxAgeMs`; `0` is a real reading (the epoch), not an unset value. Supplying it without `maxAgeMs` throws `JwksKeyStore: exportSignedSnapshot option now is only used with maxAgeMs` — there is nothing for it to compute — and a non-finite or non-number value throws `JwksKeyStore: exportSignedSnapshot option now must be a finite number of milliseconds since the epoch`. Note the unit trap: this export-side `now` is a millisecond number, while the restore-side `now` below is a function returning unix **seconds**. |

The export checks run in a fixed order — the secret first, then the
snapshot must exist (exporting before any successful `refresh()`
throws the cannot-export error before the options are resolved),
then `opts` is an object (`null`, a string, a number, or an array
throws `JwksKeyStore: exportSignedSnapshot options must be an
object`; omitting `opts` entirely is the no-expiry form), then the
`expiresAt` / `maxAgeMs` mutual exclusion (`must not combine
expiresAt and maxAgeMs`, which wins even over a malformed
`expiresAt`), then `now` without `maxAgeMs`, then `now` finite,
then `expiresAt` canonical, then `maxAgeMs` positive finite — so
with several invalid values the first failure in that order is the
one thrown. Unknown fields are ignored at runtime (there is no
unknown-option gate on this shape), so a misspelled `expiresat`
silently exports an envelope that never expires. A refused export
changes nothing: the store keeps resolving and its snapshot is
byte-identical afterwards. At restore, a present-but-malformed
`expiresAt` fails before the MAC is even computed, while a
well-formed but tampered one fails as a MAC mismatch; the expiry
check itself runs after the MAC verifies and before any snapshot
parsing, and an envelope is expired only when the restore clock is
strictly past `expiresAt` — restoring at exactly `expiresAt` still
succeeds, at sub-second granularity (an `expiresAt` of
`…20.500Z` restores at a clock reading of `…20.5` seconds and
expires at `…20.501`).

`JwksSignedSnapshotRestoreOptions`, from
`store.restoreSignedSnapshot(envelope, secret, opts)`:

| Field | Default | Validation and semantics |
| --- | --- | --- |
| `now?: () => number` | This store's own clock | Clock source returning unix **seconds** — a function, unlike the export-side millisecond number, and the same convention as `JwksKeyStoreOptions.now`. It judges only the envelope `expiresAt`. A non-function throws `JwksKeyStore: invalid signed snapshot envelope: restore option now must be a function` and a non-finite reading throws `… restore option now must return a finite number of unix seconds`, before any snapshot parsing. Only finiteness is required: a negative (pre-epoch) reading is simply before any expiry and restores. A millisecond clock passed by mistake reads as far-future seconds and reports every expiring envelope as expired. |

With no override the expiry is judged by the store's own clock,
read through the same guard as every other clock read, so a broken
store clock fails with the store-clock message (`JwksKeyStore:
clock must return a finite number of seconds since the epoch, got
…`) rather than the restore-option one — and a good `opts.now`
bypasses the broken store clock entirely for this check. The
restore clock is resolved after the MAC verifies and before the
expiry comparison and snapshot parsing, so a tampered envelope
reports its MAC mismatch before a broken clock is ever read, while
a broken clock beats both the expiry verdict and a malformed
snapshot — and it is resolved even for a never-expiring envelope,
so a `now` returning `NaN` throws on a legacy envelope too instead
of restoring it. An expired envelope throws `JwksKeyStore: signed
snapshot envelope expired at <expiresAt>` and leaves the current
snapshot and freshness timestamp exactly as they were. Unknown
fields are ignored at runtime, so a misspelled `noww` silently
leaves the store clock in charge; empty options and an explicitly
`undefined` `now` fall back the same way. The instance restore has
no options-shape guard of its own — a `null` options value surfaces
as a `TypeError` from the property read.

`JwksFromSignedSnapshotOptions`, from
`JwksKeyStore.fromSignedSnapshot(envelope, secret, url, opts)`, is
the intersection of the two shapes above the seam: the new store's
full configuration (`fetchImpl`, `ttlSec`, `maxStaleSec`,
`requireHttps`, the fetch guards, …) merged with the restore
options, the two halves sharing the one `now` field — identical
signature, unix seconds — so a single injected clock both judges
the envelope `expiresAt` at restore and runs the returned store
afterwards, with no second clock to keep in sync. The merged
checks run in a fixed order across the seam: first the options
guard (`null`, an array, or a non-object throws `JwksKeyStore:
fromSignedSnapshot options must be an object`, beating even a
malformed `url`), then the constructor's own validation (the
`url`, then `requireHttps` and every store field, so a bad
`ttlSec` beats an empty secret, a MAC mismatch, and an
already-expired envelope alike), then the restore's authenticity
pass (secret, envelope shape, MAC), then the clock resolution,
then the expiry verdict, and only then the strict snapshot parse
— a malformed snapshot under a valid MAC reports its expiry or
clock failure before its parse failure. The bad-clock wording
follows the layer that catches it: a non-function `now` never
reaches the restore pass, so it throws the constructor's
`JwksKeyStore: \`now\` must be a function returning unix seconds`
rather than the restore-option wording above, while a function
returning a non-finite reading throws the restore-option wording
(`… restore option now must return a finite number of unix
seconds`) — after the MAC verifies, and even for a
never-expiring envelope. A clock function that throws propagates
its own error unchanged. Once the store exists, later clock reads
go through the store guard, so a clock that turns non-finite
after a successful restore surfaces the store-clock wording
(`JwksKeyStore: clock must return a finite number of seconds
since the epoch, got …`) from `isStale()` or a `maxStaleSec`
`resolve`, not the restore one. Unknown fields are ignored at
runtime, as on both halves, so a misspelled `noww` silently
leaves the wall clock judging expiry; an explicitly `undefined`
`now` falls back the same way. Any defect throws and no store is
produced — the envelope value is left byte-identical, so the
same envelope can simply be retried once the defect is fixed.
On success the returned store resolves immediately with no
network access, its staleness and `maxStaleSec` cutoff counting
from the snapshot's original `fetchedAtSec`, its effective TTL
exactly the merged `ttlSec`, and the merged `fetchImpl` and
clock driving every later `refresh()` — including a later
option-less `restoreSignedSnapshot` into that store, which the
same clock judges.

## JWKS signed snapshot envelope types

`JwksSignedSnapshotEnvelope` is the integrity-protected persisted
form of a `JwksKeyStore`: `store.exportSignedSnapshot(secret, opts?)`
produces it, and `store.restoreSignedSnapshot(envelope, secret,
opts?)` / `JwksKeyStore.fromSignedSnapshot(envelope, secret, url,
opts?)` consume it, typically after a `JSON.parse` of the stored
text. It is plain JSON data — `JSON.stringify` it to persist it —
wrapping exactly the unsigned snapshot tabulated under [JWKS key
store snapshot types](#jwks-key-store-snapshot-types) below; the
export/restore option shapes around it are tabulated under [JWKS
signed snapshot option types](#jwks-signed-snapshot-option-types)
above. This section covers the envelope container itself. Every
illegal value below is a configuration `Error` thrown before any
key is installed — never a verification result.

| Field | Type | Validation and semantics |
| --- | --- | --- |
| `v` | `1` | Envelope format version. Only `1` exists: any other value — including a missing `v` or the string `"1"` — throws `JwksKeyStore: invalid signed snapshot envelope: unsupported envelope version <value> (expected 1)` rather than being guessed at. The unknown-field scan runs before this check, so an unknown field beats a bad `v`. Export always writes `v: 1` as the first member. The version is not a MAC input: a `v: 2` envelope fails on the version, not as a MAC mismatch. |
| `snapshot` | `JwksKeyStoreSnapshot` | The wrapped snapshot, exactly as `exportSnapshot()` produces it (`{ v: 1, fetchedAtSec, keys }`; see [JWKS key store snapshot types](#jwks-key-store-snapshot-types)). At restore it must be an object (non-null, non-array), otherwise `… "snapshot" must be an object` — and that shallow check is all the envelope layer does before the MAC: the inner fields are not parsed until the MAC and expiry checks pass, after which the strict snapshot validation applies unchanged, so a MAC-valid envelope over a malformed snapshot (an unknown snapshot field, a kid-less entry, private `"d"` material) still fails closed at the parse step. The snapshot is a MAC input (below), so any edit to a key or to `fetchedAtSec` is a MAC mismatch, never a silently trusted change. |
| `expiresAt?` | `string` | Optional absolute expiry for the envelope. When present it must be a canonical ISO-8601 UTC timestamp string — the `new Date(ms).toISOString()` form, parsing and re-rendering to itself — otherwise restore throws `… expiresAt must be a canonical ISO-8601 UTC timestamp string` before the MAC is even computed; `null`, a number, a non-UTC offset form, and a missing millisecond part all fail that way. Absent — including an explicitly `undefined` member in a live JS object, which JSON persistence drops — the envelope never expires and MACs over the snapshot alone, exactly as envelopes exported before this field existed, so those still verify. Present, the MAC covers `{ expiresAt, snapshot }`, so the timestamp cannot be extended, stripped, or added to a legacy envelope without the secret: each of those is a MAC mismatch, not an expiry verdict. The envelope is expired only when the restore clock (unix seconds) is strictly past `expiresAt` — restoring at exactly `expiresAt` still succeeds, at sub-second granularity (an `expiresAt` of `…20.500Z` restores at a clock reading of `…20.5` seconds and is expired at `…20.501`). A past timestamp is accepted at export; the envelope is simply already expired at restore. Export writes the member between `snapshot` and `mac`. |
| `mac` | `string` | Lowercase hex HMAC-SHA256 digest (64 characters) over the canonical JSON of the MAC input (below), under the caller's secret. Restore shape-checks it against `/^[0-9a-f]{64}$/` before the `snapshot` and `expiresAt` checks: a missing, non-string, short, or uppercase value throws `… mac must be a 64-character lowercase hex HMAC-SHA256 digest`, so a wrong-length `mac` is rejected as malformed before any comparison. A well-shaped digest is compared in constant time over the decoded bytes; a mismatch throws `JwksKeyStore: signed snapshot MAC mismatch: the snapshot was tampered with or the secret is wrong` — a tampered snapshot, a tampered `expiresAt`, and a wrong secret are deliberately indistinguishable. The `mac` itself is not a MAC input. |

The rules around the table:

- **MAC coverage and canonical JSON.** Without `expiresAt` the MAC
  input is the snapshot alone; with it, the input is
  `{ expiresAt, snapshot }`, so the expiry timestamp is inside the
  coverage and cannot be extended without the secret. The input is
  canonicalized before MACing: object keys are sorted recursively
  (so reordering members at the envelope, snapshot, or key-entry
  level still verifies — a JSON round-trip that reorders keys is
  harmless), array order is preserved (reordering the `keys` array
  changes the MAC, because array order decides which repeated
  `kid` wins), and primitives render via `JSON.stringify`. A
  non-JSON value inside the snapshot is not silently normalized: a
  non-finite number throws `JwksKeyStore: cannot canonicalize a
  non-finite number for snapshot signing` and an `undefined` (or
  function/symbol) value throws `… cannot canonicalize a non-JSON
  value of type <type> …`, in place of a MAC mismatch — a MAC
  computed over a silently altered document would be worse than
  no MAC. Envelopes exported before `expiresAt` existed carry no
  such member and MAC exactly as before.
- **Validation runs in a fixed order and restore is atomic.** The
  secret is validated first (an empty or wrongly typed secret
  throws before the envelope is even inspected), then the envelope
  must be an object of the form `{ v: 1, snapshot, mac }`, then any
  field other than `v` / `snapshot` / `expiresAt` / `mac` throws
  `… unknown field "<key>"` — a smuggled `secret` field is rejected
  the same way — then `v`, then the `mac` shape, then `snapshot`
  is an object, then `expiresAt` canonical, then the MAC is
  computed and compared, then the restore clock is resolved (even
  for a never-expiring envelope, so a `now` returning `NaN` throws
  on a legacy envelope too), then the expiry verdict, and only
  then the strict snapshot parse. So with several defects the
  first failure in that order is the one thrown: an unknown field
  beats a bad `v`, a bad `v` beats a malformed `mac`, a malformed
  `mac` beats a non-object `snapshot` and a bad `expiresAt`, a
  non-object `snapshot` beats a bad `expiresAt`, a non-canonical
  `expiresAt` beats the MAC, a MAC mismatch beats both the expiry
  verdict and a broken clock, and an expired envelope beats a
  malformed snapshot. The new key map is built in full before it
  is installed: any failure leaves the store's existing keys,
  freshness timestamp, and `stats()` counters exactly as they
  were, and the `duplicateKids` a failed envelope would have added
  are never counted. `fromSignedSnapshot` runs the same pass after
  the constructor's own validation and produces no store on any
  defect.
- **Export shape, secret handling, and detachment.** Export
  validates the secret first, then requires a successful
  `refresh()` (exporting before one throws the cannot-export
  error before the options are resolved), then resolves the
  options (see [JWKS signed snapshot option
  types](#jwks-signed-snapshot-option-types)). It writes
  `{ v: 1, snapshot, mac }`, with `expiresAt` inserted between
  `snapshot` and `mac` when an expiry is set, as fresh detached
  objects: mutating the returned envelope never affects the
  store. Restore reads members by name, so the persisted member
  order is irrelevant. The secret is caller configuration — a
  non-empty string (UTF-8) or a non-empty `Buffer` with the same
  bytes; the two forms MAC identically, there is deliberately no
  32-byte floor (a shorter secret is accepted and is the caller's
  risk to take), and the secret is never written into the
  envelope, which records nothing about how long it was.
- **What the MAC does and does not bind: no audience, no
  anti-rollback.** The MAC proves the snapshot (and `expiresAt`,
  when present) was not rewritten by anyone without the secret.
  It does not bind the envelope to a store, URL, or deployment:
  the same envelope restores into any store — or through
  `fromSignedSnapshot` under a different endpoint URL — that is
  given the same secret. And it is not anti-rollback: replaying
  an older envelope succeeds and resurrects its retired keys,
  with freshness still counted from that envelope's original
  `fetchedAtSec`, so `isStale()` and the `maxStaleSec` cutoff
  judge the replayed snapshot's real age — but with neither
  `expiresAt` nor `maxStaleSec` set, the retired keys resolve
  again. `expiresAt` is the bound on that replay window, and
  rotating the secret invalidates every envelope MACed under the
  old one (they fail as MAC mismatches).
- **Trust division against the unsigned snapshot, and
  confidentiality.** The unsigned snapshot is trusted
  configuration: whoever can rewrite the persisted form can
  substitute their own verification keys, silently. The envelope
  is the opt-in that catches that rewrite at restore, before any
  parsing or installation. The two forms do not cross-accept: an
  envelope fed to `restoreSnapshot()` fails as `… unknown field
  "snapshot"`, and an unsigned snapshot fed to
  `restoreSignedSnapshot()` fails as `… unknown field
  "fetchedAtSec"`. The MAC is integrity protection only, not
  encryption: the envelope is plain JSON, the public keys inside
  are public, and an `oct` entry inside is a shared secret that
  stays readable — anyone who can read the envelope learns it, so
  a caller that needs the snapshot kept private must encrypt it
  separately. Either form covers one process across its own
  restart only; two processes restoring the same envelope
  diverge immediately afterwards.
- **Restore replaces keys and freshness, nothing else.** On
  success the endpoint, `fetchImpl`, `ttlSec`, and clock are
  unchanged and the `stats()` counters keep running — the one
  counter a restore can move is `duplicateKids`, which grows by
  the snapshot parse's repeat count (a repeated `kid` serves the
  later entry's key, exactly as in the unsigned form). The
  effective TTL falls back to the configured `ttlSec` and the
  remembered `ETag` is cleared, so the next `refresh()` after a
  signed restore is unconditional; a restore itself never
  fetches. Staleness counts from the snapshot's `fetchedAtSec`:
  restoring never renews freshness.

A worked example, for a store refreshed at unix time `1700000500`
holding two keys:

```ts
const envelope = store.exportSignedSnapshot("example-secret", {
  expiresAt: "2023-11-14T22:30:00.000Z",
});
Object.keys(envelope); // ["v", "snapshot", "expiresAt", "mac"]
/^[0-9a-f]{64}$/.test(envelope.mac); // true
envelope.snapshot.fetchedAtSec; // 1700000500

const restored = JwksKeyStore.fromSignedSnapshot(
  JSON.parse(JSON.stringify(envelope)),
  "example-secret",
  url,
  { now: () => 1_700_000_500 },
);
restored.size; // 2
restored.lastRefreshedAt; // 1700000500

// Extending the expiry without the secret is a MAC mismatch,
// not a later expiry:
restored.restoreSignedSnapshot(
  { ...envelope, expiresAt: "2023-11-14T23:30:00.000Z" },
  "example-secret",
  { now: () => 1_700_000_500 },
);
// throws JwksKeyStore: signed snapshot MAC mismatch: the
// snapshot was tampered with or the secret is wrong
```

## JWKS key store snapshot types

`JwksKeyStoreSnapshot` is the persisted form of a `JwksKeyStore`:
`store.exportSnapshot()` produces it, and `store.restoreSnapshot()`
/ `JwksKeyStore.restore()` / `JwksKeyStore.fromSnapshot()` consume
it, typically after a `JSON.parse` of the stored text. It is plain
JSON data — `JSON.stringify` it to persist it — and the signed
envelope wraps exactly this value as its `snapshot` member, so
everything below applies inside the envelope too. The element type
of `keys` is tabulated under [JWKS snapshot key
types](#jwks-snapshot-key-types) below; this section covers the
container:

| Field | Type | Validation and semantics |
| --- | --- | --- |
| `v` | `1` | Snapshot format version. Only `1` exists: any other value — including a missing `v` or the string `"1"` — throws `JwksKeyStore: invalid snapshot: unsupported snapshot version <value> (expected 1)` rather than being guessed at. |
| `fetchedAtSec` | `number` | Unix **seconds** (not milliseconds) of the successful `refresh()` that produced the snapshotted keys — the original fetch time, not the export time. Must be a finite non-negative number, otherwise restore throws `… fetchedAtSec must be a finite non-negative number (unix seconds)`; a fractional value is accepted and kept as-is. A restored store's staleness counts from this timestamp: `isStale()` turns true once `clock() - fetchedAtSec >= ` the effective TTL, and the `maxStaleSec` cutoff judges the same age, so restoring never renews freshness — a snapshot taken just before its TTL expires is stale almost immediately after a restart, exactly as if no restart had happened. No upper bound is checked: a future `fetchedAtSec` reads as a negative age and counts as fresh (and under the `maxStaleSec` bound) until the clock catches up, so a hand-edited future timestamp extends freshness. |
| `keys` | `JwksSnapshotKey[]` | The snapshot's keys, each a JWK carrying its `kid` (see [JWKS snapshot key types](#jwks-snapshot-key-types)). Must be an array — anything else, including a missing `keys`, throws `… "keys" must be an array`. An empty array is a valid snapshot: a refresh that succeeded but imported zero keys (every entry kid-less or non-signing) exports `keys: []`, and restoring it installs a store that resolves nothing while its freshness still counts from `fetchedAtSec`. Array order is the store's key-map order on export — the order keys were first installed — and restore imports in array order: a repeated `kid` keeps its first position but serves the later entry's key, each re-listing adding one to `stats().duplicateKids`, exactly as `refresh()` treats a repeated `kid` in a fetched document. |

The rules around the table:

- **Validation runs in a fixed order and restore is atomic.** The
  input must first be an object of the form `{ v: 1, fetchedAtSec,
  keys: [...] }` (anything else throws `… expected an object of
  the form { v: 1, fetchedAtSec, keys: [...] }`), then any field
  other than `v` / `fetchedAtSec` / `keys` throws `… unknown field
  "<key>"` — this scan runs before the version check, so an unknown
  field beats a bad `v` — then `v`, then `fetchedAtSec`, then the
  `keys` array, then each key in array order (`kid` checked before
  its import runs; see the key-types section). Every defect is a
  `JwksKeyStore: invalid snapshot: …` configuration `Error`, the
  new key map is built in full before it is installed, and a failed
  restore leaves the store's existing keys, freshness timestamp,
  and `stats()` counters exactly as they were — the
  `duplicateKids` a failed snapshot would have added are never
  counted. The static `restore()` / `fromSnapshot()` forms throw
  the same way and produce no store.
- **Export requires a successful refresh and is detached.**
  `exportSnapshot()` before any successful `refresh()` throws
  `JwksKeyStore: cannot export a snapshot before a successful
  refresh() (no keys have been fetched yet)` — there is no
  meaningful `fetchedAtSec` for keys that were never fetched, and
  a keyless placeholder would look legitimate. A successful export
  returns fresh objects in `v`, `fetchedAtSec`, `keys` member
  order; mutating the returned value never affects the store.
  Restore reads members by name, so the JSON member order of a
  persisted snapshot is irrelevant — only the `keys` array order
  carries meaning, and only for which repeated `kid` wins.
- **Restore replaces keys and freshness, nothing else.** On success
  the endpoint, `fetchImpl`, `ttlSec`, and clock are unchanged and
  the `stats()` counters keep running — they are not part of the
  snapshot and are not reset. Two pieces of fetch context do not
  survive: the effective TTL falls back to the configured `ttlSec`
  (a snapshot carries no `Cache-Control` header, so a `max-age`
  that shortened the pre-restore TTL is not inherited), and the
  remembered `ETag` is cleared, so the next `refresh()` after a
  restore is unconditional. The endpoint is retained precisely so
  that refresh loop can resume; a restore itself never fetches.
- **The unsigned snapshot is trusted configuration; the signed
  envelope is the integrity opt-in.** The snapshot is not signed
  and not integrity-protected: whoever can rewrite the persisted
  form can substitute their own verification keys, and whatever
  keys are restored become verification keys. Store and transport
  it only where the JWKS endpoint's own trust decision would be
  stored. `exportSignedSnapshot(secret)` wraps the same snapshot
  in `{ v: 1, snapshot, mac }` (see [JWKS signed snapshot envelope
  types](#jwks-signed-snapshot-envelope-types) and [JWKS signed
  snapshot option types](#jwks-signed-snapshot-option-types)): the
  MAC covers the canonical JSON of the snapshot — object keys
  sorted recursively, array order preserved — so reordering JSON
  members still
  verifies, while reordering the `keys` array (or any key or
  `fetchedAtSec` edit) fails as a MAC mismatch before any snapshot
  parsing. The MAC is integrity protection only, not encryption:
  an `oct` entry's shared secret stays readable in both forms, so
  a snapshot containing one needs the same protection as the
  secret itself.
- **One process across its own restart only.** A snapshot carries
  a single process over its own restart: two processes restoring
  the same snapshot afterwards diverge, and rotations fetched by
  one are invisible to the other. It is a cold-start cache, not a
  shared key directory.

## JWKS snapshot key types

`JwksSnapshotKey` is the element type of `keys` in a
`JwksKeyStoreSnapshot` (`{ v: 1, fetchedAtSec, keys }`, the form
`store.exportSnapshot()` returns and `restoreSnapshot()` /
`JwksKeyStore.restore()` consume): a JWK in exactly one of the six
shapes this library's JWK importers accept, intersected with a
mandatory `kid: string` — the id the key resolves under. The six
members, with the dispatch `restore` applies to each
(`importJwkEntry` switches on `kty`, then on `crv` for EC):

| Member | `kty` / `crv` dispatch | Material members | Nature and import rule |
| --- | --- | --- | --- |
| `Ed25519PublicJwk & { kid }` | `"OKP"` / `"Ed25519"` → `importPublicKeyJwk` | `x` (base64url, 32 bytes) | Public material only. A `crv` other than `"Ed25519"` is refused (`expected crv "Ed25519", got …`). |
| `P256PublicJwk & { kid }` | `"EC"` / `"P-256"` → `importPublicKeyJwkP256` | `x`, `y` (32 bytes each) | Public material only. |
| `P384PublicJwk & { kid }` | `"EC"` / `"P-384"` → `importPublicKeyJwkP384` | `x`, `y` (48 bytes each) | Public material only. |
| `P521PublicJwk & { kid }` | `"EC"` / `"P-521"` → `importPublicKeyJwkP521` | `x`, `y` (66 bytes each) | Public material only. |
| `RsaPublicJwk & { kid }` | `"RSA"` → `importPublicKeyJwkRsa` | `n`, `e` | Public material only; the same shape serves both RSA algorithms (the JWK carries no `alg`). |
| `HmacJwk & { kid }` | `"oct"` → `importSymmetricKeyJwk` | `k` (the shared secret itself, unpadded canonical base64url); optional `alg: "HS256" \| "HS512"` | **Secret material**: whoever holds a snapshot containing an `oct` entry can sign as that key's owner, so such a snapshot needs the same protection as the secret — including inside the signed envelope, whose MAC is integrity protection, not encryption. |

Every public and symmetric shape also declares the optional usage
members `use?: "sig"` and `key_ops?: ["verify"]` (see "JWK key
types"), but a snapshot key as `exportSnapshot()` writes it never
carries them: the exporters run without `includeUsage`, so an
exported key is exactly its material members plus `kid`, in that
member order (`kty`, `crv`, `x`, `y`, `kid` for EC; `kty`, `k`,
`kid` for `oct`). The rules around the table:

- **`kid` is mandatory and checked first.** Each entry's `kid`
  must be a non-empty string before any key import runs;
  otherwise restore throws `JwksKeyStore: invalid snapshot:
  keys[<i>]: kid must be a non-empty string (snapshot restore is
  fail-closed: unlike refresh(), kid-less entries are not
  skipped)`. A non-object entry throws `keys[<i>] must be a JWK
  object`. (The `HmacJwk` shape's own `kid` is optional for
  standalone use; the snapshot intersection makes it required,
  and the parser enforces it.) A repeated `kid` is not an error:
  the later entry wins and is the key served, and each re-listing
  adds one to `stats().duplicateKids` (the same `kid` twice
  counts 1, three times counts 2).
- **Unknown families fail loudly, never silently skip.** An EC
  entry whose `crv` is anything other than the three supported
  curves — or missing — throws `unsupported EC crv <value>
  (supported: "P-256", "P-384", "P-521")`, and an unrecognized
  `kty` throws `unsupported kty <value> (supported: "OKP", "EC",
  "RSA", "oct")`. Dropping a key the snapshot expects verifiers
  to use would be a nastier surprise than a loud setup error.
  Every per-key failure is wrapped with its position and id:
  `JwksKeyStore: invalid snapshot: keys[<i>] for kid "<kid>":
  <importer error>`, and because the new key map is built before
  it is installed, a failed restore leaves the store's existing
  snapshot and freshness timestamp exactly as they were.
- **Private material is refused in all six members.** The five
  public importers reject a `"d"` member with `private key
  material ("d") is not accepted; this helper imports public
  keys only`, and the `oct` importer rejects it with `unexpected
  "d" member: oct JWKs carry the secret in "k" only`. A snapshot
  is a verification-key carrier; private keys stay in PEM on the
  signer side.
- **The `oct` secret-length floor is enforced at import.** `k`
  must be unpadded canonical base64url, and the decoded secret
  must clear the same floor the sign/verify paths enforce: at
  least 32 bytes with no `alg` or `alg: "HS256"`, at least 64
  bytes with `alg: "HS512"`; any other `alg` value is refused
  (`unsupported "alg" … for an oct key (supported: "HS256",
  "HS512")`). A JWKS publisher or a hand-edited snapshot cannot
  slip a brute-forceable secret into the store.
- **`alg` is otherwise not re-checked at restore.** The public
  shapes carry no `alg` member, and restore does not apply the
  `refresh()`-path family check: a public entry declaring a
  mismatched (or even non-string) `alg` still imports, because a
  snapshot is this store's own export format and the verify side
  keys off the signature-input `alg` anyway. The `oct` `alg`
  above is the one exception, since it selects the length floor.
  Either way the member does not survive a round-trip:
  re-export rebuilds each key from the stored `KeyObject`
  through its family exporter (EC by named curve —
  `prime256v1` / `secp384r1` / `secp521r1`, anything else
  throws a `cannot export key for kid …` error rather than
  dropping the key), so `alg`, accepted `use: "sig"` /
  `key_ops: ["verify"]` annotations, and any other extra members
  an importer ignored are all absent from the next export. (The
  snapshot's top level is stricter: an unknown field beside
  `v` / `fetchedAtSec` / `keys` is rejected.) This is also the
  difference from `JwksDocumentKey` (see "JWKS document types"):
  a published document member adds a fixed JWA `alg` literal,
  while a snapshot member stays `alg`-free. `use` / `key_ops`
  values that are present are still validated by the importers —
  `use: "enc"` and a `key_ops` without `"verify"` are refused —
  they are just never written back.
- **Export is detached.** `exportSnapshot()` returns fresh
  objects: mutating a returned key (or the array) does not
  affect the store, and the `oct` secret round-trips byte for
  byte, since preserving it is the point of the snapshot.

## Replay cache option types

`ReplayCacheOptions` configures every `ReplayCache`: the
constructor takes it directly, and `restore()` /
`fromSnapshot()` / `restoreSignedSnapshot()` /
`restoreSignedSnapshotsByLabel()` take the same shape for the
cache they build (the per-label restore extends it with
`expectedLabels`; see [Replay cache signed snapshot option
types](#replay-cache-signed-snapshot-option-types)). The
snapshot itself carries no configuration — capacity, TTL, and
clock always come from these options, never from the persisted
entries:

| Field | Type | Default, validation, and semantics |
| --- | --- | --- |
| `maxEntries?` | `number` | Capacity: the maximum number of tracked `(keyid, nonce)` pairs — one nonce under two `keyid` scopes is two entries against the cap. Defaults to `10_000`. Must be a positive integer: `0`, a negative, a fraction, `NaN`, `Infinity`, or a non-number (including the string `"3"`) throws `ReplayCache: maxEntries must be a positive integer`. `1` is legal and keeps exactly the newest entry. When recording a new pair would exceed the cap, expired entries are reclaimed first and the least recently seen live entries are evicted after that; both kinds of drop count in `stats().evictions`. |
| `ttlSec?` | `number` | Tracking window in **seconds** (not milliseconds): a nonce stays tracked while `now - seenAt < ttlSec`, counted from its original first sight. Defaults to `3600`. Must be a positive finite number: `0`, a negative, `NaN`, `Infinity`, or a non-number throws `ReplayCache: ttlSec must be a positive finite number`. A fractional value such as `0.5` is legal. An entry aged exactly `ttlSec` is expired — the same boundary in `check()`, `has()`, `release()`, `size`, and `exportSnapshot()` — and a replay hit never extends the window: it refreshes LRU recency but keeps the first-seen timestamp. The configured value is readable as the read-only `cache.ttlSec` (a getter with no setter; the TTL is fixed at construction), which is what `verifyRequest` reads for the replay-lifetime consistency check. |
| `now?` | `() => number` | Clock source returning unix **seconds** — the same unit as `ttlSec` and as the explicit `now` argument of `check()` / `has()` / `release()`, and a different unit from the millisecond `now` of the signed-snapshot *export* options. Defaults to the wall clock, `Math.floor(Date.now() / 1000)`. The clock is not read (and not validated) at construction; it is read per operation through one helper, and every reading must be a finite number: a `NaN` / `Infinity` / non-number reading throws `ReplayCache: clock must return a finite number of seconds since the epoch, got <value-or-type>` before any cache state is read or changed, so a bad-clock episode records nothing and leaves the counters untouched — the replay window fails closed instead of silently reopening. A clock function that itself throws propagates its own error unchanged. An explicit `now` argument wins over the injected clock and never reads it, so explicit-time calls keep working even while the injected clock is broken. One honest seam: unlike the signed-restore clock resolver, the constructor does not check that `now` is a function, so a non-function `now` (a runtime caller passing `42`) constructs successfully and surfaces as a bare `TypeError` at the first clock read — still fail-closed, since nothing is recorded or reported, but unnamed. |

The rules around the table:

- **Validation runs in a fixed order, and the clock is
  validated last — by use, not at construction.** `opts` itself
  must be an object (`ReplayCache: opts must be an object`
  before any field is read; see the nonce bullet above), then
  `maxEntries`, then `ttlSec`: with both fields bad, the
  `maxEntries` refusal wins. A bad clock *reading* is only
  discovered at the first operation that reads the clock, so
  construction with a `NaN`-returning clock succeeds and the
  first `check()` / `size` / `exportSnapshot()` throws the
  named clock error instead of reporting an empty cache.
- **Defaults resolve with `??`, and unknown keys are
  ignored.** An explicit `undefined` field is the default, and
  so is a runtime `null` — `null` is not a legal field value in
  the types, but it is not refused either; it silently
  defaults. (Typed callers under `exactOptionalPropertyTypes`
  cannot write an explicit `undefined` field at all; the
  fallback is a runtime-caller seam.) A misspelled key is
  never read, so `{ ttlsecs: 5 }` silently keeps the 3600s
  default — the same unknown-key tolerance the other option
  bags in this README record. The three values are copied at
  construction: mutating the options object afterwards changes
  nothing.
- **Capacity is LRU over pairs, reclaimed expired-first, and
  only under pressure.** Recording order is recency order: a
  replay hit moves its pair to the tail (most recent) while
  keeping its first-seen time, and `exportSnapshot()` lists
  entries least-recently-seen first. A `has()` probe refreshes
  nothing. Reclamation runs when a recording `check()` finds
  the cache at capacity: expired entries are dropped first,
  in recency order, until a slot frees (each counted as an
  eviction); only when no expired entry frees a slot is the
  least recently seen live entry evicted. Below capacity, expired entries simply linger
  uncounted — `size` already excludes them — until their own
  nonce is re-checked (the miss path re-records it with a fresh
  first sight; that delete-and-re-record is *not* an eviction)
  or capacity pressure reclaims them.
- **Restore applies the restore-side options to the loaded
  entries.** The snapshot's entries keep counting from their
  original `seenAt` under the *new* cache's `ttlSec` (an entry
  exactly `ttlSec` old at load is dropped), an over-capacity
  load keeps the newest entries by `seenAt`, and the counters
  restart at zero with load-time drops not counted as
  evictions — see [Replay cache snapshot
  types](#replay-cache-snapshot-types) for the full load rules.
  The same validation order runs there: a bad restore-side
  `maxEntries` is refused before a bad `ttlSec`, and before
  the snapshot is installed anywhere.

Capacity, recency, and the exact TTL boundary in one pass:

```ts
const cache = new ReplayCache({ maxEntries: 2, ttlSec: 60, now: () => 1030 });
cache.check("a", 1000); // false — recorded
cache.check("b", 1010); // false — recorded
cache.check("a", 1020); // true — replay; a is now most-recently-seen
cache.check("c", 1030); // false — at capacity, b (least recent) evicted
cache.has("b", 1030);   // false
cache.has("a", 1059);   // true — 59s after first sight
cache.has("a", 1060);   // false — exactly ttlSec: expired; the hit did not extend it
cache.stats();          // { size: 2, hits: 1, misses: 3, evictions: 1 }
cache.exportSnapshot(); // { v: 2, entries: [["", "a", 1000], ["", "c", 1030]] }
```

## Replay cache snapshot types

`ReplayCacheSnapshot` is the persisted form of a `ReplayCache`:
`cache.exportSnapshot()` produces it, and `ReplayCache.restore()` /
`ReplayCache.fromSnapshot()` consume it, typically after a
`JSON.parse` of the stored text. It is plain JSON data —
`JSON.stringify` it to persist it — and the signed envelope wraps
exactly this value as its `snapshot` member, so everything below
applies inside the envelope too:

| Field | Type | Validation and semantics |
| --- | --- | --- |
| `v` | `2` | Snapshot format version. `exportSnapshot()` always writes `2`, whose entries are `[keyId, nonce, seenAt]` triples carrying the signer's `keyid` scope. Restore also accepts `v: 1` — the pre-scoping format, whose entries are `[nonce, seenAt]` pairs — and migrates each pair to the empty scope `""`, so a snapshot written before keyId scoping restores with exactly the behavior it had: its nonces block only unscoped (keyid-less) replays, never a keyed signer's same nonce. Any other value — including a missing `v` or the string `"2"` — throws `ReplayCache: invalid snapshot: unsupported snapshot version <value> (expected 1 or 2)` rather than being guessed at. The version is one field for the whole snapshot, so mixing `v: 1` pairs and `v: 2` triples in one snapshot is impossible by construction: each entry is read in the shape the single `v` names. A `v: 2` snapshot cannot be read by a version of this library that only knows `v: 1` — upgrade both sides of a persisted snapshot together. |
| `entries` | `Array<[keyId: string, nonce: string, seenAt: number]>` | The tracked nonces as `[keyId, nonce, seenAt]` triples. Must be an array — anything else, including a missing `entries`, throws `… entries must be an array`. An empty array is a valid snapshot (a cache with nothing live exports `entries: []`). `keyId` is the wire `keyid` scope the nonce was recorded under — `""` for a keyid-less signature — and must be a string (`… entries[<i>]: keyId must be a string`); the empty string is legal and is a real scope, not a missing value. `nonce` must be a non-empty string (`… entries[<i>]: nonce must be a non-empty string`). `seenAt` is a unix-**seconds** timestamp (not milliseconds) of the nonce's *original first sight* — the same unit as `ReplayCacheOptions.now` — and must be a finite non-negative number (`… entries[<i>]: seenAt must be a finite non-negative number (unix seconds)`); a fractional value is accepted and kept as-is, and no upper bound is checked, so a future `seenAt` reads as a negative age and stays live until the clock advances `ttlSec` past it. An entry that is not a three-element array throws `… entries[<i>] must be a [keyId, nonce, seenAt] triple` (under `v: 1`, `… must be a [nonce, seenAt] pair`). |

The rules around the table:

- **Validation runs in a fixed order, and restore builds a new
  cache or none.** The input must first be an object of the form
  `{ v: 1 | 2, entries: [...] }` (anything else throws
  `… expected an object of the form { v: 1 | 2, entries: [...] }`),
  then any field other than `v` / `entries` throws
  `… unknown field "<key>"` — this scan runs before the version
  check, so an unknown field beats a bad `v` — then `v`, then the
  `entries` array, then each entry in array order. Every defect is
  a `ReplayCache: invalid snapshot: …` configuration `Error`, so a
  corrupt snapshot fails loudly at startup instead of silently
  disabling replay protection. `restore()` is static: it returns a
  fresh cache configured by its `opts` (`maxEntries` / `ttlSec` /
  `now`, validated exactly like the constructor's; see [Replay
  cache option types](#replay-cache-option-types)) and installs
  nothing anywhere, so a failed restore leaves the caller's caches
  untouched. The snapshot carries no configuration of its own: the
  restored cache's capacity and TTL come from `opts`, never from
  the snapshot.
- **Export is live-only, LRU-ordered, and detached.**
  `exportSnapshot()` includes only entries still live against the
  cache's clock (age `< ttlSec`; an entry aged exactly `ttlSec` is
  expired and excluded), in LRU order — least recently seen first.
  A replay hit refreshes an entry's recency but keeps its original
  first-seen `seenAt`, so the exported order and timestamps are
  independent facts: a recently replayed nonce sits at the tail
  with an old `seenAt`, and repeated replays never extend its
  window. The returned object and every entry triple are fresh
  copies in `v`, `entries` member order; mutating them does not
  affect the cache. Restore reads members by name, so the JSON
  member order of a persisted snapshot is irrelevant — only the
  `entries` array order carries meaning (below).
- **Restore keeps counting from first sight, and load-time drops
  are not evictions.** Entries already expired against the new
  cache's clock are dropped; the survivors' TTLs keep counting
  from each original `seenAt`, so restoring never renews a
  nonce's window — a nonce seen `ttlSec - 1` seconds before a
  restart is live for one more second after it, exactly as if no
  restart had happened. Duplicate `(keyId, nonce)` pairs collapse
  to their last occurrence, in both timestamp and position,
  mirroring the recency refresh in `check()`. If the survivors
  exceed the restored cache's `maxEntries`, the oldest by
  `seenAt` are dropped first until the cache fits, with ties
  broken by snapshot order (least recently seen first). The
  observability counters (`hits` / `misses` / `evictions`) are not
  part of the snapshot: a restored cache starts them at zero, and
  the load-time expiry and capacity drops above are not counted
  as `evictions`.
- **The unsigned snapshot is trusted configuration; the signed
  envelope is the integrity opt-in.** The snapshot is not signed
  and not integrity-protected: anyone who can rewrite the
  persisted form can delete tracked nonces and reopen the replay
  window for them, or move a `seenAt` forward to keep a nonce
  blocked. Store and transport it only where the verifier's own
  trust decision would be stored. `exportSignedSnapshot(secret)`
  wraps the same snapshot in `{ v: 1, snapshot, mac }` (see
  [Replay cache signed snapshot envelope
  types](#replay-cache-signed-snapshot-envelope-types) and
  [Replay cache signed snapshot option
  types](#replay-cache-signed-snapshot-option-types)): the MAC
  covers the canonical JSON of the snapshot — object keys sorted
  recursively, array order preserved — so reordering JSON members
  still verifies, while reordering the `entries` array (or any
  `keyId` / `nonce` / `seenAt` edit) fails as a MAC mismatch
  before any snapshot parsing. The MAC is integrity protection
  only, not encryption: the nonces inside are wire-visible values
  from signed requests, so the envelope needs no secrecy — only
  the secret does.
- **One process across its own restart only.** A snapshot carries
  a single process over its own restart: two processes restoring
  the same snapshot afterwards diverge, and nonces recorded by one
  are invisible to the other. A deployment with multiple verifier
  processes still needs shared storage behind the `NonceStore`
  interface; the snapshot is a restart bridge, not a fleet-wide
  replay ledger.

A two-nonce round trip, with the scope travelling with each nonce:

```ts
const cache = new ReplayCache({ now: () => 1000 });
cache.check("a", 1000, "gateway-1"); // recorded under keyid gateway-1
cache.check("b", 1010);              // keyid-less: scope ""
const snapshot = cache.exportSnapshot();
// { v: 2, entries: [["gateway-1", "a", 1000], ["", "b", 1010]] }
const restored = ReplayCache.restore(
  JSON.parse(JSON.stringify(snapshot)),
  { now: () => 1050 },
);
restored.check("a", 1050, "gateway-1"); // true — replay, still tracked
restored.check("a", 1050, "gateway-2"); // false — different scope
```

## Replay cache signed snapshot option types

The two option shapes behind the signed replay-snapshot envelope in
the nonce bullet above: `ReplayCacheSignedSnapshotExportOptions`
bounds an exported envelope's life, and
`ReplayCacheSignedSnapshotsByLabelOptions` configures the per-label
restore. The envelope itself is `{ v: 1, snapshot, mac }`, with an
`expiresAt` member inserted between `snapshot` and `mac` when an
expiry is set; `mac` is the lowercase hex HMAC-SHA256 over the
canonical JSON of the snapshot — or of `{ expiresAt, snapshot }`
when an expiry is present, so the timestamp is inside the MAC
coverage and cannot be extended without the secret. Envelopes
exported before the expiry field existed carry no `expiresAt` and
MAC exactly as before, so they still verify. The secret is a
non-empty string (UTF-8) or a non-empty `Buffer` — the same input
shapes as `secretKey`, but deliberately without that helper's
32-byte floor: this MAC is integrity protection for a list of
already wire-visible nonces, so a shorter caller secret is accepted
and is the caller's risk to take (use a long random secret; the
envelope never records how long it was). An empty secret throws
`ReplayCache: signed snapshot secret must not be empty` and any
other type throws `ReplayCache: signed snapshot secret must be a
non-empty string or Buffer, got <type>`, before any cache state is
touched; the secret is never written into the envelope, and restore
rejects an envelope carrying any field other than `v`, `snapshot`,
`expiresAt`, and `mac`, so a secret cannot be smuggled past it
either. The envelope container itself is tabulated field by
field under [Replay cache signed snapshot envelope
types](#replay-cache-signed-snapshot-envelope-types) below.
Every illegal value below is a configuration `Error` —
never a verification result.

`ReplayCacheSignedSnapshotExportOptions`, from
`cache.exportSignedSnapshot(secret, opts)` and the per-label
`exportSignedSnapshotsByLabel(caches, secret, opts)` — every field
is optional, and setting neither expiry field exports an envelope
that never expires:

| Field | Default | Validation and semantics |
| --- | --- | --- |
| `expiresAt?: string` | Unset (no expiry) | Absolute expiry for the envelope. Must be a canonical ISO-8601 UTC timestamp string — the `new Date(ms).toISOString()` form, so the string must parse and re-render to itself. A date-only string, a non-UTC offset form, a missing millisecond part, or any non-string throws `ReplayCache: exportSignedSnapshot option expiresAt must be a canonical ISO-8601 UTC timestamp string`. A past timestamp is accepted at export (the envelope is simply already expired at restore). Mutually exclusive with `maxAgeMs`. |
| `maxAgeMs?: number` | Unset (no expiry) | Relative expiry in milliseconds: the envelope's `expiresAt` is `new Date(now + maxAgeMs).toISOString()`, so a fractional value truncates to whole milliseconds in the rendered timestamp. Must be a positive finite number (`0`, negatives, `NaN`, `Infinity`, and non-numbers throw `ReplayCache: exportSignedSnapshot option maxAgeMs must be a positive finite number`). Mutually exclusive with `expiresAt`. |
| `now?: number` | `Date.now()` | Clock override in **milliseconds** since the epoch, used only to resolve `maxAgeMs`. Supplying it without `maxAgeMs` throws `ReplayCache: exportSignedSnapshot option now is only used with maxAgeMs` — there is nothing for it to compute — and a non-finite or non-number value throws `ReplayCache: exportSignedSnapshot option now must be a finite number of milliseconds since the epoch`. Note the unit trap: this export-side `now` is a millisecond number, while every restore-side `now` below is a function returning unix **seconds**. |

The export checks run in a fixed order — the secret first, then
`opts` is an object (`null`, a string, a number, or an array throws
`ReplayCache: exportSignedSnapshot options must be an object`), then
the `expiresAt` / `maxAgeMs` mutual exclusion (`must not combine
expiresAt and maxAgeMs`, which wins even over a malformed
`expiresAt`), then `now` without `maxAgeMs`, then `now` finite,
then `expiresAt` canonical, then `maxAgeMs` positive finite — so
with several invalid values the first failure in that order is the
one thrown. Unknown fields are ignored at runtime (there is no
unknown-option gate on this shape), so a misspelled `expiresat`
silently exports an envelope that never expires. On the per-label
export the same options apply to every label, but the expiry is
resolved per envelope: with `now` pinned every label carries the
identical `expiresAt`, while an unpinned `maxAgeMs` reads the wall
clock per label and two labels can differ by milliseconds. The
per-label export validates the secret, then the map shape
(`signed snapshot export expects a label -> ReplayCache object`),
then each label in key order (a non-empty label, then a
`ReplayCache` value) before that label's envelope is produced — and
an empty map exports to an empty map without the options ever being
resolved, so a malformed `expiresAt` passes unnoticed when there is
nothing to export. At restore, a present-but-malformed `expiresAt`
fails before the MAC is even computed, while a well-formed but
tampered one fails as a MAC mismatch; the expiry check itself runs
after the MAC verifies and before any snapshot parsing, and an
envelope is expired only when the restore clock is strictly past
`expiresAt` — restoring at exactly `expiresAt` still succeeds, at
one-second granularity.

`ReplayCacheSignedSnapshotsByLabelOptions`, from
`ReplayCache.restoreSignedSnapshotsByLabel(envelopes, secret, opts)`
(and its `fromSignedSnapshotsByLabel` alias). It extends
`ReplayCacheOptions`, so the first three fields configure *every*
restored cache identically, validated exactly like the constructor's,
and `expectedLabels` adds the label-set pin the per-label MAC cannot
provide on its own:

| Field | Default | Validation and semantics |
| --- | --- | --- |
| `maxEntries?: number` | `10_000` | Must be a positive integer (`ReplayCache: maxEntries must be a positive integer`). The restored cache's capacity: a snapshot with more live entries than this keeps the newest, evicting oldest by `seenAt` first. |
| `ttlSec?: number` | `3600` | Must be a positive finite number (`ReplayCache: ttlSec must be a positive finite number`). Seconds a restored nonce stays tracked, counting from each entry's original `seenAt` — restoring never extends a nonce's window, and entries already expired against the restore clock are dropped at load. |
| `now?: () => number` | The wall clock (`Math.floor(Date.now() / 1000)`) | Clock source returning unix **seconds** — a function, unlike the export-side millisecond number. It judges both the envelope `expiresAt` and which snapshot entries are already expired. A non-function throws `ReplayCache: invalid signed snapshot envelope: restore option now must be a function` and a non-finite reading throws `… restore option now must return a finite number of unix seconds`, before any snapshot parsing. |
| `expectedLabels?: readonly string[]` | Unset (any label set) | Pins the exact label set the envelope map must contain. When set, it must be an array of non-empty label strings (`ReplayCache: expectedLabels must be an array of non-empty label strings`) with no duplicates (`ReplayCache: expectedLabels must not contain duplicates`); an empty array is legal and requires an empty map. A label outside the set fails as `unexpected label "<label>"` and an expected label absent from the map fails as `missing expected label "<label>"` (both under the `ReplayCache: invalid signed snapshot envelopes:` prefix). This is the binding the MAC cannot give: the MAC covers a label's snapshot, not its name, so without an expected set a persisted file could gain a copied envelope under a label the deployment never had and the copied MAC would still verify — with the set pinned, that copy is an unexpected label. When omitted, any label set is accepted, each label still individually MAC-verified. |

The restore checks run in a fixed order — `opts` is an object
(`ReplayCache: opts must be an object`, before any field is read),
then the secret, then the map shape (`invalid signed snapshot
envelopes: expected an object mapping label -> signed snapshot
envelope`), then every map label is a non-empty string, then the
`expectedLabels` shape and duplicates, then the unexpected-label
scan (in map key order, so an extra label is reported before a
missing one), then the missing-label scan (in `expectedLabels`
order), and only then each label's envelope through the single-cache
signed restore: envelope shape, unknown fields, version, MAC
format, `expiresAt` canonical form, MAC comparison, expiry, and
finally the strict snapshot validation with the constructor's
`maxEntries` / `ttlSec` checks — so a MAC mismatch is reported
before a bad `ttlSec` ever reaches the constructor. Map-level
failures carry the `invalid signed snapshot envelopes` prefix while
per-label failures surface the single-cache errors verbatim
(`invalid signed snapshot envelope`, `signed snapshot MAC
mismatch`, `signed snapshot envelope expired at …`). The restore is
atomic: every label is restored into a scratch map first and the
map is returned only when all labels succeed, so one tampered label
rejects the whole batch and installs nothing. An empty map restores
to an empty map — and, as on the export side, the per-cache fields
are only validated when a label actually reaches the constructor,
so an invalid `maxEntries` passes unnoticed on an empty map while
`expectedLabels` is still checked. Unknown fields are ignored at
runtime (the constructor reads only `maxEntries` / `ttlSec` / `now`
and `expectedLabels` rides along in the same object), so a
misspelled `expectedlabels` silently disables the pinning — the one
spelling worth double-checking in this shape. On success each
restored cache behaves exactly like a single-cache signed restore:
expired entries dropped, over-capacity snapshots trimmed to the
newest, TTLs counting from first sight, and the observability
counters starting at zero.

## Replay cache signed snapshot envelope types

`ReplayCacheSignedSnapshotEnvelope` is the integrity-protected
persisted form of a `ReplayCache`:
`cache.exportSignedSnapshot(secret, opts?)` produces it, and
`ReplayCache.restoreSignedSnapshot(envelope, secret, opts?)`
(alias `fromSignedSnapshot`) consumes it, typically after a
`JSON.parse` of the stored text; the per-label export/restore
use one such envelope per label. It is plain JSON data —
`JSON.stringify` it to persist it — wrapping exactly the
unsigned snapshot tabulated under [Replay cache snapshot
types](#replay-cache-snapshot-types) above; the export/restore
option shapes around it are tabulated under [Replay cache
signed snapshot option
types](#replay-cache-signed-snapshot-option-types) above.
This section covers the envelope container itself. Every
illegal value below is a configuration `Error` thrown before
any cache is produced — never a verification result.

| Field | Type | Validation and semantics |
| --- | --- | --- |
| `v` | `1` | Envelope format version. Only `1` exists: any other value — including a missing `v` or the string `"1"` — throws `ReplayCache: invalid signed snapshot envelope: unsupported envelope version <value> (expected 1)` rather than being guessed at (`<value>` is JSON-rendered, so a missing `v` reads `undefined` and the string reads `"1"`). The unknown-field scan runs before this check, so an unknown field beats a bad `v`. Export always writes `v: 1` as the first member. The version is not a MAC input: a `v: 2` envelope fails on the version, not as a MAC mismatch. This `1` is the envelope's own version space, unrelated to the wrapped snapshot's `v: 2`. |
| `snapshot` | `ReplayCacheSnapshot` | The wrapped snapshot, exactly as `exportSnapshot()` produces it (`{ v: 2, entries }`; see [Replay cache snapshot types](#replay-cache-snapshot-types)). At restore it must be an object (non-null, non-array), otherwise `… "snapshot" must be an object` — and that shallow check is all the envelope layer does before the MAC: the inner fields are not parsed until the MAC and expiry checks pass, after which the strict snapshot validation applies unchanged, so a MAC-valid envelope over a malformed snapshot (an unknown snapshot field, an empty nonce, a negative `seenAt`) still fails closed at the parse step. One runtime widening beyond the type: because the inner parse is `restore()`'s, an envelope wrapping a legacy `v: 1` snapshot (`[nonce, seenAt]` pairs, migrated to the empty scope) also restores; export never produces `v: 1`. The snapshot is a MAC input (below), so any edit to a `keyId`, `nonce`, or `seenAt` is a MAC mismatch, never a silently trusted change. |
| `expiresAt?` | `string` | Optional absolute expiry for the envelope. When present it must be a canonical ISO-8601 UTC timestamp string — the `new Date(ms).toISOString()` form, parsing and re-rendering to itself — otherwise restore throws `… expiresAt must be a canonical ISO-8601 UTC timestamp string` before the MAC is even computed; `null`, a number, a non-UTC offset form, and a missing millisecond part all fail that way. Absent — including an explicitly `undefined` member in a live JS object, which JSON persistence drops — the envelope never expires and MACs over the snapshot alone, exactly as envelopes exported before this field existed, so those still verify. Present, the MAC covers `{ expiresAt, snapshot }`, so the timestamp cannot be extended, stripped, or added to a legacy envelope without the secret: each of those is a MAC mismatch, not an expiry verdict. The envelope is expired only when the restore clock (unix seconds) is strictly past `expiresAt` — restoring at exactly `expiresAt` still succeeds, at sub-second granularity (an `expiresAt` of `…20.500Z` restores at a clock reading of `…20.5` seconds and is expired at `…20.501`). A past timestamp is accepted at export; the envelope is simply already expired at restore. Export writes the member between `snapshot` and `mac`. |
| `mac` | `string` | Lowercase hex HMAC-SHA256 digest (64 characters) over the canonical JSON of the MAC input (below), under the caller's secret. Restore shape-checks it against `/^[0-9a-f]{64}$/` before the `snapshot` and `expiresAt` checks: a missing, non-string, short, or uppercase value throws `… mac must be a 64-character lowercase hex HMAC-SHA256 digest`, so a wrong-length `mac` is rejected as malformed before any comparison. A well-shaped digest is compared in constant time over the decoded bytes; a mismatch throws `ReplayCache: signed snapshot MAC mismatch: the snapshot was tampered with or the secret is wrong` — a tampered snapshot, a tampered `expiresAt`, and a wrong secret are deliberately indistinguishable. The `mac` itself is not a MAC input. |

The rules around the table:

- **MAC coverage and canonical JSON.** Without `expiresAt` the
  MAC input is the snapshot alone; with it, the input is
  `{ expiresAt, snapshot }`, so the expiry timestamp is inside
  the coverage and cannot be extended without the secret. The
  input is canonicalized before MACing: object keys are sorted
  recursively (so reordering members at the envelope or
  snapshot level still verifies — a JSON round-trip that
  reorders keys is harmless), array order is preserved
  (reordering the `entries` array changes the MAC, because
  array order decides which repeated `(keyId, nonce)` pair
  wins and carries the LRU order), and primitives render via
  `JSON.stringify`. A non-JSON value inside the snapshot is
  not silently normalized: a non-finite number throws
  `ReplayCache: cannot canonicalize a non-finite number for
  snapshot signing` and an `undefined` (or function/symbol)
  value throws `… cannot canonicalize a non-JSON value of type
  <type> …`, in place of a MAC mismatch — a MAC computed over
  a silently altered document would be worse than no MAC.
  Envelopes exported before `expiresAt` existed carry no such
  member and MAC exactly as before.
- **Validation runs in a fixed order, and restore produces a
  new cache or none.** `opts` must be an object first
  (`ReplayCache: opts must be an object`, before any field is
  read), then the secret is validated (an empty or wrongly
  typed secret throws before the envelope is even inspected),
  then the envelope must be an object of the form
  `{ v: 1, snapshot, mac }`, then any field other than `v` /
  `snapshot` / `expiresAt` / `mac` throws
  `… unknown field "<key>"` — a smuggled `secret` field is
  rejected the same way, and with several unknown fields the
  first in member order is reported — then `v`, then the
  `mac` shape, then `snapshot` is an object, then `expiresAt`
  canonical, then the MAC is computed and compared, then the
  restore clock is resolved (even for a never-expiring
  envelope, so a `now` returning `NaN` throws on a legacy
  envelope too — but only after the MAC passes), then the
  expiry verdict, and only then the strict snapshot parse,
  inside which the snapshot shape, version, and entries are
  validated before the constructor's `maxEntries` / `ttlSec`
  checks. So with several defects the first failure in that
  order is the one thrown: an unknown field beats a bad `v`,
  a bad `v` beats a malformed `mac`, a malformed `mac` beats
  a non-object `snapshot` and a bad `expiresAt`, a non-object
  `snapshot` beats a bad `expiresAt`, a non-canonical
  `expiresAt` beats the MAC, a MAC mismatch beats both the
  expiry verdict and a broken clock, an expired envelope
  beats a malformed snapshot, and a malformed snapshot beats
  a bad `ttlSec`. `restoreSignedSnapshot` is static and
  returns a fresh cache: any failure produces no cache and
  leaves the caller's existing caches untouched.
- **Export shape, secret handling, and detachment.** Export
  validates the secret first, then snapshots the live entries
  (reading the cache's clock, so a broken clock throws here),
  then resolves the expiry options (see [Replay cache signed
  snapshot option
  types](#replay-cache-signed-snapshot-option-types)). It
  writes `{ v: 1, snapshot, mac }`, with `expiresAt` inserted
  between `snapshot` and `mac` when an expiry is set, as
  fresh detached objects: mutating the returned envelope —
  including its entry triples — never affects the cache.
  Restore reads members by name, so the persisted member
  order is irrelevant. The secret is caller configuration — a
  non-empty string (UTF-8) or a non-empty `Buffer` with the
  same bytes; the two forms MAC identically, there is
  deliberately no 32-byte floor (a shorter secret, even a
  single character, is accepted and is the caller's risk to
  take), an empty secret throws `ReplayCache: signed snapshot
  secret must not be empty` and any other type `… must be a
  non-empty string or Buffer, got <type>`, and the secret is
  never written into the envelope, which records nothing
  about how long it was.
- **What the MAC does and does not bind: no audience or
  configuration binding, and only bounded anti-rollback.**
  The MAC proves the snapshot (and `expiresAt`, when present)
  was not rewritten by anyone without the secret. It does
  not bind the envelope to a cache instance, a label, or a
  restore configuration: the same envelope restores under any
  `maxEntries` / `ttlSec` the caller passes — restore-side
  capacity and TTL govern trimming and entry liveness — and
  in the per-label form the MAC covers a label's snapshot,
  not its name (the `expectedLabels` pin is that binding; see
  [Replay cache signed snapshot option
  types](#replay-cache-signed-snapshot-option-types)). And
  it is not anti-rollback: replaying an older envelope
  succeeds and re-blocks nonces released since that export
  (and drops nonces recorded since), but only inside their
  original windows — entries keep their first-seen `seenAt`,
  TTLs count from first sight, and entries already expired
  against the restore clock are dropped at load, so a
  rollback cannot resurrect a nonce past its TTL.
  `expiresAt` is the bound on that replay window, and
  rotating the secret invalidates every envelope MACed under
  the old one (they fail as MAC mismatches).
- **Trust division against the unsigned snapshot, and
  confidentiality.** The unsigned snapshot is trusted
  configuration: whoever can rewrite the persisted form can
  delete tracked nonces and reopen the replay window, or
  move a `seenAt` forward to keep a nonce blocked, silently.
  The envelope is the opt-in that catches that rewrite at
  restore, before any parsing or installation. The two forms
  do not cross-accept: an envelope fed to `restore()` fails
  as `… unknown field "snapshot"`, and an unsigned snapshot
  fed to `restoreSignedSnapshot()` fails as
  `… unknown field "entries"`. The MAC is integrity
  protection only, not encryption: the envelope is plain
  JSON and the nonces inside are wire-visible values from
  signed requests, not secrets, so the envelope needs no
  secrecy — only the secret does; a caller that needs the
  snapshot kept private must encrypt it separately. Either
  form covers one process across its own restart only; two
  processes restoring the same envelope diverge immediately
  afterwards.
- **Restore semantics are the unsigned restore's, on a fresh
  cache.** On success the result behaves exactly like
  `ReplayCache.restore()`: entries already expired against
  the restore clock are dropped, an over-capacity snapshot
  keeps the newest entries (oldest by `seenAt` evicted first,
  ties by snapshot order), duplicate `(keyId, nonce)` pairs
  collapse to their last occurrence, TTLs keep counting from
  each entry's original `seenAt` — restoring never extends a
  nonce's window — and the observability counters start at
  zero, with load-time drops not counted as evictions. One
  clock nuance: on the success path `opts.now` is read twice
  — once to judge the envelope `expiresAt`, once by the
  restored cache to judge entry liveness — so a ticking
  clock function sees two readings; a fixed or wall clock is
  unaffected.

A worked example, with the same two nonces as the snapshot
round trip above:

```ts
const cache = new ReplayCache({ now: () => 1000 });
cache.check("a", 1000, "gateway-1");
cache.check("b", 1010);
const envelope = cache.exportSignedSnapshot("example-secret", {
  expiresAt: "1970-01-01T00:20:00.000Z",
});
Object.keys(envelope); // ["v", "snapshot", "expiresAt", "mac"]
/^[0-9a-f]{64}$/.test(envelope.mac); // true
envelope.snapshot.entries;
// [["gateway-1", "a", 1000], ["", "b", 1010]]

const restored = ReplayCache.restoreSignedSnapshot(
  JSON.parse(JSON.stringify(envelope)),
  "example-secret",
  { now: () => 1050 },
);
restored.size; // 2
restored.check("a", 1050, "gateway-1"); // true — still tracked

// Extending the expiry without the secret is a MAC mismatch,
// not a later expiry:
ReplayCache.restoreSignedSnapshot(
  { ...envelope, expiresAt: "1970-01-01T00:30:00.000Z" },
  "example-secret",
  { now: () => 1050 },
);
// throws ReplayCache: signed snapshot MAC mismatch: the
// snapshot was tampered with or the secret is wrong

// At exactly expiresAt (1200) the envelope still restores;
// one second later it is expired:
ReplayCache.restoreSignedSnapshot(envelope, "example-secret", {
  now: () => 1200,
}).size; // 2
ReplayCache.restoreSignedSnapshot(envelope, "example-secret", {
  now: () => 1201,
});
// throws ReplayCache: signed snapshot envelope expired at
// 1970-01-01T00:20:00.000Z
```

## Argument guards

The five `assert*` shape guards exported from the package entry point.
Every public entry point runs them before dereferencing its arguments,
so a caller bug (a `null` options object, a label with a space, a
repeated covered component) fails as a plain named `Error` pointing at
the entry point the caller used, never as a bare `TypeError` from
inside the library and never as a verification result. They are
exported so wrappers and middleware can apply the same checks to
their own arguments before calling in.

| Guard | Guards | Rejects |
| --- | --- | --- |
| `assertObjectParam(caller, param, value)` | Request, response, options, and headers arguments | `null`, any non-object, and arrays (an array is never a valid request, options record, or headers map): `<caller>: <param> must be an object`. |
| `assertStringParam(caller, param, value)` | Raw field values and labels | Any non-string, with `null` named explicitly instead of `typeof null` (`"object"`): `<caller>: "<param>" must be a string, got <type>`. An empty string passes. |
| `assertStringArrayParam(caller, param, value)` | Covered-component lists and header-value lists | A non-array, or any non-string element, named by index (`"<param>[0]" must be a string, got null`). An empty list passes. |
| `assertLabelShape(label, caller?)` | The signature label, which becomes a dictionary member key | A non-string, or anything that is not a token starting with a letter followed by letters, digits, or token punctuation — no commas, spaces, colons, or slashes, so the signer can never mint a label `verifyAllLabels` cannot parse back. `sig1`, `merchant-1`, and `gateway.key_sig` are accepted. `caller` defaults to `signRequest` and also accepts `addSignature` / `addResponseSignature`. |
| `assertNoDuplicateCoveredComponents(caller, covered)` | The covered-component list, before the signature base is built | The same component twice under its identity key (trimmed, unquoted, lower-cased base plus normalized parameters), so `"@Method"` repeats `@method` while distinct parameterized forms such as `@method;req` stay distinct. `caller` is `signRequest` or `signResponse`. Assumes every entry is already a non-empty string. |

## Stats types

The three observability snapshots the stateful primitives return from
`stats()`: `JwksKeyStoreStats` (key resolution and refresh health),
`MemoizeKeyResolverStats` (the memoized-resolver caches), and
`ReplayCacheStats` (replay defense). Every field is a `number`, every
counter starts at zero, and every `stats()` returns a fresh detached
object — mutating it never affects the counters it was read from.
`clear()` on each primitive resets its counters to zero along with
the state they describe. The Quickstart walks the components
themselves; this section collects the field shapes and the exact
counting rules in one place.

`JwksKeyStoreStats`, from `store.stats()`:

| Field | Counts |
| --- | --- |
| `refreshes` | Successful `refresh()` calls, once per call — concurrent calls merged by single-flight count once, and retry attempts inside one call do not multiply it. A `304 Not Modified` answer is a successful refresh and counts here too. |
| `refreshFailures` | Failed `refresh()` calls, under the same once-per-call counting. A refresh aborted mid-flight counts once; a signal already aborted before the call starts counts nothing (no fetch was attempted), exactly like a configuration error at the door. |
| `hits` | `resolve()` calls that returned a key. |
| `misses` | `resolve()` calls that returned `undefined` — an unknown `keyid`, any `keyid` before the first successful refresh, or an invalid (non-string / empty) `keyid`. |
| `conditionalRefreshes` | Successful refreshes whose fetch carried an `If-None-Match` header (the store held a remembered `ETag`). A conditional fetch that fails before any response does not count. |
| `notModified` | Successful refreshes answered `304 Not Modified`: the previous snapshot was kept and only `lastRefreshedAt` advanced. |
| `duplicateKids` | Repeated `kid`s inside one installed JWKS document or restored snapshot — the same `kid` listed twice counts 1, three times counts 2. The later entry wins and is the key served, so this counter is the rotation-misconfiguration signal; only documents and restores that actually install count. |
| `staleResolutions` | `resolve()` calls refused by the opt-in `maxStaleSec` cutoff — the snapshot was older than the bound, so no key was served. Zero on a store without `maxStaleSec`. |

Reading rules: `hits + misses` equals the total number of `resolve()`
calls; every `notModified` is also a `conditionalRefreshes`, so
`conditionalRefreshes - notModified` counts the conditional fetches
that actually re-downloaded the key set; every stale refusal is also
a miss, so `staleResolutions <= misses`. The counters are
deliberately not part of a snapshot: `exportSnapshot()` does not
carry them and `restoreSnapshot()` does not reset them (it does add
the restored snapshot's `duplicateKids`), so a process carrying its
keys across its own restart keeps one continuous count. A store built
by the static `JwksKeyStore.restore()` is a new store: its counters
start at zero, except that `duplicateKids` counts any repeats in the
snapshot it was built from. `stats()` itself reads no clock and never
throws on a broken one. There is no `size` field — the served key
count is the separate `size` getter, and `keyIds()` names them.

`MemoizeKeyResolverStats`, from `stats()` on both
`memoizeKeyResolver` and `memoizeAsyncKeyResolver`:

| Field | Counts |
| --- | --- |
| `size` | Entries currently in the cache. This is the raw entry count: an expired entry still counts until a lookup reads it or a full-cache insertion reclaims it — `stats()` does not sweep. |
| `hits` | Lookups served from a live cache entry. A hit refreshes the entry's recency but never extends its TTL. |
| `misses` | Lookups that found no live entry — no entry, an expired entry, an unknown `keyid` the resolver returned `undefined` for (never cached), or a resolver that threw or rejected (the miss is counted before the resolver runs, and nothing is cached). On the async memoizer a lookup that joins an in-flight resolution also counts as a miss, so `misses` can exceed the number of underlying resolver calls. |
| `evictions` | Entries removed by expiry reclamation or LRU pressure — an expired entry found on read, expired entries reclaimed while making room, and least-recently-used entries evicted from a full cache. |

`ReplayCacheStats`, from `cache.stats()`:

| Field | Counts |
| --- | --- |
| `size` | Live (unexpired) entries tracked, computed against the cache's injected clock — the same reading as the `size` getter. An expired entry that has not been reclaimed yet does not count. |
| `hits` | `check()` calls where the nonce was already seen within the TTL — replays. A hit refreshes recency but keeps the original first-seen timestamp, so repeated replays cannot extend the tracking window. |
| `misses` | `check()` calls where the nonce was unseen and got recorded, including a nonce whose previous record had expired: the delete-and-re-record of an expired nonce is the miss path, not an eviction. |
| `evictions` | Entries dropped by `prune` to make room when the cache is at `maxEntries` — expired-entry reclamation and LRU eviction both count. |

Reading rules: the read-only `has()` probe moves no counter, and
`release()` moves none either (only `size` drops, by one). The
counters are not part of a snapshot — a cache restored from
`exportSnapshot()` starts them at zero. Both cache `stats()` methods
read their validated injected clock (the replay one through the
`size` getter), so a non-finite clock reading throws a configuration
`Error` instead of reporting stale or zero counters.

The two cache snapshots share a shape but not a semantics — the same
field names mean different things, and in one case opposite things:

| Field | `MemoizeKeyResolverStats` | `ReplayCacheStats` |
| --- | --- | --- |
| `size` | Raw cached entries, including expired ones not yet swept | Live entries only; expired-but-unreclaimed entries excluded |
| `hits` | Lookups the cache absorbed — the good outcome | Replays detected — the bad outcome |
| `misses` | Lookups with no live entry, sent to the resolver (or joined to an in-flight one) | First-seen nonces, recorded by the call |
| `evictions` | Includes an expired entry found on read | Only `prune` drops at capacity; an expired nonce re-recorded by `check()` is a miss, never an eviction |

One rule does carry across both caches: a hit refreshes LRU recency
without extending lifetime — the memoizer keeps the entry's
`expiresAt`, the replay cache keeps the nonce's first-seen timestamp.
`JwksKeyStoreStats` reuses the `hits` / `misses` names for
`resolve()` outcomes, but its `misses` includes invalid `keyid`s and
pre-first-refresh lookups, and it has no `size` or `evictions` field
at all.

## FAQ (honest)

- **Can I use this in production?**
  No — not as-is. This is a demo / learning implementation of a subset
  of RFC 9421, not a hardened, audited security library: no security
  audit has been performed, cross-implementation compatibility is
  untested (see the next answers), replay protection is opt-in only,
  and there is no key lifecycle story beyond JWKS fetching. If you
  need production message signatures, use a maintained, audited
  implementation of the full RFC 9421 instead — see "Why not use this
  directly in production" in [SECURITY.md](SECURITY.md).

- **How much of RFC 9421 does this implement? What is missing?**
  A self-consistent subset. Eight signature algorithms are implemented
  (`ed25519`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`,
  `ecdsa-p521-sha512`, `rsa-pss-sha512`,
  `rsa-v1_5-sha256`, `hmac-sha256`, `hmac-sha512`), plus the
  `;req`/`;bs`/`;sf`/`;key`/`;tr` component parameters for header
  fields and `;name` for `@query-param`. Not implemented: component
  parameters besides those, and generic keystores over HTTP (JWKS
  fetching via `JwksKeyStore` *is* implemented — see below).
  Narrower limits also apply inside what is implemented — `;sf`
  covers the RFC 9651 types (including Date and Display String),
  `;tr` reads caller-supplied
  `RequestLike.trailers` rather than parsing raw trailer sections
  off the wire, and `@request-target` is reconstructed in origin
  form unless the caller sets an explicit `RequestLike.requestTarget`
  override. The full list is in [Limitations](#limitations-honest).

- **Has this been tested against other RFC 9421 implementations?**
  No. No third-party RFC 9421 implementation has been exercised
  against this library yet, so cross-implementation compatibility
  is still untested — do not assume wire compatibility without
  testing it yourself. What *has* been checked are the RFC's own
  published example vectors: the Appendix B.2.1, B.2.2, B.2.3, B.2.4,
  B.2.5 and B.2.6 vectors verify end-to-end through `verifyRequest` with
  signature bases matching byte-for-byte, and the `Content-Digest`
  values were cross-checked against `openssl` output. That is a
  narrower claim than third-party interop; see
  [Interoperability](#interoperability) for exactly what was verified.

- **Which `Content-Digest` algorithms are accepted, and in what order?**
  The verifier understands `sha-512` and `sha-256`, in that order:
  when the header carries both, only the `sha-512` entry is honored;
  a `sha-256` entry is accepted as a fallback only when no `sha-512`
  entry is present. Any other digest algorithm is rejected with
  `MISSING_CONTENT_DIGEST`. Signing mirrors this: it emits `sha-512`
  by default, or `sha-256` when `SignOptions.contentDigestAlg` is
  set to `"sha-256"` (for a peer that only accepts sha-256 digests).
  Note the scope limit: body binding only applies when a
  `content-digest` header is present at all — a request without one
  verifies against headers alone, unless the verifier opts into
  `requireContentDigest: true`, which rejects a non-empty body with no
  `content-digest` header as `MISSING_CONTENT_DIGEST` (see "Body
  binding" in [What it implements](#what-it-implements)).

- **Does verifying a signature ever make network requests?**
  `signRequest` / `verifyRequest` themselves do no network I/O — key
  resolution is a synchronous, in-process lookup. The one network
  path is opt-in: if you use `JwksKeyStore`, its `refresh()` fetches
  the JWKS document from the URL you configured (via the global
  `fetch`), and `resolve()` then answers from that fetched snapshot.
  Nothing calls `refresh()` for you. Trusting that endpoint is your
  responsibility: the store performs no TLS pinning and no
  response-signature verification, so point it only at trusted
  origins, over HTTPS (see [SECURITY.md](SECURITY.md)). The test
  suite and benchmark stay offline (no external network): JWKS tests use a loopback-only
  server, the benchmark resolves against a restored snapshot, and its one live-server row
  verifies a response from a loopback-only server.

- **Does a valid signature stop replay attacks?**
  Not by itself. `created` / `expires` only bound the acceptance
  window — a signature captured inside its window can be replayed
  unless you opt into nonce checking: pass a `ReplayCache` via
  `VerifyOptions.replayCache` to reject an already-seen `nonce`
  with `NONCE_REPLAY`, and `requireNonce` to reject nonce-less
  signatures with `MISSING_NONCE` instead of letting them bypass
  the cache. The built-in cache is per-process and in-memory only
  (TTL + LRU cap; a snapshot survives its *own* process's restart
  but is never shared), so a multi-verifier deployment still needs
  a shared nonce store (e.g. Redis) — see
  [Limitations](#limitations-honest) and [SECURITY.md](SECURITY.md).

- **Who manages keys and rotation?**
  You do. Keys are passed in directly, resolved per call via a
  caller-provided `keyResolver`, or fetched from a JWKS endpoint
  via `JwksKeyStore`. There is no built-in persistent keystore and
  no automatic rotation schedule: a `JwksKeyStore` snapshot can be
  exported and restored across a single process's restart, but the
  library never writes it anywhere itself, its unsigned persisted form
  is unsigned (treat it as trusted configuration only; the opt-in
  signed envelope, `exportSignedSnapshot` /
  `restoreSignedSnapshot`, catches a rewritten snapshot at restore
  time), and deciding
  *when* to re-fetch is your loop by default — `refreshIfStale()` performs the
  staleness check and the re-fetch in one call, and the opt-in
  `startAutoRefresh()` timer is the built-in form of that loop
  (unref'd, never throwing on a failed tick). Until a successful `refresh()` replaces the snapshot,
  a revoked key keeps verifying; a failed refresh never replaces
  the last good snapshot.

## Limitations (honest)

- **Subset of RFC 9421.** Not implemented: component
  parameters besides `;req`/`;bs`/`;sf`/`;key`/`;tr`/`;name`, and generic
  keystores over HTTP. The `bs`, `sf`, `key`, and `tr` component parameters
  *are* implemented for header fields, and `;name` *is* implemented for
  the `@query-param` derived component (see "What it implements"; `;sf`
  covers the RFC 9651 types (including Date and Display String), with an opt-in per-field type
  registry (`structuredFieldTypes`, plus a per-label override
  `structuredFieldTypesByLabel` in `verifyAllLabels`) and the
  Dictionary → List → Item trial order otherwise, and `;key` selects
  Dictionary members of those same RFC 9651 types — consulting the
  same registry, so a field registered as a List or an Item fails
  closed under `;key` instead of being silently parsed as a
  Dictionary; `;tr` reads the field value from caller-supplied
  `RequestLike.trailers` — this library does not parse raw HTTP
  trailer sections off the wire). `@request-target` *is* implemented
  (§2.2.5), reconstructed from the absolute `RequestLike.url` in
  origin form (path + query) by default, and a caller that needs
  another form sets an explicit `RequestLike.requestTarget` override
  (absolute-form URI, authority-form, or asterisk-form; an empty
  string is a caller configuration error). Network key
  discovery *is* implemented for JWKS endpoints: `JwksKeyStore` fetches a
  JWKS document and resolves `keyid`s against the fetched snapshot.
  Response-to-request binding *is* implemented, via the §2.4 `;req`
  component parameter (there is no `@request-response` derived component
  in RFC 9421 — earlier versions of this README listed it in error). `keyid`→key
  resolution *is* supported opt-in: pass `VerifyOptions.keyResolver` and the
  verifier maps the claimed `keyid` to a `KeyObject` (unknown `keyid` fails
  with `KEY_RESOLUTION_FAILED`); the resolver itself is caller-provided and
  runs in-process. The verifier
  checks one signature label per call; `verifyAllLabels` verifies every
  label in the request (one `VerifyResult` per label).
- **Multi-value `set-cookie` is ambiguous when covered bare.** RFC 9421
  §2.1 warns that fields like `Set-Cookie` "do not follow a syntax that
  allows for the combination of field values in this manner", and
  RFC 9421 §7.5.6 requires such fields to be "processed from their
  separate field values, without being combined": a `Set-Cookie` value itself contains commas
  (`Expires=Wed, 21 Oct …`), so once two cookies are joined with ", "
  (the §2.5 combination this library applies in `joinHeaderValues`, and
  the Node/fetch adapters apply too) the result cannot be split back
  into the original cookies — two different cookie splittings produce
  the identical signature base, verified in `test/setCookieComponent.test.ts`.
  Cover `set-cookie` only when it carries a single value. `;bs` does not
  remove the split ambiguity either: it binds the exact joined bytes, so
  a tampered cookie still fails verification, but two splittings of the
  same joined string still produce the identical `;bs` base. The
  signature guarantees the joined string, not the individual cookies.
- **Covered-component hygiene.** The verifier rejects a `signature-input`
  whose covered-components list repeats an identifier, or holds more
  than `MAX_COVERED_COMPONENTS` (64, exported from the package entry
  point): both fail as `MALFORMED_SIGNATURE_INPUT` at parse time,
  before any crypto runs, per label in `verifyAllLabels`. The sign
  side refuses the same two shapes before signing — a repeated
  component, or more than 64 — so the signer can never mint a
  signature its own verifier refuses. The
  duplicate rule is the sign side's rule (`coveredComponentKey`):
  base lowercased, parameter names lowercased in listed order,
  parameter values verbatim — so `"@method"` + `"@method";req` is not
  a duplicate (`;req` reroutes the binding to the associated
  request), while `"@method"` + `"@METHOD"` is. A peer that repeats a
  covered component, or sends a very long component list, is rejected
  rather than silently verified; 64 leaves roughly an order of
  magnitude of headroom over any realistic signature (this library's
  own fixtures cover at most seven components). The CLI demo
  (`npm run demo`) includes a foundation segment that prints
  `coveredComponentKey` identity keys for plain, quoted, upper-cased,
  whitespace-padded and parameterized entries — the quoting/case
  variants collapsing onto one key, `;req` and the `;key` values
  staying distinct.
- **Authority normalization** uses WHATWG `URL` semantics (lowercased, default
  ports elided). Both sides of this library agree with each other, but a
  foreign implementation with different normalization would disagree.
- **Body binding digest algorithms.** The verifier understands `sha-512`
  (preferred when present) and `sha-256` (fallback when no `sha-512` entry
  exists); signing emits `sha-512` by default, `sha-256` with
  `contentDigestAlg: "sha-256"`. Other `content-digest` algorithms
  are rejected with `MISSING_CONTENT_DIGEST`. All of the above only
  runs when a `content-digest` header is present: a request with a body
  and no digest header at all verifies against headers alone unless the
  verifier opts into `requireContentDigest: true`, which rejects the
  unbound body with `MISSING_CONTENT_DIGEST` before any crypto work
  (empty or absent bodies pass, a legacy `Digest` header does not
  satisfy it, and `requireContentDigestByLabel` partitions it per label
  in `verifyAllLabels`). The legacy RFC 3230
  `Digest` header is bound under the same two algorithms, but only
  when `digest` is a covered component (an uncovered Digest header is
  not checked); a covered Digest that is missing, carries only
  md5/unknown algorithms, or does not match the body fails with
  `BODY_DIGEST_MISMATCH`. `digest(body, alg)` emits the value in the
  same `alg=:base64:` rendering. Content-Digest is preferred for new
  integrations; Digest exists only for legacy gateways that still send
  it, and the classic bare `SHA-256=base64` form (no `=:…:` wrapping)
  is not accepted — it fails closed as no supported Digest entry.
  Streaming digest helpers (`contentDigestStream` / `digestStream`)
  compute the digest value chunk by chunk for a signer that hashes
  before signing, but signing and verification themselves still buffer
  the whole body; there is no streaming verify path. The
  foundation demo segment shows `bodyToBuffer` normalizing the same
  31-byte payment body from its string, `Buffer` and
  `Uint8Array`-subarray forms to one hand-pinned hex — the `Buffer`
  passing through untouched, the subarray copying only its viewed
  slice.
- **In-memory replay cache only.** The optional `ReplayCache` is a
  per-process helper with a configurable TTL and LRU capacity cap. It
  can survive its *own* process's restart — export a snapshot before
  shutdown and restore it at startup — but it is not shared between
  verifier instances, and two processes restoring the same snapshot
  diverge immediately afterwards. The unsigned snapshot is trusted
  configuration only (a rewrite can delete tracked nonces); the
  opt-in signed envelope, `exportSignedSnapshot` /
  `restoreSignedSnapshot`, catches a rewritten snapshot at restore
  time. If you run multiple verifiers,
  deduplicate nonces in a shared store
  (e.g. Redis) instead of (or in addition to) this cache.
- **Demo-grade key management.** Keys are passed in directly, resolved via a
  caller-provided `keyResolver`, or fetched from a JWKS endpoint via
  `JwksKeyStore`; there is still no built-in persistent keystore and no
  automatic rotation schedule by default — a `JwksKeyStore` snapshot can be exported
  and restored across a single process's restart, but the library never
  writes it anywhere itself, its unsigned persisted form is unsigned
  (trusted configuration only; the opt-in signed envelope,
  `exportSignedSnapshot` / `restoreSignedSnapshot`, catches a
  rewritten snapshot at restore time), and deciding *when* to re-fetch is the
  caller's loop by default (`refreshIfStale()` performs the `isStale()` check and
  the re-fetch in one call; the opt-in `startAutoRefresh()` timer is the
  built-in form of that loop, unref'd and never throwing on a failed tick).
  Trusting
  the JWKS endpoint is the caller's responsibility (see SECURITY.md).

## Interoperability

Honest status: **no third-party RFC 9421 implementation has been
exercised against this library yet**, so cross-implementation
compatibility is still untested. What has been checked are the RFC's
own published example vectors (below) — a narrower claim than
third-party interop. Interop reports and issues are welcome.

`Signature-Agent` is not RFC 9421 proper: it comes from the IETF Web Bot Auth draft ([draft-ietf-webbotauth-httpsig-protocol](https://webbotauth.github.io/draft-ietf-webbotauth-httpsig-protocol/)), and this library implements the draft's current (-01) semantics — dictionary members must not carry parameters (a parameterized member is ignored, not rejected), and a member is attributed only when the signature covers the field as this label's agent member. The draft's directory/JWKS fetching is deliberately not implemented: the library never fetches the URI itself, it only reports it. A verifier that knows which directory it trusts can pin it with `VerifyOptions.expectedSignatureAgent`: after the cryptographic check, the attributed member must equal the pinned `https` URI, or verification fails with `SIGNATURE_AGENT_MISMATCH` — a missing member, and a member the signature never bound as this label's agent member, fail the pin too, since an unattributed member is not the signer's claim. In `verifyAllLabels` the pin applies to every label unless overridden per label via `VerifyAllOptions.expectedSignatureAgentByLabel` (label→agent-directory URI, for multi-party signatures whose labels publish keys under different directories; a label absent from the map falls back to the global pin, and each map value must itself be an absolute `https` URI or it is a configuration error thrown before any header is read), and both forms are inherited by the response side.

What *has* been verified beyond the sign→verify round-trip tests:

- The signature-base construction follows RFC 9421 §2.5. The golden vector
  in `test/golden.test.ts` is asserted against a hand-written expectation
  derived from the spec's format rules — that checks internal consistency
  with the spec as implemented here, not independent agreement.
- The `Content-Digest: sha-512` value is plain SHA-512; the golden vector
  was cross-checked against `openssl dgst -sha512` output for the same
  input.
- The `Content-Digest: sha-256` value is plain SHA-256, independently
  cross-checked the same way: `test/contentDigestSha256Openssl.test.ts`
  pins openssl-derived expectations (OpenSSL 3.0.13, run locally) for
  empty, ASCII, multi-byte UTF-8, and binary bodies, plus the sample
  value RFC 9530 Appendix D publishes for `{"hello": "world"}`. That
  file also re-runs `openssl dgst -sha256` live when an `openssl`
  binary is available; when none is, the live re-check is explicitly
  skipped (never silently passed) and only the hardcoded
  openssl-derived vectors run — the live cross-check itself was done
  locally.
- RFC 9421 Appendix B.2.5 (hmac-sha256 — the only Appendix B vector
  whose signature-input omits `alg`, so it verifies end-to-end through
  `verifyRequest` with the `algFallback: "infer"` opt-in; without the
  opt-in the historical ed25519 default fails as `VERIFICATION_ERROR`),
  B.2.6 (ed25519), B.2.4
  (ecdsa-p256-sha256), B.2.3 (rsa-pss-sha512, full coverage),
  B.2.2 (rsa-pss-sha512, selective coverage — `@authority`,
  `content-digest`, and a single named query parameter via
  `@query-param;name="Pet"`, with a `tag` parameter; the test pins
  the selective boundary: changing a covered component fails, while
  changing uncovered components — method, date, content-type, an
  unrelated query parameter — still verifies), and
  B.2.1 (rsa-pss-sha512, minimal coverage — empty covered-components
  list, authenticated by its created/keyid/nonce parameters alone) vectors in
  `test/rfc9421AppendixB.test.ts`: the
  signature base matches the published bytes exactly and the published
  signature value verifies end-to-end through `verifyRequest`. For
  B.2.4 that includes the encoding RFC 9421 §3.3.4 defines — the raw
  concatenation of the two ECDSA integers, 64 octets — which the
  library's sign side now also emits (earlier versions emitted and
  expected DER instead; DER signatures from those versions are
  rejected, with no compatibility fallback).

Known interop hazards (things a foreign implementation may do differently;
most also appear in [Limitations](#limitations)):

- **Key delivery is mostly out of band.** `keyid` is carried and can be resolved
  opt-in via `VerifyOptions.keyResolver` (a caller-provided in-process
  lookup; unknown `keyid` fails with `KEY_RESOLUTION_FAILED`), and
  `JwksKeyStore` adds opt-in JWKS fetching over HTTP for signers that
  publish a JWKS endpoint. There is still no generic keystore protocol
  support, and both sides must agree on `keyid` values.
- **Authority normalization.** `@authority` is normalized with WHATWG `URL`
  semantics (lowercased, default ports elided). A peer that normalizes
  differently will build a different signature base.
- **Covered component selection.** Signer and verifier must agree on the
  exact covered components, in the exact order. Defaults here are
  `@method @authority @path`, plus `content-digest` when a body exists.
  A peer that repeats a covered component, or sends more than 64 of
  them, is rejected as `MALFORMED_SIGNATURE_INPUT` before any crypto
  runs (see Limitations) — the duplicated line is never silently
  verified.
- **Digest algorithm.** Body binding understands `sha-512` (preferred) and
  `sha-256` (fallback when no `sha-512` entry is present). Signing defaults
  to `sha-512`; set `SignOptions.contentDigestAlg: "sha-256"` for a peer
  that only accepts sha-256 digests. A peer sending
  only other digest algorithms fails with "no sha-512 or sha-256
  content-digest present". The legacy RFC 3230 `Digest` header follows
  the same two algorithms when `digest` is covered (missing / md5 /
  unknown / mismatch → `BODY_DIGEST_MISMATCH`); a peer sending Digest
  in the classic bare `SHA-256=base64` form (no `=:…:` wrapping) fails
  closed, because this library only accepts the `alg=:base64:` rendering
  it emits itself — Content-Digest is preferred, Digest is legacy
  interop only.
- **Signature algorithms.** Implemented: `ed25519`, `ecdsa-p256-sha256`
  (raw r‖s encoding per RFC 9421 §3.3.4, so the official B.2.4 vector
  verifies end-to-end; see the verified list above — note the breaking
  change from earlier versions of this library, which used DER: their
  ECDSA signatures no longer verify here), `ecdsa-p384-sha384`
  (raw r‖s encoding per RFC 9421 §3.3.5, each integer padded to
  48 octets; the P-256 and P-384 widths are pinned separately, so a
  signature from one curve never verifies as the other),
  `ecdsa-p521-sha512` (raw r‖s encoding per RFC 9421 §3.3.6, each integer
  padded to 66 octets; its width is pinned separately from the P-256 and
  P-384 widths for the same reason),
  `rsa-pss-sha512` (RSASSA-PSS with
  SHA-512, MGF1 with SHA-512, and a 64-byte salt per RFC 9421 §3.3.1 —
  signatures are probabilistic, so verifiers re-verify rather than
  re-sign-and-compare), `rsa-v1_5-sha256` (RSASSA-PKCS1-v1_5 with
  SHA-256 per RFC 9421 §3.3.2 — deterministic; the verifier dispatches
  on the declared `alg`, never on the key's shape, so a PSS signature
  never verifies as v1.5 or vice versa), `hmac-sha256`, `hmac-sha512`
  (constant-time compare; ≥ 64-byte secrets per RFC 2104 §3). Anything
  else is not supported.
- **Missing `alg` parameter.** `alg` is optional per RFC 9421 §2.3
  (Appendix B.2.5's hmac-sha256 vector omits it), but this library
  historically defaults a missing `alg` to `"ed25519"`, so a foreign
  signature without `alg` could not be verified end-to-end. Opt-in
  fallback: `VerifyOptions.algFallback: "infer"` infers the algorithm
  from the resolved key's shape (`secret` → `hmac-sha256`, ed25519 key
  → `ed25519`, P-256 EC key → `ecdsa-p256-sha256`, P-384 EC key →
  `ecdsa-p384-sha384`, P-521 EC key → `ecdsa-p521-sha512`, RSA key →
  `rsa-pss-sha512` — never `rsa-v1_5-sha256`, since key shape cannot
  distinguish the two RSA paddings). A wire-carried `alg` that
  contradicts the key's shape is rejected before any crypto runs with
  `ALG_NOT_ALLOWED` — that check runs whether or not the opt-in is
  set, so the opt-in only governs the alg-less inference (and, when
  set, turns the mismatch into a thrown configuration error instead
  of the verdict). Automatic detection is opt-in only — without it, a
  missing `alg` keeps meaning `"ed25519"`, exactly as before.
- **HMAC secret length.** `secretKey()` refuses secrets shorter than 32
  bytes (the `hmac-sha256` floor), and the sign/verify paths pair the
  floor with the chosen algorithm: `hmac-sha256` → ≥ 32 bytes,
  `hmac-sha512` → ≥ 64 bytes (RFC 2104 §3: the key SHOULD be at least as
  long as the hash output). Mint fresh secrets with
  `generateHmacSecret()` (32 bytes by default, 64 for `hmac-sha512`)
  instead of hand-rolling `crypto.randomBytes` and counting bytes. A short key is a caller configuration error
  and throws on both sides — a signer can never mint signatures that the
  verifier would also (correctly) refuse to check, and a secret adequate
  only for `hmac-sha256` is never silently accepted for `hmac-sha512`.
- **Components.** Binding a response signature to the request that caused
  it is supported via the `;req` component parameter (§2.4) — there is no
  `@request-response` derived component in RFC 9421 (earlier versions of
  this README named one in error). Trailer fields *are* supported via
  the `;tr` component parameter (§2.1.4), reading caller-supplied
  `RequestLike.trailers`. Not supported: component
  parameters besides `;req`/`;bs`/`;sf`/`;key`/`;tr`, and other derived components beyond
  the list under "What it implements".
- **Multiple signatures.** `verifyRequest` checks one label per call; for
  multi-party flows, `verifyAllLabels` verifies every label in the request
  (one `VerifyResult` per label, and a failing label never blocks the
  remaining labels). Callers that prefer exception flow use
  `verifyAllLabelsOrThrow`, which returns the same per-label success
  results when every label verifies and otherwise throws a `VerifyError`
  carrying the first failing label's stable `code` and `label` (an
  unsigned request still returns `[]` without throwing, so callers
  that must reject unsigned requests check the returned length).
  Per-label key material is still caller-supplied via
  the optional `keys` map or the optional `keyResolvers`/`keyResolver`
  keyid→key lookup — a peer that expects automatic per-label key
  discovery will need keys wired up manually.
- **Freshness is not automatic replay protection.** `created`/`expires`
  only bound the acceptance window. RFC 9421 `nonce` is supported
  (`signRequest` accepts a `nonce` option; `verifyRequest` echoes it back
  as `result.nonce`), and an opt-in per-process in-memory `ReplayCache`
  (LRU + TTL) rejects a replayed nonce with `NONCE_REPLAY`; the opt-in
  `requireNonce` rejects nonce-less signatures with `MISSING_NONCE`
  instead of letting them bypass the cache. There is no
  shared or distributed nonce store — multi-verifier deployments still
  need one (see Limitations).

In short: a spec-conformant *subset* that is self-consistent and locally
well-tested, but wire compatibility with any third-party RFC 9421
implementation has **not** been demonstrated. Do not assume it without
testing.

Security notes (scope, replay, key management, why not production):
see [SECURITY.md](SECURITY.md).

## Benchmarks

`npm run bench` measures locally-observed sign/verify throughput per
algorithm plus the key-resolution, JWKS snapshot-export, JWKS document-build, JWKS snapshot-restore, JWKS signed snapshot-export, JWKS signed snapshot-restore, JWKS key retirement, resolver-based verification, maximum-signature-age verification, expiry-presence verification, created-presence verification, clock-skew verification, expiry-grace verification, key-id binding verification, Signature-Agent signing, Signature-Agent verification, Signature-Agent parsing, Signature-Agent URI validation, Signature-Agent member serialization, Signature-Agent member merging, per-label key-id binding verification, per-label key-resolution verification, per-label nonce-presence verification, per-label candidate-keys verification, per-label candidate-keys plus key-id-pinning verification, per-label tag-presence verification, key-id-binding plus global tag-presence verification, per-label required-freshness verification, per-label dual-required freshness-existence verification, per-label tag-pinning verification, per-label freshness-window verification, per-label signature-length verification, per-label nonce-presence plus freshness-window verification, per-label candidate-keys plus tag-presence verification, per-label clock-skew verification, per-label expiry-grace verification, per-label component-coverage verification, per-label algorithm-inference verification, per-label replay-cache verification, per-label key-id binding plus nonce-presence verification, per-label candidate-keys plus freshness-window verification, per-label JWKS key-resolution verification, single-label JWKS key-resolution verification, per-label JWKS key-resolution plus dictionary-member verification, per-label JWKS key-resolution plus replay-cache verification, per-label content-digest verification, per-label structured-field-types verification, algorithm-inference verification, application-tag-pinning verification, component-coverage verification, replay-cache verification, custom NonceStore verification, nonce-presence verification, single-label candidate-keys verification, content-digest-presence verification, tag-presence verification, JWKS refresh, JWKS concurrent single-flight refresh, JWKS fetch-retry refresh, JWKS Retry-After refresh, JWKS loopback refresh, JWKS Cache-Control max-age refresh, JWKS maxBodyBytes rejection refresh, JWKS refresh cancellation, JWKS fetchTimeoutMs timeout refresh, JWKS refresh-if-stale fresh check, JWKS maxStaleSec cutoff resolution, JWKS https-only endpoint enforcement, thumbprint-derivation, replay-check, replay snapshot-export, replay stats, JWKS stats, memoized key resolver stats, memoized async key resolver stats, memoized async key resolver, replay snapshot-restore, replay signed snapshot sealing by label, replay signed snapshot-restore, replay release,
malformed-input rejection, oversized signature-input rejection,
within-limit signature-input verification, standalone content-digest,
streaming content-digest, streaming legacy digest,
inbound-normalization, inbound trailer-bound verification,
response-normalization, fetch-response adaptation, fetch-request adaptation, dual-label response verification, single-call
dual-label response verification, throwing response verification, throwing dual-label response verification, dual-label request verification, throwing multi-label verification, dual-label trailer-bound request verification, dual-label trailer-bound response verification, per-curve JWK round-trip, ed25519 JWK round-trip, symmetric JWK round-trip, PEM round-trip, private JWK import, P-256 private JWK export, key-shape description, algorithm inference from key shape, algorithm-to-key-shape matching,
signature-base-building, end-to-end signing, sign-request algorithm inference, sign-response algorithm inference, standalone signature-parser,
structured-field canonicalization, structured-field registry canonicalization, dictionary-member extraction, signature-parameter serialization, nonce generation, HMAC secret generation, key-pair generation, throwing-verify-wrapper, asynchronous request verification,
asynchronous response verification, asynchronous multi-label request
verification, asynchronous multi-label response verification, header-lookup, header-value combination, digest-algorithm identification, HMAC secret-length guard, RSA modulus-length guard, signature-input value building, content-digest algorithm guard, algorithm-whitelist verification, response algorithm-whitelist verification, response content-digest-presence verification, response nonce-presence verification, response tag-presence verification, single-label response trailer-bound verification, response created-presence verification, response expires-presence verification, response key-resolution verification, response replay-cache verification, per-label response replay-cache verification, per-label response candidate-keys verification, per-label response tag-presence verification, per-label response required-freshness verification, response signing and verification, verified-handler end-to-end receive, verified-handler unsigned rejection, verified-fetch end-to-end round trip, verified-fetch responseBody bytes end-to-end round trip, verified-fetch responseBody text end-to-end round trip, verified-fetch multi-label end-to-end round trip, verified-fetch redirect-policy rejection, verified-fetch async-keyResolver end-to-end round trip, verified-fetch-handler end-to-end receive, createVerifiedHandlerAsync end-to-end receive, createVerifiedFetchHandlerAsync end-to-end receive, component-resolution, covered-component identity, body-normalization, unknown-option guard, covered-components shape guard, parameter shape guard, sign-side cap boundary paths, and default-limit guard paths below
(3000 timed iterations per op after 200 warmup, printing the Node
version and CPU).
All rows below are from one real run on 2026-11-23, except the `JwksKeyStore.resolve (maxStaleSec cutoff)` row and the `verifiedFetch redirect (default error, loopback 302)` row, both measured 2026-11-27, and the `verifyRequest custom NonceStore (2 keyids)` row, measured 2026-11-28, and the `verifyRequest JwksKeyStore (1 label)` row, measured 2026-11-28, and the `verifyRequestAsync (ed25519)` and `verifyResponseAsync (ed25519, @status)` rows, measured 2026-11-29, and the `verifyAllLabelsAsync (2 labels)` and `verifyAllResponseLabelsAsync (2 labels)` rows, measured 2026-11-29, and the `memoizeAsyncKeyResolver (hit)` and `memoizeAsyncKeyResolver (miss)` rows, measured 2026-11-30, and the `verifyRequestOrThrowAsync (ed25519)` and `verifyAllLabelsOrThrowAsync (2 labels)` rows, measured 2026-11-30, and the `verifyResponseOrThrowAsync (ed25519, @status)` and `verifyAllResponseLabelsOrThrowAsync (2 labels)` rows, measured 2026-11-30, and the `memoizeAsyncKeyResolver stats (3 keys)` row, measured 2026-11-30, and the `createVerifiedHandlerAsync (signed POST, loopback)` and `createVerifiedFetchHandlerAsync (signed POST, in-process)` rows, measured 2026-11-30, and the `verifiedFetch async keyResolver (signed POST, loopback)` row, measured 2026-11-30, and the `fromFetchRequest + verifyRequest (inbound, gateway)` row, measured 2026-12-01, and the `verifyRequest requireContentDigest` row, measured 2026-12-02, and the `verifyResponse requireContentDigest` row, measured 2026-12-02, and the `JwksKeyStore.refresh (signal, pre-aborted)` row, measured 2026-12-02, and the `verifiedFetch timeout (hang, loopback, 10ms)` row, measured 2026-12-02, and the `verifyRequest candidateKeys (2 keys)` row, measured 2026-12-02, and the `verifyResponse keyResolver (2 keyids)` row, measured 2026-12-03, and the `verifyAllResponseLabels candidateKeysByLabel (2 labels)` row, measured 2026-12-03, and the `verifiedFetch maxBodyBytes (reject oversized, loopback, 64B cap)` row, measured 2026-12-03, and the `signRequest alg infer (6 key shapes)` row, measured 2026-12-04, and the `signResponse alg infer (6 key shapes)` row, measured 2026-12-06, and the `verifyResponse requireNonce` row, measured 2026-12-06, and the `verifyResponse requireTag` row, measured 2026-12-06, and the `verifiedFetch responseBody "bytes" (signed POST, loopback)` row, measured 2026-12-07, and the `verifiedFetch responseBody "text" (signed POST, loopback)` row, measured 2026-12-07, and the `verifyResponse (;tr trailer)` row, measured 2026-12-07, and the `verifyResponse requireCreated` row, measured 2026-12-07, and the `verifyResponse requireExpires` row, measured 2026-12-07, and the `verifyAllResponseLabels requireTagByLabel (2 labels)` row, measured 2026-12-07, and the `ReplayCache.restoreSignedSnapshot (4 live)` row, measured 2026-12-08, and the `verifyResponse candidateKeys (2 keys)` row, measured 2026-12-08, and the `verifyResponseAsync keyResolver (2 keyids)` row, measured 2026-12-08, and the `createVerifiedHandler keyResolver (signed POST, loopback)` and `createVerifiedHandlerAsync keyResolver (signed POST, loopback)` rows, measured 2026-12-08, and the `JwksKeyStore.refresh (fetchTimeoutMs 10, loopback hang)` row, measured 2026-12-08, and the `verifyAllResponseLabels requireCreatedByLabel/requireExpiresByLabel (2 labels)` row, measured 2026-12-08, and the `contentDigestStream sha-512 (empty/31B/1MiB-32ch, rotating)` and `digestStream sha-256 (empty/31B/1MiB-32ch, rotating)` rows, measured 2026-12-09, and the `verifyResponse requireStatus` and `verifyResponse requireStatus (reject)` rows, measured 2026-12-09, and the `signRequest (ed25519, Signature-Agent)` and `verifyRequest (ed25519, Signature-Agent)` rows, measured 2026-12-10, and the `coveredComponentKey (10 cases)`, `bodyToBuffer (3 forms)`, `assertNoUnknownOptions (2 sets)`, and `assertCoveredComponentsShape (2 lists)` rows, measured 2026-12-11, and the `assertObjectParam (4 objects)`, `assertStringParam (4 strings)`, and `assertStringArrayParam (2 lists)` rows, measured 2026-12-12, and the `signRequest MAX_TAG_LENGTH (256-char tag)` and `signRequest MAX_COVERED_COMPONENTS (64)` rows, measured 2026-12-12, and the `assertNoUnknownOptions verify-all (1 set)` row, measured 2026-12-12, and the `signRequest MAX_KEY_ID_LENGTH (256-char keyId)` and `signRequest MAX_NONCE_LENGTH (256-char nonce)` rows, measured 2026-12-13, and the `verifyRequest DEFAULT_MAX_SIGNATURE_LENGTH (64KiB signature)` and `createVerifiedFetchHandler DEFAULT_MAX_BODY_BYTES (scaled 1KiB)` rows, measured 2026-12-13, all on the same host (Node v24.22.1, AMD EPYC 9D25), except the `extractSignatureAgent (2 members)` and `assertSignatureAgentUri (3 URIs)` rows, measured 2026-12-15 on the same host, and the `serializeSignatureAgentMember (3 members)` and `appendSignatureAgentMember (create + merge)` rows, measured 2026-12-16 on the same host:

| alg | op | throughput |
|-----|--------|------------|
| ed25519 | sign | 14,033 ops/sec (71.26 µs/op) |
| ed25519 | verify | 4,553 ops/sec (219.62 µs/op) |
| hmac-sha256 | sign | 29,258 ops/sec (34.18 µs/op) |
| hmac-sha256 | verify | 14,377 ops/sec (69.55 µs/op) |
| hmac-sha512 | sign | 22,851 ops/sec (43.76 µs/op) |
| hmac-sha512 | verify | 10,275 ops/sec (97.32 µs/op) |
| ecdsa-p256-sha256 | sign | 14,000 ops/sec (71.43 µs/op) |
| ecdsa-p256-sha256 | verify | 7,211 ops/sec (138.67 µs/op) |
| ecdsa-p384-sha384 | sign | 710.7 ops/sec (1407.15 µs/op) |
| ecdsa-p384-sha384 | verify | 917.9 ops/sec (1089.43 µs/op) |
| ecdsa-p521-sha512 | sign | 298.2 ops/sec (3353.81 µs/op) |
| ecdsa-p521-sha512 | verify | 422.6 ops/sec (2366.23 µs/op) |
| rsa-pss-sha512 | sign | 1,794 ops/sec (557.53 µs/op) |
| rsa-pss-sha512 | verify | 14,702 ops/sec (68.02 µs/op) |
| rsa-v1_5-sha256 | sign | 1,822 ops/sec (548.86 µs/op) |
| rsa-v1_5-sha256 | verify | 16,393 ops/sec (61.00 µs/op) |
| verifyAllLabels (2 labels) | verify | 3,576 ops/sec (279.61 µs/op) |
| verifyAllLabelsOrThrow (2 labels) | verify | 4,263 ops/sec (234.55 µs/op) |
| verifyAllLabelsAsync (2 labels) | verify | 3,982 ops/sec (251.13 µs/op) |
| verifyAllLabelsOrThrowAsync (2 labels) | verify | 3,324 ops/sec (300.87 µs/op) |
| JwksKeyStore.resolve (hit) | resolve | 7,962,312 ops/sec (0.13 µs/op) |
| JwksKeyStore.resolve (maxStaleSec cutoff) | resolve | 7,360,861 ops/sec (0.14 µs/op) |
| JwksKeyStore.requireHttps (resolve) | resolve | 10,621,575 ops/sec (0.09 µs/op) |
| memoizeKeyResolver (hit) | resolve | 1,283,127 ops/sec (0.78 µs/op) |
| memoizeKeyResolver (miss) | resolve | 5,723,694 ops/sec (0.17 µs/op) |
| memoizeAsyncKeyResolver (hit) | resolve | 2,076,728 ops/sec (0.48 µs/op) |
| memoizeAsyncKeyResolver (miss) | resolve | 694,385 ops/sec (1.44 µs/op) |
| JwksKeyStore.exportSnapshot (3 keys) | export | 20,519 ops/sec (48.74 µs/op) |
| buildJwksDocument (3 keys) | build | 7,514 ops/sec (133.09 µs/op) |
| JwksKeyStore.restoreSnapshot (3 keys) | restore | 6,606 ops/sec (151.38 µs/op) |
| JwksKeyStore.exportSignedSnapshot (3 keys) | export | 10,800 ops/sec (92.59 µs/op) |
| JwksKeyStore.restoreSignedSnapshot (3 keys) | restore | 8,454 ops/sec (118.29 µs/op) |
| JwksKeyStore.clear + keyIds (3 keys) | clear | 1,094,862 ops/sec (0.91 µs/op) |
| verifyRequest keyResolver (2 keyids) | verify | 2,727 ops/sec (366.65 µs/op) |
| verifyRequest JwksKeyStore (1 label) | verify | 5,593 ops/sec (178.78 µs/op) |
| verifyRequest maxSignatureAgeSec (300s cap) | verify | 5,196 ops/sec (192.46 µs/op) |
| verifyRequest requireExpires | verify | 5,673 ops/sec (176.27 µs/op) |
| verifyRequest requireCreated | verify | 6,165 ops/sec (162.20 µs/op) |
| verifyRequest expectedTag | verify | 5,491 ops/sec (182.12 µs/op) |
| verifyRequest replayCache | verify | 2,779 ops/sec (359.80 µs/op) |
| verifyRequest custom NonceStore (2 keyids) | verify | 2,733 ops/sec (365.85 µs/op) |
| verifyRequest requireNonce | verify | 6,240 ops/sec (160.26 µs/op) |
| verifyRequest candidateKeys (2 keys) | verify | 3,011 ops/sec (332.17 µs/op) |
| verifyRequest requireContentDigest | verify | 5,517 ops/sec (181.24 µs/op) |
| verifyRequest oversized signature-input (rejected) | reject | 52,229 ops/sec (19.15 µs/op) |
| verifyRequest signature-input within limit | verify | 6,307 ops/sec (158.56 µs/op) |
| verifyRequest requireTag | verify | 5,711 ops/sec (175.11 µs/op) |
| verifyRequest clockSkewToleranceSec (120s) | verify | 5,603 ops/sec (178.46 µs/op) |
| verifyRequest expiredToleranceSec (120s grace) | verify | 6,468 ops/sec (154.62 µs/op) |
| verifyRequest expectedKeyId | verify | 5,392 ops/sec (185.47 µs/op) |
| signRequest (ed25519, Signature-Agent) | sign | 11,751 ops/sec (85.10 µs/op) |
| verifyRequest (ed25519, Signature-Agent) | verify | 5,539 ops/sec (180.54 µs/op) |
| extractSignatureAgent (2 members) | parse | 67,410 ops/sec (14.83 µs/op) |
| assertSignatureAgentUri (3 URIs) | guard | 664,961 ops/sec (1.50 µs/op) |
| serializeSignatureAgentMember (3 members) | serialize | 940,434 ops/sec (1.06 µs/op) |
| appendSignatureAgentMember (create + merge) | merge | 310,865 ops/sec (3.22 µs/op) |
| verifyAllLabels expectedKeyIds (2 labels) | verify | 2,895 ops/sec (345.47 µs/op) |
| verifyAllLabels keyResolvers (2 labels) | verify | 2,673 ops/sec (374.09 µs/op) |
| verifyAllLabels JwksKeyStore (2 labels) | verify | 1,015 ops/sec (985.07 µs/op) |
| verifyAllLabels JwksKeyStore ;key (2 labels) | verify | 2,424 ops/sec (412.47 µs/op) |
| verifyAllLabels content-digest (2 labels) | verify | 2,513 ops/sec (397.88 µs/op) |
| verifyAllLabels structuredFieldTypesByLabel (2 labels) | verify | 2,648 ops/sec (377.69 µs/op) |
| verifyAllLabels requireNonceByLabel (2 labels) | verify | 1,290 ops/sec (775.19 µs/op) |
| verifyAllLabels candidateKeysByLabel (2 labels) | verify | 1,404 ops/sec (712.34 µs/op) |
| verifyAllLabels candidateKeysByLabel expectedKeyIds (2 labels) | verify | 527.2 ops/sec (1896.83 µs/op) |
| verifyAllLabels requireTagByLabel (2 labels) | verify | 1,461 ops/sec (684.31 µs/op) |
| verifyAllLabels expectedKeyIds requireTag (2 labels) | verify | 869.2 ops/sec (1150.43 µs/op) |
| verifyAllLabels requireFreshnessByLabel (2 labels) | verify | 925.9 ops/sec (1079.99 µs/op) |
| verifyAllLabels requireCreatedExpiresByLabel (2 labels) | verify | 735.5 ops/sec (1359.62 µs/op) |
| verifyAllLabels expectedTags (2 labels) | verify | 1,433 ops/sec (698.04 µs/op) |
| verifyAllLabels maxSignatureAgeSecByLabel (2 labels) | verify | 2,958 ops/sec (338.11 µs/op) |
| verifyAllLabels maxSignatureLengthByLabel (2 labels) | verify | 5,901 ops/sec (169.46 µs/op) |
| verifyAllLabels requireNonceByLabel maxSignatureAgeSecByLabel (2 labels) | verify | 683.2 ops/sec (1463.75 µs/op) |
| verifyAllLabels candidateKeysByLabel requireTagByLabel (2 labels) | verify | 503.1 ops/sec (1987.53 µs/op) |
| verifyAllLabels clockSkewToleranceSecByLabel (2 labels) | verify | 2,500 ops/sec (399.99 µs/op) |
| verifyAllLabels expiredToleranceSecByLabel (2 labels) | verify | 2,361 ops/sec (423.51 µs/op) |
| verifyAllLabels requiredComponentsByLabel (2 labels) | verify | 5,632 ops/sec (177.55 µs/op) |
| verifyAllLabels algFallbackByLabel (2 labels) | verify | 5,371 ops/sec (186.17 µs/op) |
| verifyAllLabels replayCacheByLabel (2 labels) | verify | 1,457 ops/sec (686.26 µs/op) |
| verifyAllLabels JwksKeyStore replayCacheByLabel (2 labels) | verify | 1,382 ops/sec (723.56 µs/op) |
| verifyAllLabels expectedKeyIds requireNonceByLabel (2 labels) | verify | 1,000 ops/sec (999.98 µs/op) |
| verifyAllLabels candidateKeysByLabel maxSignatureAgeSecByLabel (2 labels) | verify | 574.0 ops/sec (1742.03 µs/op) |
| verifyRequest algFallback (infer) | verify | 44,635 ops/sec (22.40 µs/op) |
| verifyRequest requiredComponents | verify | 4,640 ops/sec (215.50 µs/op) |
| verifyRequest allowedAlgs (hit, rsa-pss-sha512) | verify | 14,988 ops/sec (66.72 µs/op) |
| verifyRequest allowedAlgs (miss, rsa-pss-sha512) | reject | 79,851 ops/sec (12.52 µs/op) |
| signResponse (ed25519, @status) | sign | 15,994 ops/sec (62.53 µs/op) |
| signResponse alg infer (6 key shapes) | sign | 134.3 ops/sec (7448.62 µs/op) |
| verifyResponse (ed25519, @status) | verify | 4,104 ops/sec (243.64 µs/op) |
| verifyResponse keyResolver (2 keyids) | verify | 4,592 ops/sec (217.76 µs/op) |
| verifyResponse requireContentDigest | verify | 4,365 ops/sec (229.10 µs/op) |
| verifyResponse requireNonce | verify | 4,874 ops/sec (205.15 µs/op) |
| verifyResponse requireTag | verify | 5,947 ops/sec (168.16 µs/op) |
| verifyResponse (;tr trailer) | verify | 4,282 ops/sec (233.56 µs/op) |
| verifyResponse requireCreated | verify | 5,635 ops/sec (177.46 µs/op) |
| verifyResponse requireExpires | verify | 5,025 ops/sec (199.01 µs/op) |
| verifyResponse requireStatus | verify | 4,481 ops/sec (223.15 µs/op) |
| verifyResponse requireStatus (reject) | reject | 126,069 ops/sec (7.93 µs/op) |
| verifyResponse candidateKeys (2 keys) | verify | 3,116 ops/sec (320.97 µs/op) |
| addResponseSignature + verifyResponse (2 labels) | verify | 5,015 ops/sec (199.40 µs/op) |
| verifyAllResponseLabels (2 labels) | verify | 3,910 ops/sec (255.73 µs/op) |
| verifyAllResponseLabelsAsync (2 labels) | verify | 3,637 ops/sec (274.99 µs/op) |
| verifyAllResponseLabelsOrThrowAsync (2 labels) | verify | 1,860 ops/sec (537.70 µs/op) |
| verifyResponseOrThrow (signed response, @status) | verify | 6,026 ops/sec (165.95 µs/op) |
| verifyAllResponseLabelsOrThrow (tampered response, @status) | throw | 4,204 ops/sec (237.88 µs/op) |
| verifyResponse allowedAlgs (hit, ed25519) | verify | 5,024 ops/sec (199.05 µs/op) |
| verifyResponse allowedAlgs (miss, ed25519) | reject | 61,185 ops/sec (16.34 µs/op) |
| verifyResponse replayCache | verify | 2,553 ops/sec (391.68 µs/op) |
| verifyAllResponseLabels replayCacheByLabel (2 labels) | verify | 1,651 ops/sec (605.79 µs/op) |
| verifyAllResponseLabels candidateKeysByLabel (2 labels) | verify | 364.4 ops/sec (2744.44 µs/op) |
| verifyAllResponseLabels requireTagByLabel (2 labels) | verify | 1,975 ops/sec (506.28 µs/op) |
| verifyAllResponseLabels requireCreatedByLabel/requireExpiresByLabel (2 labels) | verify | 1,484 ops/sec (674.06 µs/op) |
| JwksKeyStore.refreshIfStale (stale) | refresh | 126,953 ops/sec (7.88 µs/op) |
| JwksKeyStore.refresh (8-way single-flight) | refresh | 93,770 ops/sec (10.66 µs/op) |
| JwksKeyStore.refresh (fetchRetries 2, 500/500/200) | refresh | 68,042 ops/sec (14.70 µs/op) |
| JwksKeyStore.refresh (Retry-After 2s, 429/200) | refresh | 2,083 ops/sec (480.15 µs/op) |
| JwksKeyStore.refresh (loopback, 3 keys) | refresh | 2,246 ops/sec (445.16 µs/op) |
| JwksKeyStore.refresh (Cache-Control max-age=60) | refresh | 3,957 ops/sec (252.73 µs/op) |
| JwksKeyStore.refresh (maxBodyBytes 128, loopback reject) | refresh | 7,442 ops/sec (134.38 µs/op) |
| JwksKeyStore.refresh (signal, pre-aborted) | refresh | 7,745 ops/sec (129.12 µs/op) |
| JwksKeyStore.refresh (fetchTimeoutMs 10, loopback hang) | refresh | 94.1 ops/sec (10625.75 µs/op) |
| JwksKeyStore.refreshIfStale (fresh) | refresh | 2,443,190 ops/sec (0.41 µs/op) |
| jwkThumbprint (3 JWK shapes) | derive | 56,530 ops/sec (17.69 µs/op) |
| ReplayCache.check (hit, 1k) | check | 2,357,918 ops/sec (0.42 µs/op) |
| ReplayCache.exportSnapshot (3 live) | export | 161,286 ops/sec (6.20 µs/op) |
| ReplayCache.stats (5 live) | stats | 3,355,022 ops/sec (0.30 µs/op) |
| JwksKeyStore.stats (3 keys) | stats | 3,199,737 ops/sec (0.31 µs/op) |
| memoizeKeyResolver stats (3 keys) | stats | 2,510,053 ops/sec (0.40 µs/op) |
| memoizeAsyncKeyResolver stats (3 keys) | stats | 3,166,464 ops/sec (0.32 µs/op) |
| ReplayCache.fromSnapshot (4 live) | restore | 236,407 ops/sec (4.23 µs/op) |
| ReplayCache.exportSignedSnapshotsByLabel (2 labels, 8 nonces each) | export+restore | 11,587 ops/sec (86.31 µs/op) |
| ReplayCache.restoreSignedSnapshot (4 live) | restore | 37,699 ops/sec (26.53 µs/op) |
| ReplayCache.release (check+release+has, 8 nonces) | release | 2,319,574 ops/sec (0.43 µs/op) |
| verifyRequest (malformed, 566 cases) | reject | 22,770 ops/sec (43.92 µs/op) |
| contentDigest sha-512 (31-byte body) | digest | 576,870 ops/sec (1.73 µs/op) |
| contentDigest sha-256 (31-byte body) | digest | 707,266 ops/sec (1.41 µs/op) |
| contentDigestStream sha-512 (empty/31B/1MiB-32ch, rotating) | digest | 1,418 ops/sec (705.29 µs/op) |
| digestStream sha-256 (empty/31B/1MiB-32ch, rotating) | digest | 2,500 ops/sec (399.96 µs/op) |
| fromNodeRequest (inbound, trailers) | normalize | 283,432 ops/sec (3.53 µs/op) |
| fromNodeRequest + verifyRequest (;tr trailer) | adapt+verify | 5,255 ops/sec (190.30 µs/op) |
| fromNodeResponse (@status, loopback) | adapt+verify | 5,831 ops/sec (171.49 µs/op) |
| fromFetchResponse (@status, loopback) | adapt+verify | 5,309 ops/sec (188.37 µs/op) |
| fromFetchRequest + verifyRequest (inbound, gateway) | adapt+verify | 4,945 ops/sec (202.24 µs/op) |
| fromNodeResponse + verifyAllLabels (@status, loopback, 2 labels) | adapt+verify | 2,526 ops/sec (395.90 µs/op) |
| fromNodeRequest + verifyAllLabels (loopback, 2 labels) | adapt+verify | 2,652 ops/sec (377.13 µs/op) |
| fromNodeRequest + verifyAllLabels (;tr trailer, loopback, 2 labels) | adapt+verify | 3,092 ops/sec (323.46 µs/op) |
| fromNodeResponse + verifyAllLabels (;tr trailer, loopback, 2 labels) | adapt+verify | 3,164 ops/sec (316.05 µs/op) |
| createVerifiedHandler (signed POST, loopback) | verify | 2,021 ops/sec (494.82 µs/op) |
| createVerifiedHandler (unsigned POST, loopback) | verify | 6,611 ops/sec (151.26 µs/op) |
| createVerifiedHandler keyResolver (signed POST, loopback) | verify | 2,400 ops/sec (416.69 µs/op) |
| verifiedFetch (signed POST, loopback) | sign+fetch+verify | 948.3 ops/sec (1054.57 µs/op) |
| verifiedFetch responseBody "bytes" (signed POST, loopback) | sign+fetch+verify | 354.2 ops/sec (2823.50 µs/op) |
| verifiedFetch responseBody "text" (signed POST, loopback) | sign+fetch+verify | 663.1 ops/sec (1508.02 µs/op) |
| verifiedFetch multi-label (signed POST, loopback, 2 labels) | sign+fetch+verify | 723.0 ops/sec (1383.06 µs/op) |
| verifiedFetch redirect (default error, loopback 302) | reject | 1,592 ops/sec (628.16 µs/op) |
| verifiedFetch timeout (hang, loopback, 10ms) | reject | 93.4 ops/sec (10708.69 µs/op) |
| verifiedFetch maxBodyBytes (reject oversized, loopback, 64B cap) | reject+verify | 332.3 ops/sec (3009.77 µs/op) |
| verifiedFetch async keyResolver (signed POST, loopback) | sign+fetch+verify | 357.5 ops/sec (2797.33 µs/op) |
| createVerifiedFetchHandler (signed POST, in-process) | verify+sign | 2,790 ops/sec (358.39 µs/op) |
| createVerifiedHandlerAsync (signed POST, loopback) | verify | 2,995 ops/sec (333.88 µs/op) |
| createVerifiedHandlerAsync keyResolver (signed POST, loopback) | verify | 2,178 ops/sec (459.12 µs/op) |
| createVerifiedFetchHandlerAsync (signed POST, in-process) | verify+sign | 3,048 ops/sec (328.03 µs/op) |
| JWK round-trip P-256 | roundtrip | 25,869 ops/sec (38.66 µs/op) |
| JWK round-trip P-384 | roundtrip | 19,831 ops/sec (50.43 µs/op) |
| JWK round-trip P-521 | roundtrip | 15,247 ops/sec (65.59 µs/op) |
| JWK round-trip RSA-2048 | roundtrip | 11,735 ops/sec (85.22 µs/op) |
| JWK round-trip ed25519 | roundtrip | 132,870 ops/sec (7.53 µs/op) |
| JWK round-trip HMAC oct (HS256 + HS512) | roundtrip | 32,296 ops/sec (30.96 µs/op) |
| PEM round-trip ed25519 | roundtrip | 6,655 ops/sec (150.27 µs/op) |
| importPrivateKeyJwk (ed25519 + P-256) | import | 9,731 ops/sec (102.77 µs/op) |
| exportPrivateKeyJwkP256 (P-256) | export | 83,104 ops/sec (12.03 µs/op) |
| describeKey (6 key shapes) | describe | 257,332 ops/sec (3.89 µs/op) |
| inferAlgFromKeyShape (6 key shapes) | infer | 306,778 ops/sec (3.26 µs/op) |
| algMatchesKeyShape (6 shapes ×2) | match | 328,869 ops/sec (3.04 µs/op) |
| buildSignatureBase (4 components) | build | 56,801 ops/sec (17.61 µs/op) |
| signRequest (ed25519, end-to-end) | sign | 15,420 ops/sec (64.85 µs/op) |
| signRequest alg infer (6 key shapes) | sign | 186.8 ops/sec (5352.14 µs/op) |
| listSignatureLabels (2 labels) | parse | 567,594 ops/sec (1.76 µs/op) |
| parseSignatureInput (merchant) | parse | 150,926 ops/sec (6.63 µs/op) |
| parseSignatureField (merchant) | parse | 633,104 ops/sec (1.58 µs/op) |
| canonicalizeStructuredFieldValue (6 values) | canon | 15,045 ops/sec (66.47 µs/op) |
| canonicalizeStructuredFieldValue (8 values, registry corpus) | canon | 18,222 ops/sec (54.88 µs/op) |
| canonicalizeStructuredFieldValueAs (8 values, registry) | canon | 86,279 ops/sec (11.59 µs/op) |
| serializeDictionaryMemberValue (6 keys) | extract | 28,794 ops/sec (34.73 µs/op) |
| serializeSignatureParams (5 cases) | serialize | 43,955 ops/sec (22.75 µs/op) |
| generateNonce (16 + 32 bytes) | generate | 127,953 ops/sec (7.82 µs/op) |
| generateHmacSecret (32 + 64 bytes) | generate | 62,775 ops/sec (15.93 µs/op) |
| generateKeyPairs (ed25519 + P-256) | generate | 9,198 ops/sec (108.72 µs/op) |
| verifyRequestOrThrow (valid) | verify | 4,275 ops/sec (233.92 µs/op) |
| verifyRequestOrThrow (tampered) | throw | 5,023 ops/sec (199.10 µs/op) |
| verifyRequestAsync (ed25519) | verify | 1,422 ops/sec (703.40 µs/op) |
| verifyRequestOrThrowAsync (ed25519) | verify | 1,711 ops/sec (584.49 µs/op) |
| verifyResponseAsync (ed25519, @status) | verify | 1,757 ops/sec (569.25 µs/op) |
| verifyResponseAsync keyResolver (2 keyids) | verify | 5,562 ops/sec (179.78 µs/op) |
| verifyResponseOrThrowAsync (ed25519, @status) | verify | 4,041 ops/sec (247.45 µs/op) |
| getHeader/getHeaderRaw (9 names ×2) | lookup | 238,925 ops/sec (4.19 µs/op) |
| joinHeaderValues (9 cases) | join | 742,636 ops/sec (1.35 µs/op) |
| contentDigestAlgOf (10 cases) | identify | 1,786,117 ops/sec (0.56 µs/op) |
| assertHmacSecretLength (10 cases) | guard | 13,627 ops/sec (73.38 µs/op) |
| assertRsaModulusLength (7 cases) | guard | 24,433 ops/sec (40.93 µs/op) |
| signatureInputValue (4 cases) | serialize | 104,439 ops/sec (9.57 µs/op) |
| assertContentDigestAlg (10 cases) | guard | 17,947 ops/sec (55.72 µs/op) |
| resolveComponent (18 cases) | resolve | 31,568 ops/sec (31.68 µs/op) |
| coveredComponentKey (10 cases) | key | 228,053 ops/sec (4.38 µs/op) |
| bodyToBuffer (3 forms) | convert | 960,871 ops/sec (1.04 µs/op) |
| assertNoUnknownOptions (2 sets) | guard | 586,856 ops/sec (1.70 µs/op) |
| assertNoUnknownOptions verify-all (1 set) | guard | 567,737 ops/sec (1.76 µs/op) |
| assertCoveredComponentsShape (2 lists) | guard | 4,699,189 ops/sec (0.21 µs/op) |
| assertObjectParam (4 objects) | guard | 3,205,734 ops/sec (0.31 µs/op) |
| assertStringParam (4 strings) | guard | 3,335,042 ops/sec (0.30 µs/op) |
| assertStringArrayParam (2 lists) | guard | 1,832,482 ops/sec (0.55 µs/op) |
| signRequest MAX_TAG_LENGTH (256-char tag) | sign | 12,382 ops/sec (80.77 µs/op) |
| signRequest MAX_COVERED_COMPONENTS (64) | sign | 2,602 ops/sec (384.25 µs/op) |
| signRequest MAX_KEY_ID_LENGTH (256-char keyId) | sign | 9,015 ops/sec (110.93 µs/op) |
| signRequest MAX_NONCE_LENGTH (256-char nonce) | sign | 11,341 ops/sec (88.18 µs/op) |
| verifyRequest DEFAULT_MAX_SIGNATURE_LENGTH (64KiB signature) | verify | 4,920 ops/sec (203.25 µs/op) |
| createVerifiedFetchHandler DEFAULT_MAX_BODY_BYTES (scaled 1KiB) | verify | 3,681 ops/sec (271.63 µs/op) |

The `coveredComponentKey (10 cases)` and
`bodyToBuffer (3 forms)` rows are new: they price the two
public foundation helpers every sign and verify pays before
any cryptography — the covered-component identity derivation
the duplicate-coverage check runs once per covered
component, and the body normalization every content-digest
computation runs before hashing — isolated from the
`resolveComponent` row that prices value resolution and
from the `contentDigest` row that bundles normalization
with SHA-512. One measured op is one pass over the fixed
corpus: ten covered-component entries (plain, quoted,
upper-cased, whitespace-padded and `;req` / `;bs` /
`;key="…"` / `;sf` / `;tr` parameterized forms), each
re-pinned on every pass to its hand-written identity key,
or the three body forms of the same 31-byte fixture body
(string, `Buffer`, and a `Uint8Array` subarray over a
larger backing store), each re-pinned to the same
hand-written hex with the `Buffer` form also pinned to
pass through by identity. Outside timing the bench pins
the other halves: non-string covered entries and invalid
body shapes are named configuration errors, `@method` and
`@method;req` stay distinct identities while quoting/case
variants collapse, an empty body is zero bytes, a
non-ASCII string encodes as UTF-8, and the `Uint8Array`
form is a copy the caller cannot rewrite afterwards. In
this run the rows measured ~228,053 ops/sec (~4.38 µs/op,
ten derivations) and ~960,871 ops/sec (~1.04 µs/op, three
normalizations) — sub-microsecond per helper call, the
expected shape for short string surgery and a 31-byte
encode/copy with no hashing. A mutation check in an
isolated scratch copy confirms the self-checks pin the
rows: changing one pinned identity key makes the bench
exit 1 with the `coveredComponentKey` self-check error
(scratch removed afterwards). The bench performs zero
network I/O and makes no wall-clock assertions.

The `assertNoUnknownOptions (2 sets)` and
`assertCoveredComponentsShape (2 lists)` rows are new: they
price the option guards every entry point runs before any
other validation — the fail-closed unknown-option scan
(`assertNoUnknownOptions` over a fixed 8-key sign-side set
against `SIGN_OPTION_KEYS` and a fixed 10-key verify-side
set against `VERIFY_OPTION_KEYS`) and the covered-list
shape scan (`assertCoveredComponentsShape` over the
fixture's 4-entry request coverage and a 3-entry response
coverage carrying `@status`) — isolated from the end-to-end
rows that bundle them with cryptography, so the option
surface can grow against a measured baseline. One measured
op is one pass over both fixed sets or both fixed lists,
re-running both scans on every pass. Outside timing the
bench pins the other halves: a misspelled safety option on
either side (`requireNonces`, `maxSignatureAge`) is
rejected with the pinned named error while an empty set
and a known key set to `undefined` pass; a non-array
covered list, an empty entry and a non-string entry are
named errors under the caller's own name; and the sibling
guards reject a repeated covered component (including the
quoted/upper-cased spelling) and a label containing a
space, while distinct parameterized forms and a token
label pass. In this run the rows measured ~586,856
ops/sec (~1.70 µs/op, two scans) and ~4,699,189 ops/sec
(~0.21 µs/op, two scans) — sub-microsecond per guard
call, the expected shape for short key/list scans with no
hashing. A mutation check in an isolated scratch copy
confirms the self-checks pin the rows: changing one legal
fixture option key to a typo makes the bench exit 1 with
the `assertNoUnknownOptions` self-check error (scratch
removed afterwards).

The `assertNoUnknownOptions verify-all (1 set)` row is new:
it prices the same fail-closed unknown-option scan for the
multi-label entry points — one measured op checks a fixed
12-key verify-all option set (shared verify fields plus the
per-label maps only `verifyAllLabels` accepts) against
`VERIFY_ALL_OPTION_KEYS`, the longest of the three option
allowlists, re-running the scan on every pass. Outside
timing the bench pins the other halves: a misspelled
per-label safety option (`requireNoncesByLabel`) and the
single-label `label` key — deliberately absent from the
verify-all allowlist — are rejected with the pinned named
error, an unknown key set to `undefined` still counts as
present, and a known per-label key set to `undefined` and
an empty set pass. In this run the row measured ~567,737
ops/sec (~1.76 µs/op, one scan) — the same sub-microsecond-
per-key shape as the sign/verify pair row above. A mutation
check in an isolated scratch copy confirms the self-checks
pin the row: changing one pinned rejection message makes
the bench exit 1 with the verify-all self-check error
(scratch removed afterwards).

The `assertObjectParam (4 objects)`,
`assertStringParam (4 strings)`, and
`assertStringArrayParam (2 lists)` rows are new: they
price the parameter shape guards every entry point runs
before dereferencing its arguments, so a caller bug fails
as a plain named `Error` instead of a bare `TypeError` —
one measured op checks four fixed request/options/headers
objects, four fixed field-value/label strings, or two
fixed lists (four component ids and three header values),
with caller/param names mirroring real call sites.
Outside timing the bench pins the other halves: null, an
array and a bare string are not objects; null and a
number are not strings, with null named explicitly; a
non-array and a list carrying a non-string element are
not string arrays, the offending element named by index;
an empty list and an empty string pass. In this run the
rows measured ~3,205,734 ops/sec (~0.31 µs/op, four
checks), ~3,335,042 ops/sec (~0.30 µs/op, four checks)
and ~1,832,482 ops/sec (~0.55 µs/op, two lists) —
sub-microsecond per guard call, the expected shape for
typeof/Array checks with no hashing. A mutation check in
an isolated scratch copy confirms the self-checks pin
the rows: changing one pinned rejection message makes
the bench exit 1 with the parameter-guard self-check
error (scratch removed afterwards).

The `signRequest MAX_TAG_LENGTH (256-char tag)` and
`signRequest MAX_COVERED_COMPONENTS (64)` rows are new:
they price signing exactly at the two sign-side caps — a
256-character `tag` on the default coverage, and all 64
pad headers covered — one ed25519 `signRequest` with
`created` pinned per measured op, guard, signature-base
build and crypto together, self-checked on every pass
against the emitted `signature-input` shape. The
boundary sizes are hand-pinned literals and the exported
constants are pinned to the same literals outside
timing, where the one-past halves are also asserted: a
257-character tag and 65 covered components are refused
with the exact named messages before any crypto runs,
the input headers byte-identical after the refusals, and
both boundary signatures verify. In this run the rows
measured ~12,382 ops/sec (~80.77 µs/op) and ~2,602
ops/sec (~384.25 µs/op) — the covered-components row
pays for a 64-line signature base, so it is several
times the tag row, which differs from an ordinary
ed25519 sign only by the longer serialized parameter. A
mutation check confirms the self-checks pin the rows:
changing one pinned rejection message makes the bench
exit 1 with the sign-side cap self-check error (restored
afterwards).

The `signRequest MAX_KEY_ID_LENGTH (256-char keyId)` and
`signRequest MAX_NONCE_LENGTH (256-char nonce)` rows are new:
they complete the sign-side cap boundary set with the two
identifier caps — one ed25519 `signRequest` with a
256-character `keyId`, and one with a 256-character `nonce`,
`created` pinned per measured op, guard, signature-base
build and crypto together, self-checked on every pass
against the emitted `signature-input` shape. The boundary
sizes are hand-pinned literals and the exported constants
are pinned to the same literals outside timing, where the
one-past halves are also asserted: a 257-character keyId
and a 257-character nonce are refused with the exact named
messages before any crypto runs, the input headers
byte-identical after the refusals, and both boundary
signatures verify with the pinned keyId / nonce echoed.
In this run the rows measured 9,015 ops/sec (110.93
µs/op) and 11,341 ops/sec (88.18 µs/op) — the same
shape as the tag row, an ordinary ed25519 sign carrying a
longer serialized parameter, taken in this run. A mutation check confirms
the self-checks pin the rows: changing one pinned
rejection message makes the bench exit 1 with the
sign-side cap self-check error (restored afterwards).

The `verifyRequest DEFAULT_MAX_SIGNATURE_LENGTH (64KiB
signature)` and `createVerifiedFetchHandler
DEFAULT_MAX_BODY_BYTES (scaled 1KiB)` rows are new: they
price the two default-limit guards — one ed25519
`verifyRequest` over a `signature` header of exactly
65,536 bytes (the `sig1` member plus an unreferenced
`pad` dictionary member sized to reach the cap) under
the real `DEFAULT_MAX_SIGNATURE_LENGTH` default with no
explicit limit option, and one `createVerifiedFetchHandler`
delivery of a signed body of exactly 1,024 bytes under
an explicit scaled-down `maxBodyBytes` of 1,024 — the
`DEFAULT_MAX_BODY_BYTES` default of 1,048,576 bytes
applies the same boundary at full scale (pinned by
`test/defaultMaxBodyBytes.test.ts`), and the scaled
fixture keeps the bench from buffering a megabyte per
pass. Both rows self-check the accepted verdict on
every measured pass. The boundary sizes are hand-pinned
literals and both exported constants are pinned to the
same literals outside timing, where the one-past halves
are also asserted: a 65,537-byte signature header is
refused with `SIGNATURE_TOO_LARGE` and its pinned reason
before any parsing or crypto, and a 1,025-byte body is
answered 413 `BODY_TOO_LARGE` before verification with
the business handler never called. In this run the rows
measured 4,920 ops/sec (203.25 µs/op) and 3,681 ops/sec
(271.63 µs/op) — the signature row lands near the plain
ed25519 verify row, so the 64 KiB pre-parse gate and
dictionary scan add no visible steady-state cost beyond
the verification they guard, and the body row lands
near the other in-process fetch-handler rows, taken in
this run. A mutation check confirms the self-checks pin
the rows: changing one pinned rejection reason makes
the bench exit 1 with the default-cap self-check error
(restored afterwards).

Load note for this run: it was taken on a shared host, so the
absolute throughputs above vary from quieter runs of the same
bench, and rows measured at different moments in the run were
not all hit equally by contention. Treat the table as one real
run — most useful for same-run relative comparison — and re-run
the bench on a quiet machine for capacity numbers.

The `verifyRequestAsync (ed25519)` and `verifyResponseAsync
(ed25519, @status)` rows each pay one `setImmediate` resolver tick
per call on top of the sync verify cost, so they are not directly
comparable to the sync `ed25519` verify rows above.

The `verifyResponseAsync keyResolver (2 keyids)` row is the async
twin of the `verifyResponse keyResolver (2 keyids)` row: the same
two-keyid counting-resolver shape over `verifyResponseAsync` — the
key-rotation form a gateway runs on the response side when its keys
live behind an async store (KMS, Vault, JWKS fetch). One measured
op verifies one pinned ed25519 settlement response, alternating
keyids by pass parity through an async resolver that yields one
`setImmediate` tick per lookup, self-checking on every pass that
the result is ok and the returned `keyId` is the kid that fixture
was signed under; the counting resolver must be called exactly
once per measured op, and the total call count is pinned after
timing, so the row cannot be measuring a path that skips the
lookup or resolves twice. Outside timing the bench pins the
fail-closed half: a fixture signed under an unknown kid returns
exactly `KEY_RESOLUTION_FAILED` with the pinned reason, and a
throwing async resolver is contained to `VERIFICATION_ERROR` with
the fixed reason `key resolver threw an error` — the resolver's
own error text (a fake secret token in the bench) never reaches
the verdict. In this run it measured 5,562 ops/sec (179.78
µs/op), against 4,824 ops/sec for the same run's plain
`verifyResponseAsync` row and 5,955 ops/sec for the same run's
sync `verifyResponse keyResolver` row: it lands above its plain
async twin and about 7% under its sync twin, so the async
resolver adds no visible steady-state cost beyond the verification
it wraps — the gap either way is within this shared host's
run-to-run noise (see the load note above; the plain async row
itself moved from 1,757 ops/sec in the 2026-11-29 run to 4,824
here), and the per-pass self-check here is lighter than the plain
row's exact covered-components comparison. The bench performs zero
network I/O and makes no wall-clock assertions (every verify
instant is injected).

The `verifyAllLabelsAsync (2 labels)` and
`verifyAllResponseLabelsAsync (2 labels)` rows are the multi-label
twins of those async rows: the same dual-signed fixtures as the
`verifyAllLabelsOrThrow` and `verifyAllResponseLabels` rows, with
each label resolved through its own async resolver that yields one
`setImmediate` tick, so each call pays the sync multi-label verify
cost plus two awaits and two resolver ticks — the overhead a gateway
pays when merchant and gateway keys live behind separate async
stores. In this run the request row measured ~3,982 ops/sec
(251.13 µs/op) and the response row ~3,637 ops/sec (274.99 µs/op).
Against the same run's sync twins the response row lands about 16%
slower (4,326 ops/sec), which is the expected shape — two awaits
and two resolver ticks on top of the verify cost — while the
request row lands slightly faster than its sync twin (3,156
ops/sec), which is within this shared host's run-to-run noise (see
the load note above; the single-label async rows varied more than
3× between runs on this host). Outside timing both rows pin the
fail-closed halves of their sync twins: the one-byte-flipped body
fails both request labels with `BODY_DIGEST_MISMATCH`, and the
flipped gateway-signature byte fails exactly the gateway response
label with `SIGNATURE_MISMATCH` while the merchant label still
verifies; each resolver's call count is pinned to exactly one call
per measured op per label.

The `verifyRequestOrThrowAsync (ed25519)` and
`verifyAllLabelsOrThrowAsync (2 labels)` rows are the throwing twins
of those async rows: the same fixtures and the same
one-`setImmediate`-tick resolvers, with the throw replacing the
result union on the measured path. In this run the single-label row
measured ~1,711 ops/sec (584.49 µs/op) and the dual-label row
~3,324 ops/sec (300.87 µs/op). Against the same run's twins both
land in the same band — the dual-label row about 4% under its sync
throwing twin (3,447 ops/sec) and just above its non-throwing async
twin (3,124 ops/sec), and the single-label row above both its sync
twin (973.5 ops/sec) and its non-throwing async twin (1,235
ops/sec) — which is within this shared host's run-to-run noise (see
the load note above; the single-label async rows varied more than
3× between runs on this host), so the throwing wrappers add no
visible steady-state cost beyond the verification they wrap.
Outside timing both rows pin the fail-closed halves of their sync
twins: the one-byte-flipped signature throws `SIGNATURE_MISMATCH`
on the single-label row, and the one-byte-flipped body throws
`BODY_DIGEST_MISMATCH` for the first label (`sig1`) on the
dual-label row while the attached `verifyResults` array still
reports both labels failing with that code.

The `createVerifiedHandler` rows price the whole receive path a
webhook endpoint runs per delivery — body buffering, `fromNodeRequest`
adaptation, ed25519 verification, and the 200 branch into the business
handler — as one HTTP round trip per op over loopback, so they are not
directly comparable to the in-process verify rows above: in this run
the signed row measured ~1,441 ops/sec (693.79 µs/op) and the unsigned
row ~3,350 ops/sec (298.53 µs/op), about 2.3× the signed throughput,
which is the expected shape — the unsigned request is rejected with
401 before any cryptography, while the signed one pays a fresh TCP
connection plus the full verify. The signed request is signed once
outside timing and reused across passes (no `replayCache` is
configured, so every delivery verifies), and the handler-call count
is pinned to exactly one call per delivery on the signed row and zero
on the unsigned row.

The `createVerifiedHandlerAsync` and `createVerifiedFetchHandlerAsync`
rows are new: they measure the async twins of the two receive paths
above — the same loopback POST and the same in-process fetch handler,
except the key comes from a counting async resolver that yields one
`setImmediate` tick before returning it, the JWKS / Vault / KMS hop a
gateway pays per delivery. Measured 2026-11-30 the Node row came in
at 2,995 ops/sec (333.88 µs/op) against 2,237 ops/sec (446.95 µs/op)
for the same run's sync signed row, and the fetch row at 3,048
ops/sec (328.03 µs/op) against 2,955 ops/sec (338.46 µs/op) for its
sync twin — both async rows land at or slightly above their sync
twins in this run, within this shared host's run-to-run noise (the
same run's sync signed row itself measured 2,237 ops/sec against
2,021 ops/sec in the table), so neither row shows a systematic async
cost beyond the verification it wraps; the single `setImmediate`
tick is small next to the loopback round trip and the ed25519 verify.
Outside timing both rows pin the fail-closed
half their sync twins do not have: a throwing async resolver is
answered 401 `VERIFICATION_ERROR` with the exact error body and no
leak, the business handler never called — and the fetch row
additionally pins the tampered-signature 401 `SIGNATURE_MISMATCH`
with the resolver still called once for it, pinning that key
resolution precedes the crypto check.

The `createVerifiedHandler keyResolver (signed POST, loopback)` and
`createVerifiedHandlerAsync keyResolver (signed POST, loopback)`
rows are new: they measure the keyResolver twins of the two
loopback receive paths above — the same pinned signed POST over
the same loopback server, except the key comes from a counting
resolver over a fixed `keyid`→key map (the current gateway keyid
plus one retired keyid), so the rows price the `keyid` resolution a
gateway pays per delivery while rotating keys. The sync row's
resolver returns the key directly; the async row's yields one
`setImmediate` tick first, the JWKS / Vault / KMS hop. Measured
2026-12-08 the sync row came in at 2,400 ops/sec (416.69 µs/op)
against 2,144 ops/sec (466.32 µs/op) for the same run's plain
signed row, and the async row at 2,178 ops/sec (459.12 µs/op)
against 1,810 ops/sec (552.51 µs/op) for the same run's plain
async row — both rows land above their static-key twins in this
run, within this shared host's run-to-run noise (the same run's
plain signed row itself measured 2,144 ops/sec against 2,021
ops/sec in the table), so neither row shows a systematic cost for
resolving the key per delivery; the map lookup — and the single
`setImmediate` tick on the async row — is small next to the
loopback round trip and the ed25519 verify. Outside timing both
rows pin the fail-closed half: a delivery signed under an unknown
keyid is answered 401 `KEY_RESOLUTION_FAILED` with the exact
error body and never reaches the business handler, and the sync
row additionally pins that a delivery signed under the retired
keyid still verifies with that keyid returned, so the map resolves
by `keyid` rather than by position. The resolver call count is
pinned after timing on both rows (exactly one resolution per
delivery, including the unknown-keyid probe), so neither row can
be measuring a path that skips the lookup or resolves twice.

The `verifiedFetch multi-label` row is new: it measures the
client-side twin of the `verifyAllResponseLabels` row — one
`verifiedFetch` call per round trip over loopback, signing the fixed
settlement-instruction POST with the client ed25519 key and verifying
the dual-signed settlement response (merchant ed25519, gateway
hmac-sha256) in one call with `verify.verifyAllLabels`. In this run
it measured ~648.9 ops/sec (1541.12 µs/op), against ~766.9 ops/sec
(1303.87 µs/op) for the single-label row — about 1.2× the per-op
cost, which is the expected shape: the same sign → fetch → verify
round trip plus the second label's HMAC verification and the one-call
multi-label wrapper. Outside timing the row pins the same halves as
the single-label row (a probe round trip with both labels' identities
pinned, and a tampered-body delivery failing with
`BODY_DIGEST_MISMATCH`), so it cannot be measuring a path that skips
the second signature.

The `verifiedFetch responseBody "bytes"` row is new: it measures
the binary-body form of the single-label round trip — the same
signed POST over loopback and the same signed settlement response,
but with `responseBody: "bytes"`, so the body comes back as a raw
`Buffer` a caller can keep verbatim (a signed PDF receipt, a
protobuf payload) instead of the decoded string the default
`"text"` mode returns. The existing `verifiedFetch` rows never
timed this branch (they call with no `responseBody`, so the bytes
branch was never a measured cost). One measured op self-checks on
every pass that the body is a `Buffer` byte-identical to the
signed settlement bytes and that the verification identity is the
pinned one (label `sig1`, the pinned gateway keyid / `ed25519` /
nonce, the pinned `created`, covered `@status content-digest`).
Outside timing the row pins both halves of the contrast: the same
call with no `responseBody` returns the identical bytes as a
string, so the measured path is the bytes branch and not the
default, and a delivery whose body was flipped after signing
still throws `BODY_DIGEST_MISMATCH` under `responseBody:
"bytes"` — verification still runs on the bytes path, so the row
cannot be measuring a path that skips it. In this run it measured
354.2 ops/sec (2823.50 µs/op), against 322.5 ops/sec (3100.59
µs/op) for the same run's single-label text row — about 10%
faster in this run. No direction is claimed for the bytes branch:
it adds no verification work (the tamper check above still runs
on the bytes path), and the gap sits within the shared host's
run-to-run noise — the same run's single-label text row itself
measured 322.5 ops/sec against 948.3 ops/sec in the table, and
its multi-label row 329.0 against 723.0.

The `verifiedFetch responseBody "text"` row is new: it measures the explicit-text form of the single-label round trip — the same signed POST over loopback and the same signed settlement response, but with `responseBody: "text"` spelled out instead of omitted. The decode branch is the same one the single-label row times with the option omitted (the option defaults to `"text"`), so this row prices the exact call shape a settlement caller runs when it passes the option explicitly, not a new branch. One measured op self-checks on every pass that the body is the decoded string equal to the signed settlement body and that the verification identity is the pinned one (label `sig1`, the pinned gateway keyid / `ed25519` / nonce, the pinned `created`, covered `@status content-digest`). Outside timing the row pins both halves of the contrast: the same call with `responseBody: "bytes"` returns the identical bytes as a `Buffer`, so the measured path is the text branch and not the bytes one, and a delivery whose body was flipped after signing still throws `BODY_DIGEST_MISMATCH` under `responseBody: "text"` — verification still runs on the text path, so the row cannot be measuring a path that skips it. In this run it measured 663.1 ops/sec (1508.02 µs/op), against 698.7 ops/sec (1431.25 µs/op) for the same run's single-label text row — about 5% slower in this run. No direction is claimed for the explicit option: it adds no verification work (the tamper check above still runs on the text path), and the gap sits within the shared host's run-to-run noise — the same run's single-label text row itself measured 698.7 ops/sec against 948.3 ops/sec in the table, and its bytes row 831.8 against 354.2.

The `verifiedFetch redirect` row is new: it measures the fail-closed
default a settlement caller pays when the gateway answers with a
redirect — one measured op signs the same settlement-instruction POST
as the single-label row and fetches the loopback 302 under the default
`redirect: "error"` policy, re-pinning on every pass that the fetch
rejects with the `fetch failed` TypeError before the signed request
reaches the target (the target-hit count is snapshotted before timing
and asserted unchanged after, so the row cannot be measuring a path
that silently followed). Measured 2026-11-27 it came in at 1,592
ops/sec (628.16 µs/op), against 755.7 ops/sec (1323.27 µs/op) for the
same run's single-label round trip — about 2.1× the throughput, the
expected shape: the rejection still pays the request signing and one
loopback fetch of the 302, but never the response signing or
verification. Outside timing the row pins the same-origin follow
(verified, `finalUrl` naming the settlement endpoint), the
cross-origin follow refused before any verification runs (the fetch
did follow, so the second server was hit once — the documented honest
limit, pinned in the count), the same call with
`allowCrossOriginRedirect: true` verifying and reporting the
cross-origin `finalUrl`, and the `manual` 302 failing verification
with `MISSING_SIGNATURE_INPUT` while the target stays unfetched.

The `verifiedFetch timeout` row is new: it measures the fail-closed
cost a settlement caller pays when the gateway peer hangs — one
measured op signs the same settlement-instruction POST as the
single-label row and calls `verifiedFetch` against the loopback
settlement endpoint with a hanging `fetchImpl` (it waits on its
signal and rejects with the signal's reason, what a real fetch does
on abort, and never resolves on its own) under a small pinned
`timeoutMs` of 10ms, re-pinning on every pass that the call rejects
with exactly `verifiedFetch: request timed out after 10ms` (never a
`VerifyError` — a timeout is not a verification failure) and that
the abort reached the fetch through the merged signal. Measured
2026-12-02 it came in at 93.4 ops/sec (10708.69 µs/op), against
904.9 ops/sec (1105.14 µs/op) for the same run's single-label round
trip — about 9.7× the per-op cost — and against 2,067 ops/sec
(483.74 µs/op) for the same run's redirect rejection row — about
22× slower — the expected shape: each pass pays the request
signing plus the ~10ms deadline wait (10.71ms/op measured), so the
row prices the hung-peer bound, not CPU, while the redirect row's
rejection returns as soon as the 302 arrives. The 10ms deadline is
a bench-only pin, not the demo's 50ms tiny deadline (#1507): at
50ms the standard 3,200 passes would cost ~160s of wall clock for
a row whose number is the deadline floor, while 10ms keeps the row
bounded at ~32s and still sits well above Node's ~1ms timer
granularity. Outside timing the row pins the demo's two halves: a
generous 5000ms deadline lets the same signed settlement round trip
over the real loopback server verify normally, and the illegal
deadlines 0, -1 and 1.5 each throw their hand-pinned configuration
error before any fetch is attempted (the counting fetch is called
zero times). The bench makes no wall-clock assertions — only the
pinned message and the delivered abort — so a loaded host moves
the ops/sec figure toward the deadline floor without ever turning
the row red.

The `verifiedFetch maxBodyBytes` row is new: it measures the
fail-closed cost a settlement caller pays when the gateway answers
with an oversized body — one measured op runs the pair from the
demo's #1561 segment against the loopback settlement endpoint under
a pinned 64-byte cap, first an 86-byte oversized body (streaming
path, rejected with exactly `verifiedFetch: response body exceeds
maxBodyBytes (64 bytes); the body is rejected before verification,
not truncated`, with the stream's reader cancelled at the cap) and
then a 64-byte body exactly at the cap (verified and returned
verbatim, so a `>`/`>=` slip turns the row red). A counting fetch
wraps the real loopback fetch and spies on the stream's cancel, so
the row pins that the reader is cancelled at the cap and never
cancelled for a body that fits. Measured 2026-12-03 it came in at
332.3 ops/sec (3009.77 µs/op), against 797.0 ops/sec (1254.69
µs/op) for the same run's single-label round trip — about 2.4x the
per-op cost — and against 92.9 ops/sec (10766.73 µs/op) for the
same run's timeout row — about 3.6x faster — the expected shape:
each pass pays the request signing plus one rejected stream (whose
reader is cancelled after 64 bytes) and one full verify of the
at-cap body, while the timeout row's cost is dominated by its 10ms
deadline wait. Outside timing the row pins the demo's other two
halves: the `arrayBuffer` fallback path rejects the same oversized
body with the same pinned message (and returns the at-cap body
verbatim), and the illegal caps throw their hand-pinned
configuration error before any fetch is attempted (the counting
fetch is called zero times). The bench makes no wall-clock
assertions — only the pinned message, the cancel spy, and the
returned body — so a loaded host moves the ops/sec figure without
ever turning the row red.

The `verifiedFetch async keyResolver` row is new: it measures the
async twin of the single-label `verifiedFetch` row — the same loopback
settlement round trip (the client signs the fixed POST, the gateway
signs the fixed 200 settlement response), except the response key
comes from a counting async resolver (one `setImmediate` tick, the
JWKS / Vault / KMS hop a gateway client pays per settlement call)
through `verify.verifyAsync`, so each measured op pays the request
signing, the loopback fetch, and `verifyResponseAsync` (the dry run,
then the live verify). Measured 2026-11-30 it came in at 357.5
ops/sec (2797.33 µs/op), against 598.0 ops/sec (1672.14 µs/op) for
the same run's sync single-label row — about 1.7× the per-op cost,
the expected shape for the awaited lookup plus the dry-run pre-check
on top of the same sign → fetch → verify round trip — and still
faster than the same run's multi-label row (294.7 ops/sec), which
pays a second label's verification. Outside timing the row pins the
same halves as the single-label row (a probe round trip with the
label / keyid / alg / nonce / `created` identity pinned and the
resolver called exactly once, pinning that the dry run never calls
it, and a tampered-body delivery failing with
`BODY_DIGEST_MISMATCH` with the resolver called once for it, pinning
that key resolution precedes the crypto check), plus the fail-closed
half its sync twin does not have: a throwing async resolver is
contained to `VerifyError` `VERIFICATION_ERROR` with the reason
`key resolver threw an error` and no leak of the resolver's error
text, the resolver called exactly once. The timed loop additionally
pins the resolver call count to exactly one per measured op, so the
row cannot be measuring a path that skips the lookup.

The `ecdsa-p384-sha384` rows: the P-384 path uses the same fixture
caliber as P-256 (one fresh key pair per scenario, outside the timed
loops), and in this run it measured markedly more expensive than
P-256 — about 1,545.31 µs/op to sign versus about 93.71 µs/op, and about
1,322.81 µs/op to verify versus about 174.02 µs/op.

The `ecdsa-p521-sha512` rows: the P-521 path uses the same fixture
caliber as P-256 / P-384 (one fresh key pair per scenario, outside
the timed loops; signatures are the raw r‖s form, 132 bytes total),
and it is the most expensive EC tier in this run — about 2.1× the
per-op sign cost and about 1.8× the verify cost of P-384.

The `verifyAllLabels` row covers the multi-party scenario: the merchant signs
with ed25519 and the payment gateway appends its own hmac-sha256 signature
(`addSignature`) — both labels are verified independently on every call.

The `verifyRequest requiredComponents` row covers the coverage-policy
form a receiver runs before any cryptography: every measured call
verifies a pinned ed25519 fixture signed outside timing covering
exactly `@method`, `@path` and `content-digest` with those three
components required — the pre-cryptographic coverage check the
plain verify rows never pay, because they pass no requirement —
and re-pins that the result is ok. The rejecting and boundary
halves (one missing component's pinned `MISSING_REQUIRED_COMPONENT`
code and singular-form reason, two missing components' plural-form
reason, case-insensitive requirement matching, the opt-in default
and the malformed-entry configuration error) are asserted outside
timing, not in the numbers.

The `verifyRequest allowedAlgs` rows are new: they measure
`verifyRequest` with the opt-in `allowedAlgs` whitelist over one
RSA-PSS fixture signed outside timing with `created` pinned — the
hit row verifies under `allowedAlgs: ["rsa-pss-sha512"]` and the
miss row under `allowedAlgs: ["ed25519"]`, so the miss is rejected
with `ALG_NOT_ALLOWED` after header parsing and before any
cryptographic work. In this run the hit row measured ~15,602
ops/sec (64.10 µs/op), in the same band as this run's plain
`rsa-pss-sha512` verify row, while the miss row measured ~195,686
ops/sec (5.11 µs/op) — about 12.5× the hit throughput, which is the
expected shape: a whitelist miss never reaches the RSA
verification. Outside timing each row pins the opposite half (the
hit row pins the miss rejection and the opt-in default; the miss
row pins the hit acceptance), so neither row can be measuring an
empty path. The bench performs zero network I/O and makes no
wall-clock assertions (every verify instant is injected).

The `signResponse` / `verifyResponse` rows measure the
response-signing pair a gateway runs to sign and verify
settlement callbacks: one ed25519 fixture signed outside timing
with `created` pinned, covering `@status` plus `content-digest`
for a body-carrying 200 response. In this run the sign row
measured ~9,850 ops/sec (101.52 µs/op) and the verify row
~3,522 ops/sec (283.97 µs/op) — the verify row lands near this
run's loopback `fromNodeResponse` adapt+verify row, which is
the expected shape for a response verify that binds both the
status and the body digest, and both rows pin a 200 -> 500
status tamper as `SIGNATURE_MISMATCH` outside timing, so
neither row can be measuring an unsigned path. Zero network
here: these rows isolate the wrapper cost, while the loopback
rows cover HTTP adaptation.

The `verifyResponse requireContentDigest` row is new: it measures
`verifyResponse` with the opt-in `requireContentDigest` — the
digest-presence form a receiver runs on the response side to
refuse a settlement callback whose non-empty body carries no
`content-digest` header before any key resolution or crypto
runs, which the existing response verify rows never timed (they
pass no such requirement, so the pre-cryptographic presence
check was never a measured cost on the response path). One
measured op verifies one pinned ed25519 fixture (signed
outside timing over the same response fixture as the
`verifyResponse` row above, with `created` pinned at
1700000000; the signer mints a sha-512 `content-digest` over
the fixed settlement body and covers it) with
`requireContentDigest: true`, self-checking that the result is
ok and the covered components include `content-digest`.
Outside timing the bench also pins the rejecting half of the
contract: a digest-less response — signed over `@status` only,
the shape `test/verifyResponseRequireContentDigest.test.ts`
uses, because `signResponse` with its default coverage always
emits a digest when the body is covered and cannot mint a
digest-less body at all — under the option returns exactly
`MISSING_CONTENT_DIGEST` with the pinned reason (so the
measured path cannot be an empty one), and the same
digest-less response still verifies with the option unset —
the requirement is opt-in. In this run it measured ~4,365
ops/sec (~229.10 µs/op), in the same band as the same run's
plain `verifyResponse` row (3,677 ops/sec) — slightly faster
here, which is within the shared host's run-to-run noise (the
gate itself runs before any crypto and adds no verification
work; the per-pass self-check here is also lighter than the
plain row's exact covered-components comparison). The bench
performs zero network I/O and makes no wall-clock assertions
(every verify instant is injected).

The `verifyResponse requireNonce` row is new: it measures
`verifyResponse` with the opt-in `requireNonce` — the
nonce-presence form a receiver runs on the response side to
refuse a settlement callback whose signature carries no nonce
before it ever reaches the replay store, which the existing
response verify rows never timed (they pass no such
requirement, so the post-cryptographic presence check was
never a measured cost on the response path; the request side
has the twin row). One measured op verifies one pinned
ed25519 fixture (signed outside timing over the same response
fixture as the `verifyResponse` row above, with `created`
pinned at 1700000000 and a pinned `nonce`) with
`requireNonce: true`, self-checking that the result is ok and
the returned nonce is the pinned value. Outside timing the
bench also pins the rejecting half of the contract: a
nonce-less response under the option returns exactly
`MISSING_NONCE` with the pinned reason (so the measured path
cannot be an empty one), and the same nonce-less response
still verifies with the option unset — the requirement is
opt-in. In this run it measured 4,874 ops/sec (205.15
µs/op), in the same band as the same run's plain
`verifyResponse` row (3,463 ops/sec) and the same run's
`verifyResponse requireContentDigest` row (4,636 ops/sec) —
slightly faster than the plain row, which is within the
shared host's run-to-run noise (the gate itself is a
post-cryptographic string-presence check and adds no
verification work; the per-pass self-check here is also
lighter than the plain row's exact covered-components
comparison). The bench performs zero network I/O and makes
no wall-clock assertions (every verify instant is injected).

The `verifyResponse requireTag` row is new: it measures
`verifyResponse` with the opt-in `requireTag` — the
tag-presence form a receiver runs on the response side to
refuse a settlement callback whose signature carries no tag,
which the existing response verify rows never timed (they
pass no such requirement, so the post-cryptographic
presence check was never a measured cost on the response
path; the request side has the twin row). One measured op
verifies one pinned ed25519 fixture (signed outside timing
over the same response fixture as the `verifyResponse` row
above, with `created` pinned at 1700000000 and a pinned
`tag`) with `requireTag: true`, self-checking that the
result is ok and the returned tag is the pinned value.
Outside timing the bench also pins the rejecting half of
the contract: a tag-less response under the option returns
exactly `MISSING_TAG` with the pinned reason (so the
measured path cannot be an empty one), and the same
tag-less response still verifies with the option unset —
the requirement is opt-in. In this run it measured 5,947
ops/sec (168.16 µs/op), in the same band as the same run's
plain `verifyResponse` row (5,784 ops/sec) and the same
run's `verifyResponse requireNonce` row (6,106 ops/sec) —
slightly faster than the plain row, which is within the
shared host's run-to-run noise (the gate itself is a
post-cryptographic string-presence check and adds no
verification work; the per-pass self-check here is also
lighter than the plain row's exact covered-components
comparison). The bench performs zero network I/O and makes
no wall-clock assertions (every verify instant is injected).

The `verifyResponse (;tr trailer)` row is new: it measures
`verifyResponse` over a trailer-bound settlement response —
the chunked-trailer form a gateway runs on the response side
when the settlement id arrives as a trailer rather than a
header, which the existing response verify rows never timed
(they cover no `;tr` component, so the trailer lookup and
signature-base construction were never a measured cost on the
single-label response path; the request side has the twin row,
and the response side has only the dual-label trailer rows,
which price two labels at once). One measured op verifies one
pinned ed25519 fixture (signed outside timing over the same
response fixture as the `verifyResponse` row above, with
`created` pinned at 1700000000, covering `@status` /
`content-digest` / `x-settlement-id;tr` with the trailer value
pinned at `settle-1600-1`), self-checking that the result is
ok and the returned identity (alg, keyid, `created`, exact
covered components) is the pinned one. Outside timing the
bench also pins the rejecting halves of the contract: a forged
trailer value returns exactly `SIGNATURE_MISMATCH`, and a
signature received without its trailers fails closed with
`SIGNATURE_BASE_BUILD_FAILED` (so the measured path cannot be
an empty one). In this run it measured 4,282 ops/sec (233.56
µs/op), in the same band as the same run's plain
`verifyResponse` row (4,782 ops/sec) and the same run's
`verifyResponse requireTag` row (5,192 ops/sec) — about 10%
slower than the plain row in this run, within the shared
host's run-to-run noise; the trailer lookup and one more
covered component are the only added work, and no direction
is claimed for the trailer path. The bench performs zero
network I/O and makes no wall-clock assertions (every verify
instant is injected).

The `verifyResponse requireCreated` row is new: it measures
`verifyResponse` with the opt-in `requireCreated` — the
created-presence form a receiver runs on the response side to
refuse a settlement callback whose signature carries no
`created` timestamp, which the existing response verify rows
never timed (they pass no such requirement, so the
post-cryptographic presence check was never a measured cost on
the response path; the request side has the twin row). One
measured op verifies one pinned ed25519 fixture (signed outside
timing over the same response fixture as the `verifyResponse`
row above, with `created` pinned at 1700000000) with
`requireCreated: true`, self-checking that the result is ok and
the returned `created` is the pinned value. Outside timing the
bench also pins the rejecting half of the contract: a
created-less response under the option returns exactly
`MISSING_CREATED` with the pinned reason (so the measured path
cannot be an empty one), and the same created-less response
still verifies with the option unset — the requirement is
opt-in. The created-less fixture is hand-built with the public
signature-base primitives, because `signResponse` always mints
`created`. In this run it measured 5,635 ops/sec (177.46
µs/op), in the same band as the same run's plain
`verifyResponse` row (5,303 ops/sec) and the same run's
`verifyResponse requireTag` row (4,830 ops/sec) — slightly
faster than the plain row, which is within the shared host's
run-to-run noise (the gate itself is a post-cryptographic
presence check and adds no verification work; the per-pass
self-check here is also lighter than the plain row's exact
covered-components comparison). The bench performs zero network
I/O and makes no wall-clock assertions (every verify instant is
injected).

The `verifyResponse requireExpires` row is new: it measures
`verifyResponse` with the opt-in `requireExpires` — the
expiry-presence form a receiver runs on the response side to
refuse a settlement callback whose signature carries no bounded
lifetime, which the existing response verify rows never timed
(they pass no such requirement, so the post-cryptographic
presence check was never a measured cost on the response path;
the request side has the twin row). One measured op verifies
one pinned ed25519 fixture (signed outside timing over the same
response fixture as the `verifyResponse` row above, with
`created` pinned at 1700000000 and `expires` pinned at
1700000600, a 600-second lifetime, verified at the injected
`created + 60`) with `requireExpires: true`, self-checking that
the result is ok and the returned `expires` is the pinned
value. Outside timing the bench also pins the rejecting half of
the contract: an expires-less response under the option returns
exactly `MISSING_EXPIRES` with the pinned reason (so the
measured path cannot be an empty one), and the same
expires-less response still verifies with the option unset —
the requirement is opt-in. Unlike `created`, `expires` is never
auto-minted, so the expires-less fixture is an ordinary
`signResponse` call with `expires` omitted. In this run it
measured 5,025 ops/sec (199.01 µs/op), in the same band as the
same run's plain `verifyResponse` row (5,993 ops/sec) and the
same run's `verifyResponse requireCreated` row (5,427 ops/sec)
— about 16% slower than the plain row in this run, within the
shared host's run-to-run noise (the gate itself is a
post-cryptographic presence check and adds no verification work;
no direction is claimed for the expires gate). The bench
performs zero network I/O and makes no wall-clock assertions
(every verify instant is injected).

The `verifyResponse requireStatus` row is new: it measures
`verifyResponse` with the opt-in `requireStatus` — the
status-presence form a receiver runs on the response side to
refuse a settlement callback whose signature never bound the
status code, which the existing response verify rows never timed
(they pass no such requirement, so the pre-cryptographic
presence check was never a measured cost on the response path;
there is no request-side twin, since `@status` is a
response-only component). One measured op verifies one pinned
ed25519 fixture (signed outside timing over the same response
fixture as the `verifyResponse` row above, with `created`
pinned, verified at the injected instant) with
`requireStatus: true`, self-checking that the result is ok and
`@status` is covered. Outside timing the bench also pins the
rejecting half of the contract: a status-less response under the
option returns exactly `MISSING_STATUS` with the pinned reason
(so the measured path cannot be an empty one), and the same
status-less response still verifies with the option unset —
the requirement is opt-in. The status-less fixture is signed
over `content-digest` only, because `signResponse` with its
default coverage always binds `@status` and cannot mint a
status-less signature at all. In this run it measured 4,481
ops/sec (223.15 µs/op), about 14% slower than the same run's
plain `verifyResponse` row (5,227 ops/sec), within the shared
host's run-to-run noise (the gate itself is a pre-cryptographic
presence check and adds no verification work; no direction is
claimed for the status gate). The companion
`verifyResponse requireStatus (reject)` row prices the
rejection apart: the same status-less fixture under the same
option, 126,069 ops/sec (7.93 µs/op) — about 28x the accepting
row, the expected shape, since the policy check fires before
the signature base is rebuilt and before any crypto work runs.
The bench performs zero network I/O and makes no wall-clock
assertions (every verify instant is injected).

The `verifyResponse candidateKeys (2 keys)` row is new: it measures
`verifyResponse` with the opt-in `candidateKeys` — the key-rotation
form a receiver runs on the response side while a signer rolls keys
during a rotation window, which the existing response verify rows
never timed (they pass a single fixed `key` or resolve once through
a `keyResolver`, so the ordered candidate walk was never a measured
cost on the response path; the request side has the twin row). One
measured op verifies one pinned ed25519 fixture (signed outside
timing over the same 200 settlement response as the `verifyResponse`
row above, with `created` pinned at 1700000000 under the new key)
with `candidateKeys: [old, new]`, self-checking that the result is
ok and the returned `keyId` is the pinned kid. Outside timing the
bench also pins the walk: the same fixture against `[old]` alone
returns exactly `SIGNATURE_MISMATCH`, so the measured acceptance
can only come from the second candidate — and the old-key fixture
still verifies against the same `[old, new]` list, pinning that the
window accepts the outgoing key; a fixture signed under a retired
key returns `SIGNATURE_MISMATCH`, the old-key fixture against a list
the old key was removed from is rejected the same way, an empty
`candidateKeys` list throws the pinned configuration error, and
`candidateKeys` together with `key` throws the pinned
mutual-exclusion configuration error. In this run it measured
3,116 ops/sec (320.97 µs/op), against 5,953 ops/sec for the same
run's plain `verifyResponse` row — about 1.9x slower, the expected
shape: one measured op pays one failed cryptographic attempt against
the stale entry before the second candidate passes — and in the same
band as the same run's request-side twin, the `verifyRequest
candidateKeys (2 keys)` row (2,903 ops/sec). The bench performs
zero network I/O and makes no wall-clock assertions (every verify
instant is injected).

The `verifyResponse keyResolver (2 keyids)` row is new: it measures
`verifyResponse` through a counting `keyResolver` — the
key-rotation form a gateway runs on the response side when the
signing key for a settlement callback rotates, which the
existing response verify rows never timed (they pass a single
fixed `key`, so the per-call lookup was never a measured cost
on the response path; the request side has the twin row).
One measured op verifies one pinned ed25519 fixture (signed
outside timing over the same response fixture as the plain
`verifyResponse` row, with `created` pinned at 1700000000),
alternating keyids by pass parity and self-checking on every
pass that the result is ok and the returned `keyId` is the kid
that fixture was signed under; the counting resolver must be
called exactly once per measured op, and the total call count
is pinned after timing, so the row cannot be measuring a path
that skips the lookup or resolves twice. Outside timing the
bench pins the fail-closed half: a fixture signed under an
unknown kid returns exactly `KEY_RESOLUTION_FAILED` with the
pinned reason, and a throwing resolver is contained to
`VERIFICATION_ERROR` with the fixed reason `key resolver threw
an error` — the resolver's own error text (a fake secret token
in the bench) never reaches the verdict. That half required a
one-line fix to land: the sync path in `src/verify.ts` copied
the resolver's error message into `reason` (`key resolver
threw: <message>`), while the async twin already used the fixed
string and the docs already promised the same containment for
both paths, so the sync path now uses the fixed reason too; two
new tests (`test/keyResolver.test.ts`,
`test/responseKeyResolver.test.ts`) pin the no-leak verdict on
both sides. In this run it measured 4,592 ops/sec (217.76
µs/op), against 5,001 ops/sec for the same run's plain
`verifyResponse` row — about 8% slower, the price of one
counting-resolver call per measured op: the resolver is a plain
Map lookup, and the per-pass self-check here is lighter than the
plain row's exact covered-components comparison, so the gap is
the lookup itself, not the check. The bench performs zero network I/O
and makes no wall-clock assertions (every verify instant is
injected).

The `addResponseSignature + verifyResponse (2 labels)` row covers
the response-side multi-party scenario: the merchant signs the
settlement response with `signResponse` (ed25519) and the payment
gateway appends its own hmac-sha256 signature with
`addResponseSignature` — both labels are then verified per label
with `verifyResponse` on every call, with no loopback adapter, so
the row isolates the in-process dual-label response cost the
loopback `fromNodeResponse + verifyAllLabels` row does not. In
this run it measured ~5,306 ops/sec (188.47 µs/op), close to the
request-side `verifyAllLabels (2 labels)` row, which is the
expected shape: the ed25519 merchant verification dominates and
the hmac gateway verification is cheap. Outside timing the row
pins a flipped gateway-signature byte to fail exactly the gateway
label with `SIGNATURE_MISMATCH` while the merchant label still
verifies, so the row cannot be measuring a path that ignores the
second signature.

The `verifyAllResponseLabels (2 labels)` row covers the same
dual-label response scenario through the single-call entry point:
the merchant signs the settlement response with `signResponse`
(ed25519) and the payment gateway appends its own hmac-sha256
signature with `addResponseSignature` — both labels are then
verified in one `verifyAllResponseLabels` call on every measured
pass, with no loopback adapter. In this run it measured ~5,063
ops/sec (197.51 µs/op), slightly faster than the two-call
`addResponseSignature + verifyResponse` row in the same run
(~4,872 ops/sec), which is the expected shape: the single call
parses the `signature-input` header once and verifies both labels
against it, where the two-call row pays a full `verifyResponse`
(including its own header parse) per label. Outside timing the row
pins the same flipped gateway-signature byte to fail exactly the
gateway label with `SIGNATURE_MISMATCH` while the merchant label
still verifies, so the row cannot be measuring a path that ignores
the second signature.

The `verifyAllLabelsOrThrow (2 labels)` row is the throwing twin
of the request-side `verifyAllLabels (2 labels)` row above: the
same dual-signed request (merchant `sig1` ed25519 with a pinned
nonce, gateway hmac-sha256, `created` pinned) verified in one
`verifyAllLabelsOrThrow` call on every measured pass, with the
returned `VerifyResult[]` self-checked (both labels ok, in wire
order, each with its pinned label / keyid / alg and the merchant
nonce). In this run it measured ~4,774 ops/sec (209.47 µs/op),
slightly slower than the non-throwing row in the same run
(~5,144 ops/sec), which is the expected shape: the throwing
wrapper runs the same two verifications and only adds the
per-result loop that returns the array or throws the first
failure. Outside timing the row pins the tampered-body half: the
same request with one body byte changed (amount 100 -> 101)
throws the first failing label's `VerifyError`
(`BODY_DIGEST_MISMATCH` for `sig1`), and the non-throwing
`verifyAllLabels` contrast on the same tampered request reports
both labels failing with that code, so the row cannot be
measuring a path that skips verification.

The `verifyResponse allowedAlgs` rows measure the same whitelist
gate on the response side, over the same ed25519 response
fixture: the hit row verifies under `allowedAlgs: ["ed25519"]`
and the miss row under `allowedAlgs: ["hmac-sha256"]`, so the
miss is rejected with `ALG_NOT_ALLOWED` after header parsing
and before any cryptographic work. In this run the hit row
measured ~3,953 ops/sec (252.98 µs/op) and the miss row
~107,566 ops/sec (9.30 µs/op) — about 27.2× the hit
throughput, which is the expected shape: a whitelist miss
never reaches the ed25519 verification. Outside timing each
row pins the opposite half and the no-whitelist default
verifying, so neither row can be measuring a path that
ignores the whitelist.

The `verifyAllLabels expectedTags` row covers the per-label tag-pinning
form a multi-party receiver runs when each signer must bind its
signature to its own application protocol: every measured call
verifies two dual-label fixtures signed outside timing with `created`
pinned — the fully pinned dual (both labels ok, each tag echoed at
its pinned value) and the differently-tagged-gateway dual (merchant
still ok while the gateway label is exactly `TAG_MISMATCH` with the
pinned reason, proving the failure is the tag value rather than a
signature error). The fallback halves (an unmapped label falling
back to the global `expectedTag`, matching and mismatching) and the
opt-in default are asserted outside timing, not in the numbers.

The `verifyAllLabels maxSignatureAgeSecByLabel` row covers the per-label
freshness-window form a multi-party receiver runs when each signer must
bound its own signature differently: every measured call verifies one
dual-label fixture signed outside timing with `created` pinned 120s
before the injected `now` — the merchant label (60s window) is exactly
`SIGNATURE_TOO_OLD` with the pinned reason while the gateway label
(3600s window) still verifies, proving one label's staleness never
blocks the other label's verdict. The fallback halves (an unmapped
label falling back to the global `maxSignatureAgeSec`, matching and
mismatching) and the opt-in default are asserted outside timing, not
in the numbers.

The `verifyAllLabels requireNonceByLabel maxSignatureAgeSecByLabel` row
covers the combined per-label form a multi-party receiver runs when one
signer must both carry a nonce and stay fresh: every measured call
verifies four dual-label fixtures signed outside timing with `created`
pinned — the fresh nonce-carrying dual (both labels ok, merchant nonce
returned); the fresh nonce-less-merchant dual (merchant exactly
`MISSING_NONCE` with the pinned reason while the gateway still
verifies); the old nonce-carrying dual (merchant exactly
`SIGNATURE_TOO_OLD` with the pinned reason while the gateway still
verifies); and the old nonce-less-merchant dual (merchant exactly
`SIGNATURE_TOO_OLD`, pinning that the age check precedes the
nonce-presence check). The opt-in default (the old nonce-less dual
verifying with no option passed) and the explicit `merchant: false`
map entry are asserted outside timing, not in the numbers.

The `verifyAllLabels candidateKeysByLabel requireTagByLabel` row covers
the combined per-label form a multi-party receiver runs when the
merchant rotates keys while each signature must carry a tag, except a
tag-less legacy gateway that keeps verifying through its explicit
opt-out: every measured call verifies four dual-label fixtures signed
outside timing with `created` pinned — the new-key tagged dual (both
labels ok, merchant tag returned, merchant key found at the second
candidate); the old-key tagged dual (both labels ok inside the rotation
window); the new-key tag-less-merchant dual (merchant exactly
`MISSING_TAG` with the pinned reason while the gateway still verifies);
and the retired-key tagged dual (merchant exactly `SIGNATURE_MISMATCH`
while the gateway still verifies, proving a tag cannot rescue a key the
rotation list no longer contains). The opt-in default (the tag-less dual
verifying with no tag option passed), the explicit `merchant: false`
map entry, and the global flag rejecting the tag-less gateway when the
opt-out is dropped are asserted outside timing, not in the numbers.

The `verifyAllLabels clockSkewToleranceSecByLabel` row covers the per-label
clock-skew form a multi-party receiver runs when each signer clock may
run ahead by a different amount: every measured call verifies one
dual-label fixture signed outside timing with `created` pinned 120s
ahead of the injected `now` — the merchant label (5s tolerance) is exactly
`CREATED_IN_FUTURE` with the pinned reason while the gateway label
(300s tolerance) still verifies, proving one label's clock discipline never
blocks the other label's verdict. The fallback halves (an unmapped
label falling back to the global `clockSkewToleranceSec`, merchant-only
map under a wide global and gateway-only map under a narrow global) and
the no-option default (both labels fail, since the 60s default is narrower
than the 120s skew) are asserted outside timing, not in the numbers.

The `verifyAllLabels expiredToleranceSecByLabel` row covers the per-label
expiry-grace form a multi-party receiver runs when each signer must
tolerate a different grace window past `expires`: every measured call
verifies one dual-label fixture signed outside timing with `created`
pinned 3600s before the injected `now` and `expires` pinned 60s before
it — the merchant label (0s tolerance) is exactly `EXPIRED` with the
pinned reason while the gateway label (120s tolerance) still verifies,
proving one label's expiry never blocks the other label's verdict. The
boundary half (both labels at exactly 60s tolerance pass, since the
expiry check is strict-greater), the fallback halves (an unmapped label
falling back to the global `expiredToleranceSec`, merchant-only map
under a wide global and gateway-only map under a narrow global) and the
no-option default (both labels fail, since the 0s default covers neither
60s-expired label) are asserted outside timing, not in the numbers.

The `verifyAllLabels requiredComponentsByLabel` row covers the per-label
component-coverage form a multi-party receiver runs when each signer must
bind a different part of the request: every measured call verifies one
dual-label fixture signed outside timing with `created` pinned — the
merchant label (must cover `content-digest`, covering only `@method`
and `@path`) is exactly `MISSING_REQUIRED_COMPONENT` with the pinned
reason while the gateway label (must cover `@query`, covering
`@method`, `@path` and `@query`) still verifies, proving one label's
missing coverage never blocks the other label's verdict. The reverse
split, the replace-not-union half (a mapped list replaces the global
list, including a mapped `[]` disabling the check for that label while
the unmapped label still falls back to the global list), the
gateway-only-map fallback in the other direction, and the no-option
default (both labels verify, since the check is opt-in) are asserted
outside timing, not in the numbers.

The `verifyAllLabels algFallbackByLabel` row covers the per-label
algorithm-inference form a multi-party receiver runs when each foreign
signer omits the optional `alg` parameter and only one of them may be
inferred: every measured call verifies one dual-label fixture signed
outside timing with `created` pinned — the merchant label (P-256 key,
mapped `"infer"`) verifies with the inferred `ecdsa-p256-sha256`
algorithm while the gateway label (HMAC secret, mapped `false`) is
exactly `VERIFICATION_ERROR`, proving one label's strict rejection
never blocks the other label's verdict. The reversed split (P-256
merchant strict is exactly `SIGNATURE_MISMATCH` while the gateway
infers `hmac-sha256`), the mapped-`false`-overrides-global half, the
unmapped-label global-fallback halves in both directions, and the
no-option default (both labels fail) are asserted outside timing,
not in the numbers.

The `verifyAllLabels replayCacheByLabel` row covers the per-label
replay-defense form a multi-party receiver runs when each signer mints
nonces in its own namespace: every measured op verifies one dual-label
fixture signed outside timing with `created` pinned and the same bare
nonce in both labels twice against fresh per-label caches — the first
call records the nonce in each store (both labels ok), the second call
is replay-rejected in both stores with exactly `NONCE_REPLAY` — proving
the second presentation still pays full verification per label plus the
cache lookup, not a shortcut. The shared-store contrast (the same dual
under one global cache passes the merchant label and replay-rejects the
gateway label on its very first call), the unmapped-label
global-fallback half, and the no-cache default (both labels verify
twice) are asserted outside timing, not in the numbers.

The `verifyAllLabels JwksKeyStore replayCacheByLabel` row covers the combined per-label form a gateway receiver runs when each signer's keys rotate on its own JWKS endpoint and each signer mints nonces in its own namespace: every measured op verifies one dual-label fixture signed outside timing with `created` pinned, the same bare nonce in both labels, and each party's public key in its own offline-restored `JwksKeyStore` twice against fresh per-label caches — the first call records the nonce in each store (both labels ok, each returned `keyId` equal to its pinned value, each cache holding exactly one entry), the second call is replay-rejected in both stores with exactly `NONCE_REPLAY` and neither cache growing — proving the second presentation still pays full verification per label plus the per-label store lookup and the cache lookup, not a shortcut. The replay-isolation half (a second dual whose merchant signature reuses the recorded nonce while the gateway signature carries a fresh nonce replay-rejects only the merchant label), the rotated-key half (a merchant store holding only the rotated kid fails only the merchant label exactly `KEY_RESOLUTION_FAILED` while the gateway still verifies), and the cross-kid isolation half (neither store resolves the other party's kid) are asserted outside timing, not in the numbers.

The `verifyAllLabels expectedKeyIds requireNonceByLabel` row covers
the combined per-label form a multi-party receiver runs when the
merchant must both pin its key and carry a nonce while the gateway
only pins its key: every measured op verifies three dual-label
fixtures signed outside timing with `created` pinned — the pinned
nonce-carrying dual (both labels ok, merchant nonce returned, each
keyid echoed at its pinned value); the pinned nonce-less-merchant
dual (merchant exactly `MISSING_NONCE` with the pinned reason while
the gateway still verifies, proving the pin does not rescue a
nonce-less signature); and the wrong-keyid nonce-carrying dual
(merchant exactly `KEYID_MISMATCH` with the pinned reason while the
gateway still verifies, proving the nonce requirement does not mask
a key-confusion failure). The unmapped-label fallback to the global
`expectedKeyId` with no nonce requirement, the wrong-global-pin
fallback half, the same nonce-less dual's acceptance with no option
passed, and an explicit `merchant: false` map entry letting it
through are asserted outside timing, not in the numbers.

The `JwksKeyStore.requireHttps` row covers the endpoint-rule form a
gateway runs when it hardens its JWKS endpoint against plaintext
downgrade: every measured call resolves the pinned kid against an
https-endpoint store built with `requireHttps: true` and restored
offline, so the row measures the same per-request resolve cost as
the plain `resolve` row — the rule itself is construction-time only
and `resolve` never consults it. The http-endpoint rejection (pinned
error, zero fetches) and the https-endpoint construction (zero
fetches) are asserted outside timing, not in the numbers. Both rows
are sub-microsecond Map lookups; any gap between them is measurement
noise at this scale, not a construction artefact.

The `resolve` rows cover the keyid→key hot path: the `JwksKeyStore` is
restored offline from a snapshot (the bench performs zero network I/O), a
hit is a plain Map lookup, a `memoizeKeyResolver` hit is served from its
TTL cache, and a miss uses an unknown keyid, which is never cached and so
penetrates to the store on every call. In this run the raw
store hit landed at ~0.25 µs/op, the memoized hit at ~0.26 µs/op
and the miss at ~0.23 µs/op — all three are plain Map/cache
operations whose relative ordering is contention noise on this
offline fixture: memoizing pays off when the underlying
resolver is slow or remote, which this offline fixture
deliberately is not.

The `JwksKeyStore.resolve (maxStaleSec cutoff)` row is new: it measures the refusal steady state a gateway pays when its JWKS refresh has stopped happening — the backstop cost of the opt-in cutoff, isolated from the plain `resolve` row above, which prices a hit against a fresh snapshot, and from the `JwksKeyStore.stats` row, which prices the counter read rather than the refusal. One measured op is one `resolve()` of the pinned ed25519 kid against a three-shape store (ed25519 / P-256 / RSA) restored offline with `maxStaleSec: 300` and an injected clock one second past the bound, re-pinning on every pass that it returns `undefined`; the `staleResolutions` counter is asserted once after timing (it must step by exactly warmup + timed iterations), so no `stats()` read pollutes the measured path. Outside timing the bench pins the in-window resolution (60 seconds into the window, all three kids), the exact-boundary resolution (exactly at the 300-second bound still resolves), the past-cutoff refusal counting exactly one `staleResolutions` per call, the refresh recovery (a `refresh()` past the cutoff re-fetches from the stub serving the same document and resolution recovers), and the restored-old-snapshot refusal (a snapshot exported before that refresh, restored into a fresh store, is refused once the clock is past the bound, while a restore at the fetch instant resolves). Measured five times on 2026-11-27 it came in at 4,948,707 ops/sec (0.20 µs/op), 5,192,764 ops/sec (0.19 µs/op), 3,862,828 ops/sec (0.26 µs/op), 5,580,814 ops/sec (0.18 µs/op) and 7,360,861 ops/sec (0.14 µs/op); the plain hit row in the same runs measured 8,118,333, 5,151,072, 8,185,785, 1,567,441 and 4,983,952 ops/sec — the refusal stays sub-microsecond in every run and the spread tracks the hit row's own run-to-run spread, i.e. host-load noise at this scale. An earlier 2026-11-27 measurement of 901,070 ops/sec under heavy host load did not reproduce and is superseded by these five runs. The table row carries the latest (fifth) measurement. The bench performs zero network I/O and makes no wall-clock assertions.

The `export` row is new: it measures
`JwksKeyStore.exportSnapshot` — the snapshot export a gateway
runs to persist its key store before a restart, so a cold start
can restore the last fetched keys instead of being unable to
verify until its first successful refresh — isolated from the
`resolve` rows above, which read the store, and from the
snapshot-persistence CLI demo segment, which walks the same
path once for readability. One measured op is one export of a
fixed three-key store (ed25519, P-256 and RSA — the historical
fixture predates P-384/P-521 JWKS support; the store now imports
all six shapes), generated once outside timing and restored
offline under hand-pinned kids at a pinned `fetchedAtSec` of
1700000000 — the bench performs zero network I/O). Every
measured pass re-pins the whole exported envelope against
hand-written expectations: version 1, the pinned fetch time,
exactly the three pinned kids in restore order, the per-shape
`kty` dispatch (OKP / EC / RSA, the EC entry naming P-256),
and public-only JWK material — no entry may carry a private
`"d"` member. Outside timing the bench also asserts that a
never-refreshed store's export is refused with the pinned
full message (there is no meaningful `fetchedAtSec` for keys
that were never fetched). In this run it measured ~17,200
ops/sec (~58.14 µs/op for the three-key pass, roughly
19.4 µs per key) — about 188× the same run's raw resolve hit
(~0.31 µs/op), which is the expected shape: a resolve is a
Map lookup, while an export re-derives every key's JWK
through node:crypto and assembles a fresh detached envelope
on every call. The bench makes no wall-clock assertions.

The `build` row is new: it measures
`buildJwksDocument` — the document build a signer runs on every key
rotation to publish its public keys at `/.well-known/jwks.json`,
isolated from the `export` row above, which serializes a store the
verifier already imported, and from the JWKS-publishing CLI demo
segment, which walks the same build once for readability. One
measured op is one build of a fixed three-key document (ed25519,
P-256 and RSA), generated once outside timing and published under
hand-pinned kids. Every measured pass re-pins the whole built
document against hand-written expectations: exactly the three
pinned kids in entry order, the per-shape `kty` dispatch (OKP / EC
/ RSA, the EC entry naming P-256), and public-only JWK material —
no entry may carry a private `"d"` member. Outside timing the
bench also pins the consuming half: the assembled document is
restored offline into a `JwksKeyStore` and all three kids resolve,
so the row cannot be measuring a document no verifier can use,
and a duplicate-kid entry list is refused with the pinned full
message. In this run it measured ~13,651 ops/sec (~73.25 µs/op
for the three-key pass, roughly 24.4 µs per key) — about 2.3× the
same run's three-key export (~31.80 µs/op), which is the expected
shape: both rows re-derive every key's JWK through node:crypto,
and the build additionally validates each entry (kid non-empty and
unique, public-key-only) before assembling the document. The bench
makes no wall-clock assertions.

The `restore` row is new: it measures
`JwksKeyStore.restoreSnapshot` — the snapshot restore a
gateway runs at cold start to rebuild its key store from the
persisted envelope in an existing store object, isolated
from the `export` row above, which serializes the store,
from the static `JwksKeyStore.restore` construction behind
the `resolve` rows, which was never itself a measured op,
and from the snapshot-persistence CLI demo segment, which
walks the same restore once for readability. One measured
op is one restore of a pinned three-key envelope (ed25519, P-256
and RSA — the historical fixture predates P-384/P-521 JWKS
support; the store now imports all six shapes), generated once
outside timing and exported outside timing from a source
store refreshed once through a counting fake fetch at a
pinned `fetchedAtSec` of 1700000000 under a 120-second TTL)
into a target store primed through its own counting fake
fetch with a different single key at the instant exactly
one TTL after the source fetch. Every measured pass
re-pins the restore contract: the pinned kid resolves
afterwards, `stats()` is identical before and after the
restore (the target's primed counters — one refresh, one
hit, one miss — keep running across it, because counters
are not part of a snapshot and restoring resets none of
them), the freshness timestamp is the envelope's original
fetch time, and `isStale()` counts from that time, so at
the target clock's boundary instant the just-restored
store is already stale — restoring never renews freshness.
Outside timing the bench also pins the exhaustive half
(all three kids resolve, the target's primed kid no longer
does, and the restored store re-exports the identical
envelope) and that corrupt envelopes fail closed: an
unsupported version and an empty kid each throw the pinned
full message and leave the store's keys, freshness and
counters exactly as they were. In this run it measured
~2,065 ops/sec (~484.20 µs/op for the three-key
restore-plus-recheck pass) — about 2x the same run's
three-key export (~235.30 µs/op), which is the expected
shape: a restore strictly validates the untrusted envelope
and re-imports every key through node:crypto, while an
export only re-derives JWKs from keys already imported,
and both dwarf a resolve hit (~0.32 µs/op), which is a
plain Map lookup. The bench performs zero network I/O
(both stores fetch only through counting fake fetches,
and a restore performs no fetch at all) and makes no
wall-clock assertions.

The `clear` row is new: it measures `JwksKeyStore.clear` +
`keyIds` — the key-retirement path a gateway runs when a key is
distrusted or rotated out, isolated from the `resolve` rows above,
which only read the store, and from the `export` / `restore` rows,
which serialize it. One measured op lists the three cached kids,
clears the store, and lists again, over a store holding a fixed
three-key set (ed25519, P-256 and RSA) fetched from a real loopback
`http` server — the bench primes one store per op from a pool of
3,200, since `clear()` is destructive and a reused store would time
an empty path. Every measured pass self-checks the flip: the
pre-clear list is exactly the three pinned kids in document order
at size 3, the post-clear list is empty at size 0. Outside timing
the bench also pins the full contract on a probe store: refresh
resolves all three kids with exactly one `stats().refreshes`,
`clear()` drops the snapshot and the freshness timestamp (`size` 0,
`keyIds()` empty, `lastRefreshedAt` null, `isStale()` true,
`resolve` undefined for every kid, all four counters zero), and a
`refresh()` afterwards re-fetches the same kids from the same
endpoint. In this run it measured ~651,814 ops/sec (~1.53 µs/op
for the list-clear-list pass) — about 4.8x the same run's
`ReplayCache.release` row (~0.32 µs/op), which is the expected
shape: a release touches one nonce in a small Map, while this pass
builds two fresh kid arrays and drops a three-entry Map plus four
counters, and about 35x cheaper than the same run's three-key
export (~53.09 µs/op), which re-derives every key's JWK through
node:crypto while retirement moves no key material at all. The
bench performs no fetch inside timing (the pool is primed outside
it) and makes no wall-clock assertions.

The `verifyRequest keyResolver` row is new: it measures
`verifyRequest` in its keyid→key resolution form — the
verify shape a gateway runs while its keys rotate by
keyid, isolated from the static-`key` verify rows above,
which never pay resolution as a separate step, and from
the `memoizeKeyResolver` rows, which time the resolver
cache itself rather than a full verification through a
resolver. One measured op verifies two pinned ed25519
fixtures (one per keyid, both signed outside timing over
the shared fixture with `created` pinned at 1700000000,
the verifier's injected `now` at the same instant)
through a plain Map resolver holding the two pinned
public keys, and re-pins both results on every pass:
each must be ok and each returned `keyId` must equal the
kid its fixture was signed under. Outside timing the
bench also pins the fail-closed half: a fixture signed
under an unknown kid returns exactly
`KEY_RESOLUTION_FAILED` carrying that kid and the pinned
reason, and passing a static `key` together with the
resolver throws the pinned mutual-exclusion
configuration error. In this run it measured ~3,147
ops/sec (~317.73 µs/op for the two-verification pass,
roughly 159 µs per verification) — the same order as the
same run's static-key ed25519 verify (~173.16 µs/op),
which is the expected shape: this offline resolver is a
plain Map lookup, so resolution adds no measurable cost
of its own here; the row exists so the resolver form has
a checked steady-state number of its own, and so a
future resolver regression (or a slower real keystore
behind the same seam) has a baseline to compare against.
The bench performs zero network I/O and makes no
wall-clock assertions (the verifier clock is injected).

The `verifyRequest JwksKeyStore (1 label)` row is new: it measures
`verifyRequest` with its `keyResolver` bound to a live
`JwksKeyStore.resolve` — the verify shape a gateway runs when its keys
live behind a JWKS endpoint, isolated from the plain-Map `keyResolver`
row above, which never pays the store's snapshot-hit plus
`isStale`/`maxStaleSec` gate, and from the `verifyAllLabels
JwksKeyStore` row, which times the same resolution twice over (once
per label). One measured op verifies one pinned ed25519 fixture
(signed outside timing over the shared fixture with `created` pinned
at 1700000000, the verifier's injected `now` at the same instant)
through a store restored offline from a fixed three-kid snapshot,
and re-pins on every pass that the result is ok, that the returned
`keyId` equals the pinned kid, and that the store's `stats().hits`
grew by exactly one — the resolver ran once for the one label.
Outside timing the bench also pins the fail-closed half: a fixture
signed under an unknown kid returns exactly `KEY_RESOLUTION_FAILED`
with the pinned reason, a snapshot restored 1000 seconds past its
300-second TTL still resolves (`isStale()` is advisory only), and a
store capped with `maxStaleSec: 600` still resolves exactly at the
600-second bound but refuses one second past it, which surfaces as
`KEY_RESOLUTION_FAILED`. Measured 2026-11-28 it came in at 5,593
ops/sec (178.78 µs/op), against 5,622 ops/sec (177.86 µs/op) for the
same run's plain ed25519 verify row — the expected shape: the store
lookup costs a fraction of a microsecond against a ~178 µs
verification, so the row tracks the static-key row almost exactly;
the row exists so the live-store form has a checked steady-state
number of its own, and so a future store regression has a baseline
to compare against. The bench performs zero network I/O and makes
no wall-clock assertions (the verifier clock and the store clocks
are injected).

The `verifyRequest maxSignatureAgeSec` row is new: it
measures `verifyRequest` with the opt-in
`maxSignatureAgeSec` age cap — the verify form a
receiver uses to bound how long a signed message stays
replayable when it carries `created` but no `expires`,
isolated from the plain verify rows above, which pass
no cap and so never pay the age computation
(`now - created`) or the strict `>` boundary check.
One measured op verifies one pinned ed25519 fixture
(signed outside timing over the shared fixture with
`created` pinned at 1700000000 and no `expires`) at an
injected `now` 60 seconds later, inside the
300-second cap, and re-pins on every pass that the
result is ok. Outside timing the bench also pins the
other two halves of the contract: the same fixture at
one second past the cap returns exactly
`SIGNATURE_TOO_OLD` with the pinned reason, and a
hand-built signature carrying no `created` at all
still verifies at that past-cap instant, because an
undated signature bypasses the age check entirely. In
this run it measured ~1,234 ops/sec (~810.14 µs/op) —
slower per op than the same run's static-key ed25519
verify (~341.24 µs/op), which is contention noise on
this heavily loaded host rather than the cost of one
subtraction and comparison: the row exists so the
age-capped form has a checked steady-state number of
its own. The bench performs zero network I/O and makes
no wall-clock assertions (every verify instant is
injected).

The `verifyRequest requireExpires` row is new: it
measures `verifyRequest` with the opt-in
`requireExpires` requirement — the verify form a
receiver uses to refuse a signature that carries no
`expires` and so has no bounded lifetime, isolated
from the plain verify rows above, which pass no
requirement and so never pay the post-cryptographic
presence check. One measured op verifies one pinned
ed25519 fixture (signed outside timing over the shared
fixture with `created` pinned at 1700000000 and
`expires` 600 seconds later) at an injected `now`
equal to `created`, and re-pins on every pass that the
result is ok. Outside timing the bench also pins the
other two halves of the contract: a hand-built
signature carrying `created` but no `expires` returns
exactly `MISSING_EXPIRES` with the pinned reason under
`requireExpires: true`, and the same signature still
verifies with the option unset, because the
requirement is opt-in. In this run it measured ~6,478
ops/sec (~154.38 µs/op) — the same order as the same
run's static-key ed25519 verify (~200.52 µs/op), the
difference being contention noise on this shared host
rather than the cost of one presence check: the row
exists so the expiry-demanding form has a checked
steady-state number of its own. The bench performs
zero network I/O and makes no wall-clock assertions
(every verify instant is injected).

The `verifyRequest clockSkewToleranceSec (120s)` row is new: it
measures `verifyRequest` with a caller-pinned
`clockSkewToleranceSec` — the verify form a receiver
uses to tolerate a signer whose clock runs ahead,
isolated from the plain verify rows above, which rely
on the 60-second default against fixtures that are not
dated in the future and so never exercise a custom
future-`created` window. One measured op verifies one
pinned ed25519 fixture (signed outside timing over the
shared fixture with `created` pinned 30 seconds ahead
of the verifier's injected `now` at 1700000000) under a
120-second tolerance, and re-pins on every pass that
the result is ok. Outside timing the bench also pins
the other three halves of the contract: the same
fixture under a 10-second tolerance returns exactly
`CREATED_IN_FUTURE` with the pinned reason, exactly at
the boundary (`created` equal to `now + skew`) the same
fixture still verifies because the comparison is a
strict `>`, and with no option passed the same fixture
verifies because the 60-second default covers the
30-second skew. In this run it measured ~6,132
ops/sec (~163.07 µs/op) — the same order as the same
run's static-key ed25519 verify (~167.37 µs/op), the
difference being contention noise on this shared host
rather than the cost of one comparison: the row exists
so the clock-skew-tolerant form has a checked
steady-state number of its own. The bench performs
zero network I/O and makes no wall-clock assertions
(every verify instant is injected).

The `verifyRequest expiredToleranceSec (120s grace)` row is new: it
measures `verifyRequest` with a caller-pinned
`expiredToleranceSec` — the verify form a receiver
uses to accept a signature that expired moments ago
(in-flight requests, signer/receiver clock drift),
isolated from the plain verify rows above, which rely
on the default zero grace against fixtures that have
not expired and so never exercise a custom expiry
window. One measured op verifies one pinned ed25519
fixture (signed outside timing over the shared fixture
with `created` pinned at 1699996400 and `expires` 30
seconds before the verifier's injected `now` at
1700000000) under a 120-second grace, and re-pins on
every pass that the result is ok. Outside timing the
bench also pins the other four halves of the contract:
the same fixture under a 10-second grace returns
exactly `EXPIRED` with the pinned reason, exactly at
the boundary (`now` equal to `expires + tolerance`)
the same fixture still verifies because the comparison
is a strict `>`, with no option passed the same
fixture is rejected because the default grace is zero,
and a hand-built signature whose `expires` precedes
its `created` returns exactly `INVALID_TIME_WINDOW`
with the pinned reason even inside the wide grace —
the grace can extend a lifetime, it cannot resurrect a
signature that was expired at birth. In this run it
measured ~6,428 ops/sec (~155.58 µs/op) — the same
order as the same run's static-key ed25519 verify
(~172.17 µs/op), the difference being contention noise
on this shared host rather than the cost of one
addition and comparison: the row exists so the
grace-tolerant form has a checked steady-state number
of its own. The bench performs zero network I/O and
makes no wall-clock assertions (every verify instant
is injected).

The `verifyRequest expectedKeyId` row is new: it
measures `verifyRequest` with the opt-in
`expectedKeyId` pin — the verify form a receiver
uses to bind verification to the expected signer
key (key-confusion defense), isolated from the
plain verify rows above, which pass no pin and so
never pay the post-cryptographic keyid comparison.
One measured op verifies one pinned ed25519 fixture
(signed outside timing over the shared fixture with
`created` pinned at 1700000000 under the pinned
keyid) with a matching `expectedKeyId`, and re-pins
on every pass that the result is ok and its returned
`keyId` equals the pinned value. Outside timing the
bench also pins the other halves of the contract: a
mismatched pin returns exactly `KEYID_MISMATCH`
with the pinned reason, a hand-built signature
carrying no `keyid` returns the same code with the
`got no keyid` reason shape, and that same no-keyid
signature still verifies with the option unset,
because the pin is opt-in. In this run it measured
~6,212 ops/sec (~160.98 µs/op) — the same order as
the same run's static-key ed25519 verify (~231.97
µs/op), the difference being contention noise on
this shared host rather than the cost of one string
comparison: the row exists so the key-bound form
has a checked steady-state number of its own. The
bench performs zero network I/O and makes no
wall-clock assertions (every verify instant is
injected).

The `verifyAllLabels expectedKeyIds (2 labels)` row is new: it
measures `verifyAllLabels` with the opt-in per-label
`expectedKeyIds` pins — the verify form a multi-party
receiver uses to bind each signer's label to its own
expected key (key-confusion defense when the merchant
and the gateway use different key ids), isolated from
the plain `verifyAllLabels` row above, which passes no
pins and so never pays the per-label pin resolution or
the post-cryptographic keyid comparisons, and from the
single-label `verifyRequest expectedKeyId` row, which
pins only one label. One measured op verifies one
pinned dual-label ed25519 fixture (both labels signed
outside timing over the shared fixture with `created`
pinned at 1700000000 under their pinned keyids) with a
fully matching `expectedKeyIds` map at an injected
`now` equal to `created`, and re-pins on every pass
that both results are ok, in wire order, and that each
returned `keyId` equals its label's pinned value.
Outside timing the bench also pins the other halves of
the contract: a wrong pin on the gateway label returns
exactly `KEYID_MISMATCH` with the pinned reason while
the merchant label still verifies, a label missing
from the map falls back to the global `expectedKeyId`
(a matching fallback verifies both labels, and an
empty map makes the gateway label fail against the
merchant global pin with the pinned code and reason),
and an empty-string map value throws the pinned
configuration error. In this run it measured ~2,359
ops/sec (~423.95 µs/op for the two-label pass, roughly
212 µs per label) — slower per pass than the same
run's unpinned `verifyAllLabels` row (~303.41 µs/op),
which is the expected shape: this pass verifies two
ed25519 signatures and pays two keyid comparisons,
while the unpinned row's gateway label is a cheaper
HMAC verification. The bench performs zero network I/O
and makes no wall-clock assertions (every verify
instant is injected).

The `signRequest (ed25519, Signature-Agent)` and
`verifyRequest (ed25519, Signature-Agent)` rows are new: they
measure the sign and verify halves of the Web Bot Auth
`Signature-Agent` member (backlog #1639) — the sign form a
signer uses to bind the in-band key-pointer URI to its
signature, and the verify form a receiver uses to check it
and read the echo back. One measured op signs (or verifies)
one pinned ed25519 fixture over the shared payment fixture
with `created` pinned at 1700000000 under the pinned keyid
`bench-signature-agent-key-1`, the member
`sig1="https://keys.example.com/jwks.json"` minted as a plain
dictionary member with no parameters, as the current (-01)
draft requires, and `signature-agent;key="sig1"` bound in the
covered components. The sign row re-pins on every pass that
the minted `signature-agent` header is exactly the pinned
member and the covered list binds it; the verify row re-pins
on every pass that the result is ok, the echoed
`signatureAgent` is the pinned URI, and the member is
covered. Outside timing both rows pin the other halves of
the contract: swapping the covered member URI for another
`https` URI is rejected with `SIGNATURE_MISMATCH` on both
sides, a non-`https` URI is refused at sign time with the
pinned configuration error, and a signature minted without
the member still verifies with `signatureAgent` reported as
`undefined`, since the member is opt-in. The backlog item
was written against the draft's -00 text, which had a
`type=jwks_uri` member parameter; there is no parameterized
member to time here, because -01 removed member parameters
and this library's signer mints none. In this run the rows
measured ~11,751 ops/sec (~85.10 µs/op) and ~5,539 ops/sec
(~180.54 µs/op) — the sign row landed above the same run's
plain ed25519 sign row (~9,536 ops/sec) and the verify row
about level with the same run's plain ed25519 verify row
(~5,211 ops/sec), which is the expected shape: the member
adds one small dictionary serialization and one echo
comparison, while the ed25519 crypto dominates both passes,
and the sign-side gap is within the shared host's run-to-run
noise. A mutation check in an isolated scratch copy confirms
the self-checks pin the rows: changing the pinned echoed URI
in the verify assertion makes the bench exit 1 with the
`verifyRequest Signature-Agent` self-check error (scratch
removed afterwards). The bench performs zero network I/O
and makes no wall-clock assertions (every sign and verify
instant is injected).

The `extractSignatureAgent (2 members)` and
`assertSignatureAgentUri (3 URIs)` rows are new: they price
the pure Signature-Agent parse and validation paths a Web
Bot Auth gateway pays before any cryptography runs (backlog
#1766) — the verify-side dictionary read that attributes a
member to its label, and the sign-side guard that refuses a
non-`https` agent URI before minting. One measured parse op
extracts both members of a fixed two-member dictionary
(`sig1` and `sig2`) and re-pins each label's value, the
absent `invalidReason`, and the exact two-field result
shape on every pass; one measured guard op validates three
fixed `https` URIs, one per sign-side caller. Outside
timing both rows pin the other halves: absence (no header,
another label's member, a parameterized member the draft
says to ignore), the legacy bare-String form, non-`https`
and non-String members echoed or named with their pinned
reasons, a malformed dictionary named invalid rather than
thrown, case-insensitive header names and array-joined
values; and for the guard, the caller-named refusal for a
non-`https` scheme, a relative URI, an empty string and
non-string values. In this run the rows measured ~67,410
ops/sec (~14.83 µs/op for the two-extraction pass, roughly
7 µs per extraction) and ~664,961 ops/sec (~1.50 µs/op
for the three-validation pass, roughly 0.5 µs per URL parse)
— small fractions of this run's Signature-Agent verify
pass (~386 µs/op) and sign pass (~193 µs/op), which is
the expected shape: the parse and guard are one dictionary
read and one URL parse against ed25519 cryptography that
dominates both end-to-end passes. A mutation check in an
isolated scratch copy confirms the self-checks pin the
rows: changing one pinned expected value makes the bench
exit 1 with the `extractSignatureAgent` self-check error
(scratch removed afterwards). The bench performs zero
network I/O and makes no wall-clock assertions.

The `serializeSignatureAgentMember (3 members)` and
`appendSignatureAgentMember (create + merge)` rows are new: they
price the pure Signature-Agent sign-side paths a multi-signature
signer pays before any cryptography runs (backlog #1775) —
building one dictionary member (`label="uri"`, with backslash
and double-quote escaping for the String Item) and merging a new
member into an existing `signature-agent` value (the
existing-value parse and duplicate-label scan on top of the
serialization). One measured serialize op builds three fixed
members — plain, well-known and escape-heavy — and re-pins each
output verbatim on every pass; one measured merge op runs a
create (no existing header) plus a one-member merge and re-pins
each merged value verbatim. Outside timing both rows pin the
other halves: the escape order (backslashes first, so a quote's
own escape is never re-escaped), the empty URI as an empty
String Item, the label passed through verbatim (the serializer
validates nothing — `assertSignatureAgentLabel` is the guard
the sign-side entry points run before serializing), non-ASCII
characters passed through unescaped, and every corpus member
decoding back to its original URI through
`extractSignatureAgent`; and for the merge, a third member
joining a two-member dictionary, a parameterized existing
member preserved verbatim, a bare boolean member accepted as an
existing dictionary, the merged header reading back per label,
and the caller-named refusals for a duplicate label and a
non-Dictionary existing value (the legacy bare-String form, an
uppercase member key, an empty value, a trailing comma). In
this run the rows measured ~940,434 ops/sec (~1.06 µs/op for
the three-serialization pass, roughly 0.35 µs per member) and
~310,865 ops/sec (~3.22 µs/op for the create-plus-merge pass)
— small fractions of this run's Signature-Agent sign pass
(~91 µs/op), which is the expected shape: the member build is
one string escape and the merge adds one dictionary parse and
scan against ed25519 cryptography that dominates the
end-to-end pass. A mutation check in an isolated scratch copy
confirms the self-checks pin the rows: changing one pinned
expected serialization makes the bench exit 1 with the
`serializeSignatureAgentMember` self-check error (scratch
removed afterwards). The bench performs zero network I/O and
makes no wall-clock assertions.

The `verifyAllLabels keyResolvers (2 labels)` row is new: it
measures `verifyAllLabels` with the opt-in per-label
`keyResolvers` map — the verify form a multi-party
receiver uses when the merchant's and the gateway's
keyids live in separate keystores, isolated from the
plain `verifyAllLabels` row above, which passes static
keys and so never pays a resolver lookup, and from the
single-label `verifyRequest keyResolver` row, which
resolves only one label. One measured op verifies one
pinned dual-label ed25519 fixture (both labels signed
outside timing over the shared fixture with `created`
pinned at 1700000000 under their pinned keyids, each
keyid belonging to its own resolver's keystore) with a
fully resolving `keyResolvers` map at an injected
`now` equal to `created`, and re-pins on every pass
that both results are ok, in wire order, and that each
returned `keyId` equals its label's pinned value.
Outside timing the bench also pins the other halves of
the contract: the gateway resolver returning
`undefined` gives the gateway label exactly
`KEY_RESOLUTION_FAILED` with the pinned reason while
the merchant label still verifies, a label missing
from the map falls back to the global `keyResolver`,
a non-function map value throws the pinned
configuration error, and `keyResolvers` combined with
`keys` throws the pinned mutual-exclusion
configuration error. In this run it measured ~1,584
ops/sec (~631.16 µs/op for the two-label pass, roughly
316 µs per label) — slower per pass than the same
run's plain `verifyAllLabels` row (~346.36 µs/op),
which is the expected shape: this pass verifies two
ed25519 signatures through two resolver lookups,
while the plain row's gateway label is a cheaper HMAC
verification. The bench performs zero network I/O
and makes no wall-clock assertions (every verify
instant is injected).

The `verifyRequest algFallback (infer)` row is new: it
measures `verifyRequest` with the opt-in
`algFallback: "infer"` — the algorithm-inference form a
receiver uses for foreign signers that omit the optional
`alg` parameter (RFC 9421 §2.3), which the existing
verify rows never timed (their fixtures always carry
`alg` on the wire, so the key-shape inference was never
a measured cost). One measured op verifies the RFC 9421
Appendix B.2.5 wire value verbatim — its
signature-input carries `created` and `keyid` but no
`alg` — against the §B.1.5 pinned shared secret with
`algFallback: "infer"` at an injected `now` equal to
the vector's `created` instant, and re-pins on every
pass that the result is ok and that the inferred `alg`
(`hmac-sha256`) and the returned `keyId` equal their
pinned values. Outside timing the bench also pins the
other halves of the contract: the same wire with no
opt-in returns exactly `VERIFICATION_ERROR` (the legacy
`ed25519` default is tried against the secret key and
the crypto layer rejects the shape — only the code is
pinned, as in the CLI demo, because the reason carries
the crypto layer's own message), a wire
`alg="ed25519"` verified under the opt-in against a
secret key throws the pinned incompatible-key
configuration error, and the same no-`alg` wire
verified under the opt-in against a secp256k1 key — a
shape with no supported mapping — throws the pinned
cannot-infer configuration error. In this run it
measured ~54,107 ops/sec (~18.48 µs/op) — faster per
op than the same run's `hmac-sha256` verify row
(~40.16 µs/op), which is the expected shape: the B.2.5
fixture covers three components and carries no body to
digest, while the scenario row covers four components
including `content-digest` over the shared body; the
inference itself is one key-shape branch before the
same HMAC check. The bench performs zero network I/O
and makes no wall-clock assertions (every verify
instant is injected).

The `refresh` row is new: it measures
`JwksKeyStore.refreshIfStale` on a stale snapshot — the
refresh direction a gateway pays when its key snapshot ages
out and rotation must be picked up, isolated from the
`resolve` rows above, which only read the store, and from
the `export` row, which serializes it. One measured op is
one stale refresh of a one-key store: the injected clock is
advanced by exactly the 120-second TTL before every call
(`isStale()` uses `>=` semantics, so the snapshot is stale
at the boundary), and the call must fetch the pinned JWKS
document from a counting fake fetch (zero network), import
the ed25519 JWK and rebuild the kid index. Every measured
pass self-checks that the call reported a refresh (returned
true), that the fetch count advanced by exactly one, that
the store is fresh again at the advanced instant, and that
the pinned kid resolves; after the run, the total fetch
count must equal priming + warmup + timed calls exactly.
Outside timing the bench also pins the not-stale case: a
fresh snapshot's `refreshIfStale()` returns false and the
fetch count does not move — the "no fetch while fresh"
half of the contract costs nothing and fetches nothing.
In this run it measured ~15,833 ops/sec (~63.16 µs/op) —
the same order as the same run's three-key export
(~58.14 µs/op), which is the expected shape: both rebuild
key material through node:crypto on every call, while a
resolve is a Map lookup. The bench makes no wall-clock
assertions (the store's clock is injected).

The second `refresh` row is new: it measures
`JwksKeyStore.refresh` single-flight merging — the
concurrent direction the serial `refreshIfStale` row above
never pays, when a gateway cold-starts or a rotation lands
and many waiters refresh at once instead of stampeding the
JWKS endpoint. One measured op is one batch of eight
concurrent `refresh()` calls over a one-key store that was
primed once and then made stale by advancing its injected
clock exactly to the 120-second TTL boundary; the counting
fake fetch serves one pinned JWKS document and resolves on
a microtask tick (zero network). Every measured batch
self-checks that the fetch count advanced by exactly one,
that `stats().refreshes` advanced by exactly one, and that
the pinned kid resolves afterwards; after the run, the
total fetch count must equal priming + warmup + timed
batches exactly. Outside timing the bench also pins the
shared-failure half of the contract on a separate store:
one batch of eight waiters all receive the same rejection
object from exactly one fetch (counted once in
`stats().refreshFailures`), and the next `refresh()` after
that failure fetches again and succeeds — a failure is
never cached. In this run it measured ~24,330 ops/sec
(~41.10 µs/op for the eight-call batch, roughly 5.1 µs per
concurrent caller) — close to the same run's serial stale
refresh (~26,837 ops/sec, ~37.26 µs/op), which is the
expected shape: a batch pays one fetch and one JWK import
plus the promise bookkeeping for eight waiters, so seven
of the eight callers ride on the single flight instead of
paying a fetch of their own. The bench makes no wall-clock
assertions (the store's clock is injected and the fake
fetch resolves on a microtask tick).

The `jwkThumbprint` row covers the key-management derivation a JWKS
publisher runs for every key at publish/rotation time: one measured
call derives the RFC 7638 thumbprint of each of the three public JWK
shapes this library exports (ed25519, P-256, RSA — so the per-op cost
covers 3 derivations). The fixture keys have sources independent of
this implementation (the RFC 8032 §7.1 ed25519 test key, the P-256
generator point, and the RFC 7638 §3.1 example RSA key), and the bench
self-checks outside timing that every shape reproduces its pinned
expected thumbprint — the RSA expectation is the value published in
RFC 7638 §3.1 itself.

The `ReplayCache.check` row covers the replay-detection hot path: the
cache is prefilled with 1,000 nonces under a fixed fake clock
(`ReplayCacheOptions.now`, so the cache itself sees no wall clock), and
every measured call rotates over the prefilled set and must report a
replay. The bench self-checks that an unseen nonce reports false on its
first check and true on its second, and that the final `stats()`
counters match the exact number of check calls made.

The `ReplayCache.exportSnapshot` row is new: it measures the
snapshot export a single-process verifier runs to persist its
tracked nonces before a restart, so the restart does not reopen
the replay window — isolated from the `check` row above, which
records and looks up nonces, and from the
snapshot-persistence demo segments, which walk the same path
once for readability. One measured op is one export of a
fixed-clock cache (injected `now`, frozen at the export
instant) whose map holds four recorded nonces: one recorded
7,200 seconds before the export instant and already expired
under the 3,600-second TTL, and three live nonces at pinned
`seenAt` values 30, 20 and 10 seconds before it. Every
measured pass re-pins the whole exported snapshot against
hand-written expectations: version 2, exactly the three live
entries, every entry item by item (keyId scope, nonce and
`seenAt`, first and last included), and the expired nonce absent. Outside
timing the bench also asserts the detached-copy semantics
(mutating an exported snapshot — an entry's nonce, its
`seenAt`, an injected entry, the version — leaves a
re-export unchanged) and that an empty cache exports
`{ v: 2, entries: [] }`. In this run it measured ~428,054
ops/sec (~2.34 µs/op for the three-live-entry pass) — close
to the same run's `ReplayCache.check` hit (~1.89 µs/op):
both are small-map operations at this size (a check is one
Map hit; an export scans a four-entry map, filters expired
entries against the injected clock and assembles a fresh
detached envelope), so their relative ordering at this
scale is contention-sensitive. The bench performs zero
network I/O and makes no wall-clock assertions.

The `ReplayCache.stats` row is new: it measures the
observability snapshot a verifier's monitoring polls on
every tick — isolated from the `check` row above, which
records and looks up nonces, and from the `exportSnapshot`
row, which serializes them. One measured op is one
`stats()` reading of a fixed-clock cache (injected `now`,
frozen at the stats instant) whose construction is pinned
end to end: capacity 6 and a 100-second TTL; two nonces
recorded at the base instant, four live nonces and one hit
90 seconds later, and one further recording whose insertion
LRU-evicts the oldest entry (one eviction); at the stats
instant — exactly one TTL after the base — the second
base-instant nonce is exactly at its TTL boundary (expired
under the `>=` rule but still in the map, since no check
has run to prune it) and the five later nonces are live.
Every measured pass re-pins the whole snapshot against the
hand-written expectation `{ size: 5, hits: 1, misses: 7,
evictions: 1 }` — `size` counts only the live entries —
with the `size` getter agreeing. Outside timing the bench
also asserts the detached-copy semantics (a returned
snapshot overwritten with 999s leaves a re-read unchanged)
and that an empty cache reports all-zero stats. In this
run it measured ~1,495,004 ops/sec (~0.67 µs/op) — faster
than the same run's `ReplayCache.check` hit (~0.84 µs/op),
which is the expected shape: a stats reading is a pure
scan of a six-entry map plus a fresh counter copy, while a
check hit also deletes and re-inserts its entry to refresh
LRU recency. The bench performs zero network I/O and makes
no wall-clock assertions.

The `JwksKeyStore.stats` row is new: it measures the
observability snapshot a gateway's monitoring polls on every
tick — isolated from the `ReplayCache.stats` row above, which
scans a replay cache's map for its live entries, and from the
`refresh` rows, which fetch and import keys. One measured op is
one `stats()` reading of a fixed store primed outside timing by
a counting fake fetch (injected `now`, frozen at the stats
instant): two 200s under remembered ETags, one failed refresh
and one 304, three pinned kids (ed25519 / P-256 / RSA)
resolving and two unknown kids missing. Every measured pass
re-pins the whole snapshot against the hand-written expectation
`{ refreshes: 3, refreshFailures: 1, hits: 3, misses: 2,
conditionalRefreshes: 2, notModified: 1, duplicateKids: 0,
staleResolutions: 0 }` — seven
counters non-zero and duplicateKids and staleResolutions 0 (no repeated kid
in the fixture, no `maxStaleSec` cutoff set), so the row cannot be measuring an empty or
never-refreshed store. Outside timing the bench also asserts
the detached-copy semantics (a returned snapshot overwritten
with 999s leaves a re-read unchanged), that an empty store
reports all-zero stats, and that clearing a primed store resets
all six counters (size 0, lastRefreshedAt null). In this run it measured ~5,470,938
ops/sec (~0.18 µs/op) — about 4.1x the same run's
`ReplayCache.stats` reading (~1,337,552 ops/sec, ~0.75 µs/op),
which is the expected shape: a JWKS stats reading only copies
six counters into a fresh object, while a replay stats reading
scans the map for its live entries first. The bench performs
zero network I/O and makes no wall-clock assertions.

The `memoizeKeyResolver stats` row is new: it measures the
observability snapshot a verifier's monitoring polls on every
tick — isolated from the `ReplayCache.stats` row above, which
scans a replay cache's map for its live entries, and from the
`memoizeKeyResolver (hit)` / `(miss)` rows, which price lookups
rather than the counters. One measured op is one `stats()`
reading of a fixed-clock resolver primed outside timing over a
pinned four-key store (injected `now`, frozen at the stats
instant): three keys cached, three hits, two lookups of an
unknown keyid that is never cached, and a fourth key whose
insertion LRU-evicts the oldest entry. Every measured pass
re-pins the whole snapshot against the hand-written expectation
`{ size: 3, hits: 3, misses: 6, evictions: 1 }` — every counter
non-zero, so the row cannot be measuring an empty or never-used
cache — and the underlying resolver call count against the miss
count, so a hit that penetrated to the store would go red.
Outside timing the bench also asserts the detached-copy
semantics (a returned snapshot overwritten with 999s leaves a
re-read unchanged), that a fresh resolver reports all-zero
stats, and that clearing a primed resolver resets all four
counters (size 0). In this run it measured ~4,375,232
ops/sec (~0.23 µs/op) — about the same as the same run's
`JwksKeyStore.stats` reading (~4,327,693 ops/sec, ~0.23 µs/op)
and `ReplayCache.stats` reading (~4,231,765 ops/sec, ~0.24
µs/op), which is the expected shape: all three readings are
pure detached copies of a few counters, the replay one only
slightly slower for scanning its six-entry map for live entries
first. The bench performs zero network I/O and makes no
wall-clock assertions.

The `memoizeAsyncKeyResolver stats` row is new: it measures the
same observability snapshot as the sync `memoizeKeyResolver
stats` row above, but over the async memoizer — the `stats()`
reading a gateway's monitoring polls on every tick when its keys
live behind an async store (a JWKS endpoint fetched on demand, a
Vault, a KMS). The fixture is the async twin of the sync one:
the identical construction script over a counting async resolver
(injected `now`, frozen at the stats instant) — three keys
cached, three hits, two lookups of an unknown keyid that is never
cached, and a fourth key whose insertion LRU-evicts the oldest
entry — so every measured pass re-pins the same hand-written
expectation `{ size: 3, hits: 3, misses: 6, evictions: 1 }` with
the underlying resolver call count against the miss count, and
the detached-copy, fresh-resolver all-zero, and cleared-resolver
halves are asserted outside timing the same way. `stats()` itself
is a synchronous read, so the timed loop is the sync `measure`
over the same fixture — the row prices the counter read, not an
await. Measured 2026-11-30 it came in at 3,166,464 ops/sec
(0.32 µs/op) — in the same band as the same run's sync stats
reading (1,881,694 ops/sec, 0.53 µs/op), `JwksKeyStore.stats`
reading (3,597,213 ops/sec, 0.28 µs/op) and `ReplayCache.stats`
reading (3,321,402 ops/sec, 0.30 µs/op): all four are pure
detached copies of a few counters, and the spread between the
sync and async stats rows tracks this shared host's run-to-run
noise at sub-microsecond scale (the sync row itself measured
2,510,053 ops/sec in the table's 2026-11-18 run). The bench
performs zero network I/O and makes no wall-clock assertions.

The `memoizeAsyncKeyResolver (hit)` / `(miss)` rows are new:
they are the async twins of the `memoizeKeyResolver (hit)` /
`(miss)` rows — the per-request cost a verifier pays when its
keys live behind a JWKS endpoint fetched on demand, a Vault, or
a KMS — with the counting underlying resolver a plain async
function (one microtask hop, no `setImmediate` tick), so the
rows price the memoizer wrapper itself rather than a backing
store's network cost. One measured op is one awaited lookup of
the pinned `bench-key` (hit) or of an unknown keyid (miss)
against a fixed-clock resolver (`now` frozen at the bench
instant, 300-second TTL). Every measured pass re-pins the
outcome: the hit returns the pinned key object and
`stats().hits` grows by exactly one with `misses` unchanged,
the miss returns `undefined` and `stats().misses` grows by
exactly one with `hits` unchanged; after timing the hit's
underlying resolver must still have been called exactly once
(priming only) and the miss's exactly warmup + timed
iterations, with the miss's `misses` counter agreeing and the
cache still empty. Outside timing both rows pin the
never-cached halves: the unknown keyid leaves no entry, and a
rejecting resolver is called again on a second lookup.
Measured 2026-11-30 the hit row came in at 2,076,728 ops/sec
(0.48 µs/op) and the miss row at 694,385 ops/sec (1.44
µs/op). Against the same run's sync twins the hit is about
2.1x the per-op cost (4,264,465 ops/sec) — one await on top of
the same Map lookup — and the miss about 4.2x (2,910,025
ops/sec), since the miss additionally awaits the underlying
async resolver; the miss being slower than the hit is the
expected shape for the async path, where the miss pays an
extra await through the resolver while the hit returns a ready
promise. Do not compare these numbers directly against the
table's 2026-11-23 sync rows: this run's host was under load
(see the load note above), so only same-run relative
comparisons hold. The bench performs zero network I/O and makes
no wall-clock assertions.

The `ReplayCache.fromSnapshot` row is new: it measures the
snapshot restore a single-process verifier runs at startup to
rebuild its replay cache from the persisted snapshot —
isolated from the `exportSnapshot` row above, which serializes
the cache, and from the snapshot-persistence demo segments,
which walk the same restore once for readability. One
measured op is one `ReplayCache.fromSnapshot(snapshot, opts)`
restore of a pinned envelope (exported outside timing from a
fixed-clock source cache, injected `now` frozen at the export
instant) holding four live nonces at pinned `seenAt` values
3,500, 30, 20 and 10 seconds before it, under a 3,600-second
TTL. Every measured pass re-pins the rebuilt cache against
hand-written expectations — the `size` getter and the whole
`stats()` reading `{ size: 4, hits: 0, misses: 0, evictions: 0 }`
(a snapshot carries no counters, and load-time work is not an
eviction) — then checks every restored nonce: each must still
report a replay, so the restart does not reopen the replay
window, and the hit counter must advance by exactly the entry
count. Outside timing the bench also asserts the
expired-at-restore drop (a restore under a clock advanced 200
seconds past the export instant drops exactly the oldest
entry — by then 3,700 seconds old — whose nonce records as
fresh again, while a surviving nonce still replays) and that
corrupt envelopes fail loudly (an unsupported version and a
malformed entry each throw the pinned configuration error
instead of silently disabling replay protection). In this
run it measured ~291,089 ops/sec (~3.44 µs/op for the
four-entry restore-plus-recheck pass) — slower than the same
run's `ReplayCache.stats` reading (~1.18 µs/op) and
`ReplayCache.exportSnapshot` pass (~1.33 µs/op), which is the
expected shape: a restore strictly validates the untrusted
envelope entry by entry and rebuilds the map, and this pass
additionally re-checks all four restored nonces, while a
stats reading is a pure scan and an export only assembles
the envelope. The bench performs zero network I/O and makes
no wall-clock assertions.

The `ReplayCache.exportSignedSnapshotsByLabel` row is new: it
measures the sealed multi-label snapshot path a multi-signature
deployment runs to persist every label's replay cache at once —
isolated from the `exportSnapshot` row above, which seals nothing
and covers one cache, and from the `fromSnapshot` row, which
restores one unsigned envelope. One measured op seals both
labels' caches into HMAC-signed envelopes under one fixed secret,
JSON round-trips the envelopes (the persisted form a deployment
writes to disk and reads back), restores both labels, and re-pins
the whole pass: every envelope is version 1 with a 64-hex MAC and
its snapshot entries exactly the hand-pinned list (eight nonces
per label at pinned `seenAt` values 80 to 10 seconds before the
export instant, all live under the 3,600-second TTL), every
restored cache holds exactly eight entries, every restored nonce
still reports a replay, and the hit counter advances by exactly
eight per label with zero misses. Outside timing the bench also
asserts the fail-closed half (rewriting one label's entry nonce
or one label's `seenAt` rejects the whole batch with the pinned
MAC-mismatch message, a wrong secret rejects the same way, and
the input envelopes are untouched by the failed restores), that
the label namespaces stay partitioned after a good restore, and
that an empty map exports and restores to an empty map. In this
run it measured ~13,287 ops/sec (75.26 µs/op) — much slower than
the same run's `ReplayCache.fromSnapshot` restore (~366,762
ops/sec, 2.73 µs/op), which is the expected shape: this pass
seals two envelopes (one HMAC-SHA256 each over the canonical JSON
of an eight-entry snapshot), pays a JSON serialization round-trip,
strictly validates and rebuilds two caches instead of one, and
re-checks sixteen restored nonces instead of four. The bench
performs zero network I/O and makes no wall-clock assertions.

The `ReplayCache.restoreSignedSnapshot` row is new: it measures
the sealed single-label snapshot path a single-process verifier
runs at startup to rebuild its replay cache from the HMAC-signed
envelope — isolated from the `fromSnapshot` row above, which
restores one unsigned envelope, and from the
`exportSignedSnapshotsByLabel` row, which seals and restores two
labels at once. One measured op restores the pinned signed
envelope (sealed outside timing from the same fixed-clock source
cache as the `fromSnapshot` row, four live nonces at pinned
`seenAt` values 3,500, 30, 20 and 10 seconds before the export
instant, under a 3,600-second TTL) under a clock frozen at the
export instant, and re-pins the whole pass: the envelope is
version 1 with a 64-hex MAC and its snapshot entries exactly the
hand-pinned list, the restored cache holds exactly four entries
with zeroed counters, every restored nonce still reports a replay,
and the hit counter advances by exactly four with zero misses.
Outside timing the bench also asserts the expired-at-restore drop
(a restore under a clock advanced 200 seconds past the export
instant drops exactly the oldest entry — by then 3,700 seconds
old — whose nonce records as fresh again, while a surviving nonce
still replays) and the fail-closed half (rewriting one entry nonce
or one entry `seenAt` rejects with the pinned MAC-mismatch
message, a wrong secret rejects the same way, and the input
envelope is untouched by the failed restores). In this run it
measured ~37,699 ops/sec (26.53 µs/op) — about 2.6x faster than
the same run's `ReplayCache.fromSnapshot` restore (~14,445 ops/sec,
69.23 µs/op), with no direction claimed: the signed restore pays
one HMAC-SHA256 over the canonical JSON of the four-entry snapshot
plus the envelope-shape validation before the same strict snapshot
validation and map rebuild the unsigned path pays, and this pass
additionally re-checks all four restored nonces, so the gap sits
within the shared host's run-to-run noise (the host was loaded
during this run — the same run's other rows also land well below
their table values, e.g. the `verifyResponse requireExpires` row
at 1,354 ops/sec against 5,025 in the table). It is about 13.4x
faster than the same run's
`exportSignedSnapshotsByLabel` row (~2,823 ops/sec, 354.23
µs/op), also expected: that pass seals two envelopes, pays a JSON
serialization round-trip, rebuilds two caches instead of one, and
re-checks sixteen restored nonces instead of four. The bench
performs zero network I/O and makes no wall-clock assertions.

The `ReplayCache.release` row is new: it measures the
single-nonce release a gateway runs when a verified request's
downstream write failed and the client retries the same
request verbatim — the caller forgets exactly that nonce
instead of clearing the whole cache and reopening the replay
window for every in-flight nonce at once. One measured op is
the check → release → has combination over a fixed batch of
eight nonces under a fixed injected clock: record the nonce
(first-seen), release it, and probe that it is gone, with
every pass self-checking the flip — the recording check must
report first-seen, `release()` must report `true`, and the
trailing `has()` must report `false`. The cache is empty
again at every op boundary, so the batch rotates without
growth, and the bench pins the end state exactly (`size` 0,
zero hits, one miss per measured op including warmup, zero
evictions). Outside timing the bench also asserts that
releasing an unseen nonce returns `false` with the stats
untouched — a release that never succeeds would time an
empty path — that a release drops `stats().size` by exactly
one while a sibling nonce stays tracked and the counters
stay untouched, that the released nonce checks in as
first-seen again, and that a nonce exactly at its TTL
boundary counts as expired and is not released. In this run
it measured ~1,548,438 ops/sec (~0.65 µs/op for the
three-call pass) — between the same run's
`ReplayCache.check` hit (~0.43 µs/op) and
`ReplayCache.exportSnapshot` pass (~1.53 µs/op), which is
the expected shape: a release pass is a check plus a map
delete plus a probe, so it costs more than a bare check hit
and less than an export that scans and assembles an
envelope. The bench performs zero network I/O and makes no
wall-clock assertions.

The `reject` row covers the malformed-input path a verification gateway
faces from adversarial or broken senders: measured calls rotate over a
fixed corpus of 566 malformed requests, generated deterministically
with the same fixed-seed approach as the parser fuzz test (mulberry32,
seed 20261005) — truncations, byte-level mutations, hand-built shapes
and printable soup over the `signature-input` header of a valid signed
request, malformed and mutated `signature` values, and missing
headers. Pathological-size inputs are excluded (the fuzz test already
pins their per-call latency). The bench self-checks, before and during
timing, that every corpus case returns `{ ok: false, code }` and never
throws, that the missing-header cases carry their exact codes, and
that `MALFORMED_SIGNATURE_INPUT` is the largest error-code bucket, as
the corpus construction implies. The bench performs zero network I/O
and makes no wall-clock assertions; the number is this parser's own
rejection throughput on this machine, not a comparison against any
other implementation.

The `digest` rows measure the standalone RFC 9530 body
hash, `contentDigest(body, alg)`, over the shared fixture body (the
31-byte JSON body named in the bench header), isolated from the
sign/verify paths that normally bundle hashing with an asymmetric
signature — so a reader can see what hashing a body costs on its own
and how the two algorithms compare at this size. In this run
sha-256 landed ahead (~686,048 versus ~557,195 ops/sec) — at this
size the call is mostly fixed overhead, so the ordering (and the
size of the gap) is shared-host noise, not bulk-hashing
performance. The
bench self-checks outside timing that the fixture body reproduces
pinned wire values for both algorithms — the sha-256 value is the
OpenSSL-derived vector in the test suite, the sha-512 value was
computed with `openssl dgst -sha512` and cross-checked with Python
hashlib, and the sha-512 path must also reproduce the test suite's
golden `contentDigest("hello")` value — never values derived from
the implementation at bench time.

The `fromNodeRequest` row measures the inbound
normalization a gateway runs on every received request before
`verifyRequest` — rebuilding the absolute URL
(`https://gateway.example.com:8443/v1/payments?event=charge.succeeded`,
from a TLS socket flag, a verbatim host header with port, and an
origin-form path), lowercasing and folding seven header entries
(one multi-value `x-forwarded-for` whose elements are trimmed and
joined with ", ", one `undefined` entry dropped), and carrying
trailers over from the raw wire form (a duplicated trailer name
merged into one field). The bench fixture is a fixed mock
`IncomingRequestLike` — no real server is started and the bench
performs zero network I/O. Self-checks outside timing pin the
normalized result field by field against a hand-written expected
`RequestLike`, check that the parsed-trailers-object form produces
the identical result, that `rawTrailers` wins over a disagreeing
parsed object, and that a trailer-less message gains no `trailers`
field. In this run it measured ~133,836 ops/sec (~7.47 µs/op) —
the work is a handful of object allocations and string folds, so
run-to-run swings here are host contention (see the load note),
not code changes.

The `fromNodeRequest + verifyRequest (;tr trailer)` row is the
request-side mirror of the `fromNodeResponse` adapt+verify row:
one measured op adapts a Node-shaped incoming double (mixed-case
trailer name, so the pass also pays the adapter's lowercasing)
and verifies a signature covering `x-checksum;tr` alongside
`@method`/`@authority`/`@path`, asserting the adapted trailer
value and a passing verification on every pass. Self-checks
outside timing pin the negative halves once: a forged trailer
value reports `SIGNATURE_MISMATCH`, a signature received
without its trailers fails closed with
`SIGNATURE_BASE_BUILD_FAILED`, and a raw-trailers form beats a
stale parsed-trailers object. The bench fixture is a fixed mock
`IncomingRequestLike` — no real server is started and the bench
performs zero network I/O. In this run it measured ~6,436
ops/sec (~155.37 µs/op) — the same order as the same run's
`fromNodeResponse` adapt+verify row (~6,504 ops/sec), which is
the expected shape: both rows pay one ed25519 verification, and
the trailer row additionally pays the request adapter while the
response row pays the loopback capture it reuses.

The `fromNodeRequest + verifyAllLabels (;tr trailer, loopback, 2
labels)` row is the combination of the dual-label request row and
the single-label trailer row: a real loopback server receives one
dual-signed POST (trailer label covering `@method` +
`x-checksum;tr`, plain label covering `@method` only) whose
trailer travels as a genuine HTTP trailer (chunked request +
`addTrailers`, mixed-case name, so the pass also pays the
adapter's lowercasing and raw-trailer precedence). One measured
op re-adapts the captured live request and verifies both labels,
asserting both ok with their pinned keyids, the trailer label's
`x-checksum;tr` coverage, and the plain label not claiming
trailer coverage on every pass. Self-checks outside timing pin
the per-label isolation: a forged trailer fails only the trailer
label with `SIGNATURE_MISMATCH`, and a request received without
its trailers fails only the trailer label with
`SIGNATURE_BASE_BUILD_FAILED`, while the plain label still
verifies in both cases. In this run it measured ~3,308 ops/sec
(~302.28 µs/op) — between the same run's dual-label request row
(~2,877 ops/sec) and its dual-label response row (~3,385
ops/sec), the expected shape: two ed25519 verifications plus
the request adapter and the trailer normalization, with no
`@authority`/`@path`/`content-digest` components in the pinned
coverage.

The `fromFetchResponse (@status, loopback)` row is new: it measures
the fetch-API twin of the loopback `fromNodeResponse` adapt+verify
row — the response-side normalization and verification a `fetch()`
client runs on every gateway-signed settlement callback. A real
loopback server signs one 200 response covering `@status` only with
ed25519 (`created` pinned, verified at a fixed `now`), the bench
fetches it once with the global `fetch` and reads the body with
`arrayBuffer` outside timing, and one measured op re-adapts the
captured live `Response` with `fromFetchResponse` and verifies it
with `verifyRequest` requiring `@status`, asserting the adapted
status and a passing verification on every pass. No trailers are
involved: a fetch `Response` carries none, so this row covers
`@status` only, exactly as the `nodeHttpFetchResponse` test's
loopback case does. Self-checks outside timing pin the negative
halves once: a response without `status` fails fast with the
adapter's pinned message, and the same signed headers on a 500
response break the `@status` binding with a pinned
`SIGNATURE_MISMATCH`, so the response cannot be replayed as a
different status. In this run it measured ~2,493 ops/sec (~401.14
µs/op), against ~2,722 ops/sec (~367.37 µs/op) for the same run's
`fromNodeResponse` adapt+verify row — about 9% slower per op even
though the node row additionally binds the settlement trailer, the
expected shape: both rows pay one ed25519 verification over the
same fixture caliber, and the gap is the fetch adapter's `Headers`
normalization and status validation, not extra verification work.

The `fromFetchRequest + verifyRequest (inbound, gateway)` row is new: it measures the request-side mirror of the loopback `fromFetchResponse` adapt+verify row — the inbound normalization and verification a fetch-style gateway runs on every signed payment callback, and the twin of the `fromNodeRequest` adapt+verify row for the WinterCG / edge / undici shape. A real fetch `Request` is signed once outside timing with ed25519 (`created` pinned, verified at a fixed `now`), covering `@method` / `@authority` / `@path` / `@query` / `content-digest` / `x-forwarded-for` over a POST to the absolute payment URL with a port-bearing host, a multi-value `x-forwarded-for`, and a pinned sha-512 `content-digest` over the fixed charge body; one measured op re-adapts the same `Request` with `fromFetchRequest` and verifies it, asserting the hand-pinned normalization (method, verbatim URL with port and query, the five-header set with the offline-computed digest literal and the deterministic `signature-input` literal, the joined `x-forwarded-for`, no `trailers` field) and a passing verification with the pinned covered components on every pass. The adapter never consumes the request body, so reusing the one `Request` across passes is sound, the same reuse the `fromFetchResponse` row applies to its captured `Response`. Self-checks outside timing pin the negative halves once: a one-byte body tamper breaks the covered `content-digest` with `BODY_DIGEST_MISMATCH`, and an `ftp://` absolute URL fails fast with the adapter's pinned scheme error (cross-checked with `test/adapterScheme.test.ts`). In this run it measured 4,945 ops/sec (202.24 µs/op), against 6,166 ops/sec (162.18 µs/op) for the same run's `fromFetchResponse` row and 6,223 ops/sec (160.69 µs/op) for the same run's `fromNodeRequest + verifyRequest` row — about 20% slower per op than its fetch twin, the expected shape: this row covers six components including `@query` and a multi-value header against the response row's single `@status`, and pays the fetch `Headers` normalization plus the per-op shape assertions, while all three rows pay one ed25519 verification over the same fixture caliber. The bench performs zero network I/O and makes no wall-clock assertions (every verify instant is injected).

The `roundtrip` rows measure the per-curve JWK
export/import round trip a JWKS publisher pays when serializing a
key set and a verifier pays when loading one, for the shapes the
generic ed25519-only `exportPublicKeyJwk` does not cover. One
measured call exports a fixed public key with `exportPublicKeyJwk*`,
pushes the JWK through a JSON stringify/parse round trip (the wire
form a JWKS document travels in), and re-imports it with
`importPublicKeyJwk*`. The fixture caliber is fixed: one fresh key
pair per shape, generated once outside timing with the library's own
generators — P-256 / P-384 / P-521 via the `generateP*KeyPair`
helpers, RSA via `generateRsaPssKeyPair` (2048-bit modulus, the
library default; the RSA JWK carries no `alg`, so the one RSA row
serves both `rsa-pss-sha512` and `rsa-v1_5-sha256`). Self-checks
outside timing require the re-imported key's SPKI DER — produced by
node:crypto directly, independently of the JWK helpers — to equal
the original's byte-for-byte, for every shape. In this run the EC
rows landed at ~5,274 (P-256), ~3,078 (P-384) and ~4,045 (P-521)
ops/sec and RSA at ~5,288 ops/sec. No ordering across curves is
claimed from this one run — the per-call cost is
dominated by node:crypto's JWK import validation, whose relative
cost per curve should be re-measured on a quiet machine before
drawing conclusions.

The `JWK round-trip ed25519` row is new: it measures the same
round trip for the library's default algorithm, through the
generic `exportPublicKeyJwk` / `importPublicKeyJwk` pair — the
OKP JWK shape a JWKS document actually distributes for ed25519,
which the rows above (per-curve helpers) and the PEM row (the
other encoding of the same key) never timed. One measured call
exports one fixed ed25519 public key (pair generated once
outside timing), re-pins the exported JWK's shape item by item
(`kty` OKP, `crv` Ed25519, a non-empty `x`, and no private `d`
field) on every pass, pushes it through the JSON wire form and
re-imports it; outside timing, the re-imported public key must
verify a signature made with the original private key. In this
run it measured ~24,943 ops/sec (~40.09 µs/op) — cheaper per op
than the same run's PEM ed25519 row (~140.98 µs/op), which is
the expected shape: the PEM pass exports and re-imports both
keys and re-derives a thumbprint on every call, while this row
moves one public key in JSON form. The bench performs zero
network I/O and makes no wall-clock assertions.

The `JWK round-trip HMAC oct (HS256 + HS512)` row is new: it
measures the symmetric half of the same key-distribution story,
through `exportSymmetricKeyJwk` / `importSymmetricKeyJwk` — the
`oct` JWK shape a JWKS document distributes for an HMAC shared
secret, which the asymmetric rows above never timed. One
measured call round-trips two fixed secrets (32 bytes under
HS256, 64 bytes under HS512 — the per-use floors the exporters
enforce), re-pinning each exported JWK's shape item by item
(`kty` oct, a non-empty base64url `k`, the pinned `kid` and
`alg`, no `d` member) on every pass and comparing each
re-imported key's `k` against the exported one byte-for-byte;
outside timing, the re-imported HS256 key must complete a sign
→ verify over the shared fixture. In this run it measured
~72,005 ops/sec (13.89 µs/op) — about half the same run's
ed25519 JWK row (~143,551 ops/sec), which is the expected shape:
this row moves two secrets (one per HMAC use) with a JSON
stringify/parse each, against the ed25519 row's single public
key, and both stay far cheaper than the same run's PEM ed25519
row (~6,708 ops/sec), which exports and re-imports two keys in
PEM form. The bench performs zero network I/O and makes no
wall-clock assertions.

The `importPrivateKeyJwk (ed25519 + P-256)` row is new: it measures
the private-key side of JWK key loading — the import a gateway pays
when a rotated signing key arrives as a private JWK, which the public-
key round-trip rows above never timed. One measured call imports two
fixed private JWKs (ed25519 via `exportPrivateKeyJwk`, P-256 via
`exportPrivateKeyJwkP256`, each pushed through the JSON wire form),
re-pinning on every pass that both re-imported keys are private keys
of the pinned type and curve; outside timing, each re-imported key's
PKCS#8 DER must equal the original's byte-for-byte, and the wrong-
curve export/import rejections are pinned. In this run it measured
~8,929 ops/sec (~112.00 µs/op) — about 2.9× the same run's P-256
public round-trip row (~26,180 ops/sec, ~38.20 µs/op), which is the
expected shape: the import row builds two private KeyObjects (private-
key construction costs more than the public-key import inside the
round-trip row) against the round-trip row's single public key. The
P-256 private export row next to it, `exportPrivateKeyJwkP256
(P-256)`, measures the other half — one fixed P-256 private key
exported per call, re-pinned against the deterministic exported JWK on
every pass, with the wrong-curve export rejections pinned outside
timing — and in this run it measured ~79,044 ops/sec (~12.65 µs/op),
about a third of the same run's P-256 public round-trip row, which is
the expected shape: the export alone skips the JSON stringify/parse
plus the import the round trip also pays. The three key self-
description rows measure the helpers a gateway calls when it names a
key in a configuration error or picks an algorithm from a key's shape
— `describeKey`, `inferAlgFromKeyShape` and `algMatchesKeyShape`, each
over one fixed key of the six supported shapes (ed25519, P-256, P-384,
P-521, RSA-2048, a 32-byte HMAC secret), re-pinning hand-written
descriptions, algorithms and a true/false match matrix on every pass,
with the unmappable-shape inference rejection and the unknown-
algorithm non-match pinned outside timing. In this run they measured
~191,331 ops/sec (~5.23 µs/op), ~211,697 ops/sec (~4.72 µs/op) and
~125,806 ops/sec (~7.95 µs/op) — far cheaper than any cryptography row
in the table, which is the expected shape: all three are pure property
reads and string building with no crypto.
The bench performs zero network I/O and makes no wall-clock
assertions.

The `buildSignatureBase` row is new: it measures the pure
string-building step every sign and verify pays before any
cryptography runs — resolving the covered components of the
shared fixture request and serializing the `@signature-params`
line — isolated so the base-building share of a sign/verify
number is visible apart from the algorithm cost it is normally
bundled into. The covered set is the fixed four components named
in the bench header (`@method @authority @path content-digest`),
the request is the shared fixture (with its `content-digest`
header carrying the pinned sha-512 wire value of the fixture
body), and the parameters are fixed (`created=1700000000`,
`keyid="bench-key"`, `alg="ed25519"` — no wall clock). The bench
self-checks outside timing that the built base equals a
hand-written expected base text byte-for-byte, written out
literally from the RFC 9421 §2.5 rules in the same hand-pinned
style as the test suite's golden vector — never derived from
`buildSignatureBase` at bench time — and re-pins the full text on
every measured call. In this run it measured ~32,858 ops/sec
(~30.43 µs/op) — about 51% of the same run's hmac-sha256 sign
per-op time (~59.90 µs/op) and about 13% of an ed25519 sign
(~230.14 µs/op). The two rows were measured at different moments
under shared-host contention (see the load note), so no precise
share is claimed from this run; the expected shape is that base
building is a real minority share of an asymmetric sign, while
for a cheap MAC sign it is a comparable fixed cost. The bench
performs zero network I/O and makes no
wall-clock assertions.

The `signRequest (ed25519, end-to-end)` row is new: it measures
one complete `signRequest` call over the shared fixture — base
building, the ed25519 cryptography and the `signature-input` /
`signature` header serialization together — the total a signer
pays per request, as its own checked row. The per-algorithm
scenario rows at the top of the table also time `signRequest`,
but they discard the output unchecked; this row's fixture is
fixed (`created=1700000000`, `keyid="bench-key"`,
`alg="ed25519"`, one ed25519 key pair generated once outside
timing — no wall clock) and every measured pass re-pins the
output shape: both signature headers present, the full
`signature-input` value and the single label `sig1` equal to
hand-written expectations, the `content-digest` header equal
to the pinned fixture digest, and the signature a single
member decoding to 64 bytes. Outside timing the bench asserts
exhaustively that the signed request verifies with the pinned
identity (label / keyid / alg) and that the same request with
its body tampered by one byte (amount 100 -> 101) is rejected
with `BODY_DIGEST_MISMATCH`. In this run it measured ~11,851
ops/sec (~84.38 µs/op) — faster per op than the same run's
scenario `ed25519` sign row (~207.45 µs/op), which is not an
ordering claim: the two rows were measured at different
moments under shared-host contention (see the load note), and
the scenario row's loop is the older unchecked shape. No key
or signature bytes are printed. The bench performs zero
network I/O and makes no wall-clock assertions.

The `signRequest alg infer (6 key shapes)` row is new: it measures the sign-side cost of `alg: "infer"` — one measured pass signs the shared fixture once per supported key shape (secret, ed25519, P-256, P-384, P-521, RSA) with the algorithm derived from the key instead of named, re-pinning the wire `alg` in `signature-input` against the hand-pinned expectation on every pass, so the row prices the inference branch plus six full signs, not the mapping alone (the `inferAlgFromKeyShape` row times the mapping by itself). Outside timing the bench pins the fail-closed half (a secp256k1 key throws the pinned cannot-infer configuration error), the wire-equality half for the deterministic algorithms (the inferred `signature-input` and `signature` bytes equal the explicit-alg bytes with the same key for ed25519 and hmac-sha256; ECDSA and RSA-PSS randomize their signatures, so byte equality is not pinned for them), and the verify half (every shape's inferred signing verifies under the matching key with the inferred algorithm). In this run it measured 186.8 ops/sec (5352.14 µs/op) — about 74x slower per op than the same run's single-sign end-to-end row (13,921 ops/sec), which is the expected shape: one pass performs six signs, dominated by the P-521 (~3131 µs) and P-384 (~1336 µs) signs in the same run, whose per-algorithm rows sum to ~5220 µs against this row's ~5352 µs, the remainder being the six per-pass wire-`alg` self-checks. The host was loaded during this run (the same run's scenario `ed25519` sign row lands at 8,874 ops/sec against its 14,033 table value), so treat the absolute number as a loaded-host figure and the shape as the signal. The bench performs zero network I/O and makes no wall-clock assertions.

The `signResponse alg infer (6 key shapes)` row is new: it measures the sign-side cost of `alg: "infer"` on the response side — one measured pass signs the shared 200 JSON settlement response once per supported key shape (secret, ed25519, P-256, P-384, P-521, RSA) with the algorithm derived from the key instead of named, re-pinning the wire `alg` in `signature-input` against the hand-pinned expectation on every pass, so the row prices the inference branch plus six full signs, not the mapping alone (the `inferAlgFromKeyShape` row times the mapping by itself). Outside timing the bench pins the fail-closed half (a secp256k1 key throws the pinned cannot-infer configuration error — note the message keeps the shared core's `signRequest:` prefix even through the response wrapper, because `signResponse` delegates to `signRequestCore`), the wire-equality half for the deterministic algorithms (the inferred `signature-input` and `signature` bytes equal the explicit-alg bytes with the same key for ed25519 and hmac-sha256; ECDSA and RSA-PSS randomize their signatures, so byte equality is not pinned for them), and the verify half (every shape's inferred signing verifies under the matching key with the inferred algorithm). In this run it measured 134.3 ops/sec (7448.62 µs/op) — about 110x slower per op than the same run's single-sign response row (14,734 ops/sec), which is the expected shape: one pass performs six signs, dominated by the P-521 (~3416 µs) and P-384 (~1628 µs) signs in the same run (the six per-algorithm rows sum to ~6717 µs against this row's ~7449 µs; the per-algorithm rows are separate measurements, so the two totals track the shape rather than matching exactly), plus the six per-pass wire-`alg` self-checks and the `@status` shape pin. The same run's request-side infer row landed at 159.2 ops/sec (6281.12 µs/op) against its 186.8 table value, so absolute cross-row comparisons within this run are load-sensitive and the shape is the signal. The bench performs zero network I/O and makes no wall-clock assertions.

The `parse` rows are new: they measure the three standalone
parsers a gateway pre-screen calls directly, isolated from the
end-to-end `verifyRequest` paths that bundle them with base
building and cryptography — `listSignatureLabels` (splitting the
member labels), `parseSignatureInput` (one member's covered
components and parameters) and `parseSignatureField` (one
member's raw signature bytes), each reported as its own row over
a fixed dual-label fixture written out literally in the bench:
a `merchant` member covering
`@method @authority @path content-digest` (created, keyid, alg and
nonce parameters) and a `gateway` member covering
`@method @authority content-type` (created, expires, keyid and
alg), with signature members carrying 16 sequential bytes and
the 11 ASCII bytes `hello-world` respectively (fixture values
only — the parsers decode, they never verify). The bench
self-checks outside timing that both members parse to the
hand-pinned shapes — label list, component lists, every
parameter, both decoded byte strings — and that a hand-pinned
malformed set (empty/trailing-empty label lists, an unknown
label, an unterminated or missing inner list, and signature
members with no `:base64:` shape) all throw; every measured call
re-pins the core of its result. In this run
`parseSignatureInput` was the most expensive of the three
(~63,011 ops/sec, ~15.87 µs/op), `listSignatureLabels` landed at
~141,770 ops/sec (~7.05 µs/op) and `parseSignatureField` at
~337,496 ops/sec (~2.96 µs/op) — together the whole
pre-screen parse of one member costs roughly 26 µs, about 7% of
an ed25519 verify in the same run (~397.48 µs/op), so for a gateway
the parsing itself is not the bottleneck; the cryptography is.
The bench performs zero network I/O and makes no wall-clock
assertions.

The `canon` row is new: it measures
`canonicalizeStructuredFieldValue` — the parse-then-strictly-
reserialize step every `;sf` covered component pays on the signer
and the verifier — isolated from the end-to-end `;sf` verify path
that bundles it with base building and cryptography. One measured
op is one pass over a fixed six-value corpus (6 canonicalizations
per op) covering the three shapes the function tries: a Dictionary
with a Decimal member (`1.5` reserializes as `1.500`, the
three-fraction-digit rule), a Dictionary with member parameters
and an Inner List under sloppy wire spacing, a List of two
Strings, a lone Decimal Item, a lone Integer Item with leading
zeros (`007` reserializes as `7`), and a Dictionary member holding
a Byte Sequence with a Boolean parameter (base64 re-encoded
canonically). Every expected serialization is hand-pinned in the
bench from the RFC 8941 §4 rules (matching the values pinned
independently in the `;sf` test suite) — never derived from the
implementation at bench time — and every measured pass re-pins
every entry's result. In this run it measured ~6,195 ops/sec
(~161.42 µs/op for the six-value pass, roughly 27 µs per value):
among the most expensive pure-string passes in this table, which
is the honest cost of parsing a value as up to three Structured
Field types and reserializing it strictly. The bench performs
zero network I/O and makes no wall-clock assertions.

The `extract` row is new: it measures
`serializeDictionaryMemberValue` — the single-member extraction
every `;key` covered component pays on the signer and the
verifier — isolated from the end-to-end `;key` verify path and
from the whole-value `canon` path above. One measured op is one
pass over a fixed six-key set against one fixed multi-member
Dictionary value (6 extractions per op), and every extraction
re-parses the whole Dictionary — the function has no incremental
API, so that re-parse is the honest per-member cost a gateway
pays per `;key` component. The key set covers an Integer member,
a member carrying parameters (`2;x=1;y=2` — parameters stay
attached to the extracted value), a Decimal member (`1.500`),
a Byte Sequence member with a Boolean parameter
(`:aGVsbG8=:;x=?0`), an Inner List member (`(a b c)`) and a bare
key (`?1` — a Boolean-true member serializes without its key,
per RFC 9421 §2.1.2.1.2). Every expected serialization is
hand-pinned in the bench from the RFC 8941 §4.1.2 rules
(matching the values pinned independently in the `;key` and
`;sf` test suites) — never derived from the implementation at
bench time — every measured pass re-pins every entry's result,
and a missing key must throw "not present", asserted outside
timing. In this run it measured ~9,782 ops/sec (~102.22 µs/op
for the six-key pass, roughly 17 µs per extraction): in this
run its pass landed below the whole-value canonicalization
pass in the same run (~161.42 µs/op), even though it reserializes
only one member — it still parses them all, and the two rows
were measured at different moments, so no per-pass ordering
between them is claimed from this run. The bench performs zero
network I/O and makes no wall-clock assertions.

The `serialize` row is new: it measures
`serializeSignatureParams` — the inner-list-plus-parameters
serialization every sign and verify pays before any
cryptography runs — isolated from the `buildSignatureBase`
row above, whose cost bundles it with resolving every covered
component's value. One measured op is one pass over a fixed
five-case corpus (5 serializations per op) spanning zero to
four covered components: an empty component list carrying
exactly the RFC 9421 §B.2.1 parameters, the shared four
components with created + keyid + alg, the same four with all
six parameters set (created, expires, keyid, alg, nonce, tag),
four parameterized component ids (`;req`, `;tr`, `;name=`,
`;key=`), and a nonce whose quote and backslash characters
must serialize escaped. Every expected string is hand-pinned
in the bench from the serializer's contract (matching values
pinned independently in the Appendix B, golden, parameterized-
component and nonce test suites) — never derived from the
implementation at bench time — and every measured pass
re-pins every case's result. In this run it measured
~20,483 ops/sec (~48.82 µs/op for the five-case pass, roughly
10 µs per case): the five-case pass landed well above one
`buildSignatureBase` call in the same run (~30.43 µs/op) —
the two rows were measured at different moments under
shared-host contention (see the load note), so no per-case
versus per-base ordering is claimed from this run. The bench
performs zero network I/O and makes no wall-clock assertions.

The `generate` row is new: it measures `generateNonce` — the
nonce generation an anti-replay signer pays on every request
before signing — as one pass over the two fixed byte tiers
(one generation per tier per measured op): the default 16
bytes (128 bits, exercised through the no-argument default)
and 32 bytes (256 bits). The random source is the system
CSPRNG (`node:crypto` `randomBytes`), so the numbers include
entropy-source cost, not just the base64url encoding. The
bench self-checks morphology only, on every measured call —
exact length (22 characters for 16 bytes, 43 for 32, the
lengths pinned in the generateNonce test) and the
base64url-only character set — and never a specific value:
the output is random by design, and that randomness comes
only from the function under test itself. In this run it
measured ~44,894 ops/sec (~22.27 µs/op for the two-generation
pass, roughly 11 µs per generation) — the CSPRNG draw plus
the base64url encoding, at this run's shared-host contention
level (see the load note). The bench performs
zero network I/O and makes no wall-clock assertions.

The `generate` row for `generateHmacSecret` is new: it measures
the fresh-secret provisioning a webhook issuer pays when it mints
or rotates an HMAC signing secret — one pass over the two default
tiers (one generation per tier per measured op): the `hmac-sha256`
32-byte default, exercised through the no-argument default, and
the `hmac-sha512` 64-byte default. The random source is the system
CSPRNG (`node:crypto` `randomBytes`), so the numbers include
entropy-source cost plus the per-algorithm floor check the
generator reuses from the sign/verify side. The bench self-checks
shape only, on every measured call — a Buffer of exactly the pinned
length (32 / 64) — and never a specific value: the output is random
by design, and that randomness comes only from the function under
test itself. Outside timing it pins the explicit-length half (a
64-byte `hmac-sha256` secret keeps exactly 64 bytes), the freshness
half (two consecutive draws differ in bytes for each algorithm), and
the below-floor half (an explicit 16-byte length throws with the
exact `assertHmacSecretLength` wording the sign/verify side uses
for a weak key). In this run it measured ~116,505 ops/sec (~8.58
µs/op for the two-generation pass, roughly 4.3 µs per generation) —
about 2.1x the same run's `generateNonce` row (~54,640 ops/sec,
~18.30 µs/op), the expected shape: the secret row pays two CSPRNG
draws and a floor check but no base64url encoding, while the nonce
row pays its draws plus encoding. The bench performs zero network
I/O and makes no wall-clock assertions.

The `generate` row for `generateKeyPairs` is new: it measures the
key-pair provisioning a signer pays when it mints a fresh signing key
for issuance or rotation — one pass over the two named tiers (one
generation per tier per measured op): `generateEd25519KeyPair` (the
default signing key for new deployments) and `generateP256KeyPair`
(the `ecdsa-p256-sha256` curve). The random source is the system
CSPRNG (`node:crypto` `generateKeyPairSync`), so the numbers include
entropy-source cost. The bench self-checks shape only, on every
measured call — the public-key JWK `kty` / `crv` verbatim (`OKP` /
`Ed25519`, `EC` / `P-256`) — and freshness against the previous
generation of the same tier (public coordinates differ), and never a
specific value: the output is random by design, and that randomness
comes only from the function under test itself. Outside timing it pins
the P-384 / P-521 half (two consecutive generations of each differ in
public coordinates with `kty` / `crv` pinned `EC` / `P-384` and `EC` /
`P-521`). The two RSA generators are deliberately not timed: a single
RSA-2048 generation costs on the order of a few hundred milliseconds
(a three-sample probe on this host averaged ~260 ms per key), so 3000
timed iterations would take on the order of ten minutes per generator.
In this run it measured ~8,862 ops/sec (~112.84 µs/op for the
two-generation pass, roughly 56 µs per generation) — about 16x the
same run's `JWK round-trip ed25519` row (~144,699 ops/sec, ~6.91
µs/op), the expected shape: the generation row mints fresh key
material while the round-trip row only re-exports keys that already
exist. The bench performs zero network I/O and makes no wall-clock
assertions.

The `verify` / `throw` rows for `verifyRequestOrThrow` are new:
they measure the throwing wrapper a middleware-style caller
actually uses, reported as two separate rows over a fixed
ed25519 fixture (one key pair generated outside timing,
`created` pinned, verified at a fixed `now` — no wall clock).
The valid row is the success path: the same `verifyRequest`
work plus result unwrapping, self-checked on every measured
call to return label `sig1`, keyid `bench-key` and alg
`ed25519`. The tampered row is the failure path over the same
request with the first signature byte flipped (the tamper
construction pinned in the verify-errors test): every measured
call must catch a `VerifyError` — asserted via `isVerifyError` —
carrying the pinned code `SIGNATURE_MISMATCH` written as a
literal in the bench, and the throw count afterwards must equal
warmup + timed iterations exactly, so the row prices exception
construction and carrying the machine-readable code, not just
the failed cryptography. In this run the valid row measured
~2,240 ops/sec (~446.42 µs/op) and the tampered row ~2,661 ops/sec
(~375.78 µs/op): the two rows landed in the same range in this
run, the tampered row faster in this run despite — or rather
including — the extra exception construction (the two rows
were measured at different moments under shared-host
contention), and both landed
close to the result-style ed25519 verify row (~397.48 µs/op)
in the same run — the wrapper adds no cryptography, so no
cross-row ordering beyond that is claimed.
The bench performs zero network I/O and makes no
wall-clock assertions.

The `lookup` row is new: it measures `getHeader` and
`getHeaderRaw` — the case-insensitive header lookup every
covered-component resolution pays on the signer and the
verifier — isolated from the end-to-end paths and from the
`buildSignatureBase` row above, whose cost bundles one such
lookup per covered component with the base serialization.
One measured op is one pass over a fixed nine-name lookup set
against one fixed multi-header fixture (9 names × both
helpers = 18 lookups per op): mixed-case single strings, a
duplicated header name under two casings (`Host` first, a
shadowed lowercase `host` second — the first match in
insertion order must win), and two multi-value fields whose
elements carry padding whitespace, on which the two helpers
must differ — `getHeader` trims each element and joins with
", " (the canonical form), `getHeaderRaw` joins the raw
elements untrimmed (the form a `;bs` component binds) — while
a padded single string passes through verbatim in both forms.
Every expected value is hand-pinned in the bench from the two
helpers' documented contracts — never derived from the
helpers at bench time — every measured pass re-pins every
lookup's result for both helpers, and the missing /
undefined-valued names (three absent names plus one present
with an `undefined` value, all returning `undefined` from
both helpers) are asserted outside timing. In this run it
measured ~76,753 ops/sec (~13.03 µs/op for the 18-lookup pass,
roughly 0.72 µs per lookup) — in this run the pass landed
below the same run's `buildSignatureBase` row (~30.43 µs/op
for four components): the two rows were measured at different
moments under shared-host contention (see the load note), so
no ordering between the scan-and-fold and base building is
claimed from this run. The bench performs zero network I/O and makes no
wall-clock assertions.

The `join` row is new: it measures `joinHeaderValues` — the
multi-value header combination every canonical lookup,
signer-side fold and Node-adapter fold pays for a repeated
header field — isolated from the `lookup` row above, whose
cost bundles it with the case-insensitive scan. One measured
op is one pass over a fixed nine-case corpus (9 combinations
per op) spanning an empty array, a single padded value, plain
and whitespace-padded multi-value arrays (spaces and tabs),
and empty-element cases: a lone empty string, two
whitespace-only elements, an empty element in the middle of
real values, and an empty first element. Empty elements are
not dropped — each element is trimmed and the results are
joined with ", ", so an empty element still contributes its
separator (["a", "", "b"] combines to "a, , b"), because
dropping it would canonicalize two different wire shapes onto
one signature base. Every expected combination is hand-pinned
in the bench from the helper's documented contract (the
non-empty pins match the values pinned independently in the
multi-value-header test suite) — never derived from
`joinHeaderValues` at bench time — and every measured pass
re-pins every case's result. In this run it measured
~212,430 ops/sec (~4.71 µs/op for the nine-case pass, roughly
0.52 µs per combination) — a trim and a join per element,
with no scan and no parsing; its per-pass cost landed below
the `lookup` pass in this run, and no ordering
between the two header rows is claimed from it. The bench
performs zero network I/O and makes no wall-clock assertions.

The `identify` row is new: it measures `contentDigestAlgOf`
— the digest-algorithm identification a signer appending a
second signature pays to pin itself to the existing wire
Content-Digest value — isolated from the `digest` rows
above, whose cost is hashing, and from the end-to-end
`addSignature` path that bundles it. One measured op is one
pass over a fixed ten-case corpus (10 identifications per
op): both emittable algorithms alone (the pinned wire values
of the shared fixture body), mixed two-algorithm values in
both orders, unknown algorithms (sha-1, sha-384), and
malformed shapes (an uppercase prefix, a leading space, a
bare algorithm name with no `=`, and the empty string). The
helper reads only the prefix before the first `=`, so a
mixed value resolves to its first entry — sha-512-first to
`sha-512`, sha-256-first to `sha-256` — which is the
signer-side pinning contract, not the verifier's body check
(that scans the whole value and prefers sha-512 when both
are present). Every unknown or malformed case must return
`undefined`, the fail-closed shape a caller turns into an
explicit rejection. Every expected result is hand-pinned in
the bench from the helper's documented contract (the sha-1
pin matches the rejection the contentDigestAlg test suite
pins for a header this library cannot emit) — never derived
from `contentDigestAlgOf` at bench time — the corpus is
self-checked outside timing first, and every measured pass
re-pins every case's result. In this run it measured
~494,055 ops/sec (~2.02 µs/op for the ten-case pass,
roughly 0.20 µs per identification) — a prefix scan and a
pair of string comparisons, far cheaper than the hashing it
precedes, which is the expected shape. The bench performs
zero network I/O and makes no wall-clock assertions.

The first `guard` row is new: it measures `assertHmacSecretLength`
— the per-algorithm HMAC secret-length guard every HMAC
sign/verify pays before any MAC runs (RFC 2104: the key
SHOULD be at least as long as the hash output, so
hmac-sha256 requires at least 32 bytes and hmac-sha512 at
least 64) — isolated from the HMAC sign/verify rows above,
whose cost bundles it with the MAC itself. One measured op
is one pass over a fixed ten-case corpus (10 guard checks
per op): for each algorithm an empty secret, one byte below
its floor (31 / 63 bytes), exactly at its floor (32 / 64
bytes), and far above it (128 bytes), plus the
cross-algorithm contrast — a 63-byte secret passes for
hmac-sha256, and a 32-byte secret that passes for
hmac-sha256 is rejected for hmac-sha512, because the floor
is paired with the algorithm, never shared. Six of the ten
cases throw and are caught inside the measured pass, so the
fail-closed rejection (including exception construction) is
part of the steady state a caller pays. Every expected
pass/throw outcome, including the exact floor and byte
count in each throw message, is hand-pinned in the bench
from the guard's documented contract (matching the messages
the keyLength and hmacSha512 test suites pin independently)
— never derived from `assertHmacSecretLength` at bench
time — the corpus is self-checked exhaustively outside
timing first, and every measured pass re-pins every case's
outcome. The secrets are built once at bench start from a
fixed fill; only their lengths matter. In this run it
measured ~7,745 ops/sec (~129.12 µs/op for the ten-case pass,
roughly 12.9 µs per check) — a per-check cost dominated by
the six throwing cases' exception construction, not the
length comparison itself, which is the expected shape for a
fail-closed guard whose passing path is a single integer
comparison. The bench performs zero network I/O and makes
no wall-clock assertions.

The second `guard` row is new: it measures
`assertRsaModulusLength` — the RSA modulus-length guard
every `rsa-v1_5-sha256` sign/verify pays before any RSA
operation runs (the modulus must be at least
`MIN_RSA_MODULUS_BITS` = 2048 bits, and the key must be an
RSA key at all) — isolated from the RSA sign/verify rows
above, whose cost bundles it with the RSA operation itself.
One measured op is one pass over a fixed seven-case corpus
(7 guard checks per op): a 2048-bit RSA public and private
key at exactly the floor (both pass), a 1024-bit RSA public
and private key below the floor (both throw the pinned
"must be at least 2048 bits, got 1024 bits" message the
rsaV15 suite pins for the same weak pair on both sides),
and three wrong-shape keys — an ed25519 public key, a
P-256 public key and a symmetric secret — each throwing
the pinned expected-an-RSA-key message for its shape.
Five of the seven cases throw and are caught inside the
measured pass, so the fail-closed rejection (including
exception construction) is part of the steady state a
caller pays. Every expected pass/throw outcome, including
the exact full throw message under the bench's fixed
caller context, is hand-pinned in the bench from the
guard's documented contract — never derived from
`assertRsaModulusLength` at bench time — the corpus is
self-checked exhaustively outside timing first, and every
measured pass re-pins every case's outcome. All keys are
generated once at bench start; the timed region generates
no keys. In this run it measured ~7,174 ops/sec
(~139.38 µs/op for the seven-case pass, roughly 19.9 µs per
check) — a per-check cost dominated by the five throwing
cases' exception construction, not the type and modulus
comparisons themselves, which is the expected shape for a
fail-closed guard whose passing path is a key-type check
plus a single integer comparison. The bench performs zero
network I/O and makes no wall-clock assertions.

The third `guard` row is new: it measures
`assertContentDigestAlg` — the content-digest algorithm
guard every sign/verify that selects a digest algorithm
pays before any hashing runs (only `sha-512` and
`sha-256` can be emitted; anything else is a caller
configuration error, never a verification failure) —
isolated from the `digest` rows above, whose cost is
hashing, and from the sign/verify rows that bundle it.
One measured op is one pass over a fixed ten-case corpus
(10 guard checks per op): the two emittable algorithms
(both pass), unknown algorithms (`sha-1` and `md5`, both
throw), the empty string (throws), two wrong-case
spellings (`SHA-512` and `Sha-256`, both throw — the
comparison is exact and case-sensitive), a trailing-space
spelling (`sha-512 `, throws — no trimming), and the
non-string values `undefined` and `null` (both throw).
Eight of the ten cases throw and are caught inside the
measured pass, so the fail-closed rejection (including
exception construction) is part of the steady state a
caller pays. Every expected pass/throw outcome, including
the exact full throw message for each case, is
hand-pinned in the bench from the guard's documented
contract (matching the rejections the contentDigestAlg
test suite pins for `sha-1`, `md5` and the empty string)
— never derived from `assertContentDigestAlg` at bench
time — the corpus is self-checked exhaustively outside
timing first, and every measured pass re-pins every
case's outcome. In this run it measured ~15,196 ops/sec
(~65.81 µs/op for the ten-case pass, roughly 6.6 µs per
check) — a per-check cost dominated by the eight throwing
cases' exception construction, not the two string
comparisons themselves, which is the expected shape for
a fail-closed guard whose passing path is two exact
comparisons. The bench performs zero network I/O and
makes no wall-clock assertions.

The second `serialize` row is new: it measures
`signatureInputValue` — the full `Signature-Input` field
value a signer builds once per label (`label=` plus the
serialized inner list and parameters) — isolated from the
`serializeSignatureParams` row above, which measures the
same serialization without the label prefix, and from the
sign rows that bundle it with base building and
cryptography. One measured op is one pass over a fixed
four-case corpus (4 value builds per op): a bare
single-component value with an empty parameter set (the
value renders as the bare inner list — this function
builds a value, it does not look one up, so there is no
missing-label / undefined outcome to pin), the shared
four components under the label `sig1` with created +
keyid + alg, a second label, `merchant`, over the same
four components with all six parameters set, and a
`gateway` value with parameterized component ids
(`;req`, `;key="b"`) and a nonce whose quote and backslash
must serialize escaped. Every expected string is
hand-pinned in the bench from the function's contract
(matching values pinned independently in the golden,
multi-label and nonce test suites) — never derived from
`signatureInputValue` at bench time — every measured pass
re-pins every case's result, and the dual-label join of
the golden and merchant values (joined with ", ", the
merge the multi-label tests build from two such outputs)
is asserted outside timing against a hand-pinned full
header literal. In this run it measured ~32,736 ops/sec
(~30.55 µs/op for the four-case pass, roughly 7.6 µs per
case) — its per-case cost landed below the
`serializeSignatureParams` per-case cost in the same run
(~10 µs), but the two corpora differ in composition (this
one includes the bare minimal case), so no ordering
between the two `serialize` rows is claimed from this
run. The bench performs zero network I/O and makes no
wall-clock assertions.

The second `resolve` row is new: it measures
`resolveComponent` — the per-component resolution every
sign and verify pays once per covered component, turning
one component identifier into the exact value its
signature-base line carries — isolated from the
`buildSignatureBase` row above, which bundles it with
the `@signature-params` serialization, and from the
`JwksKeyStore.resolve` row, which is key resolution, not
component resolution. One measured op is one pass over a
fixed eighteen-case corpus (18 resolutions per op): ten
derived components (`@method`, `@scheme`, `@authority`,
`@path`, `@query`, `@request-target`, `@target-uri`,
`@query-param;name="amount"`, `@created` and `@status`),
two plain header fields (`content-type` and the pinned
`content-digest` — the shape the CLI demo's resolution
segment presents, widened here with the forms the demo
does not cover), and six parameterized forms
(`x-charge-ref;bs` binding the raw bytes including a
trailing space, `example-dict;sf` strictly re-serializing
a sloppily-spaced dictionary, `x-dict;key="b"` extracting
one member, `x-checksum;tr` resolving from the trailers
rather than the same-named header, and `@method;req` /
`x-charge-id;req` resolving against the associated
request). Every expected value is hand-pinned in the
bench from the resolver's contract, cross-checked
against the values the demo segment and the bs / sf /
key / tr / req / query-param test suites pin
independently — never derived from `resolveComponent`
at bench time — the corpus is self-checked exhaustively
outside timing first, every measured pass re-pins every
case's value, and the unsupported-parameter rejection
(the demo's pinned `;zz` shape, exact message) is
asserted outside timing, so the measured steady state
is successful resolutions only. In this run it measured
~11,556 ops/sec (~86.54 µs/op for the eighteen-case
pass, roughly 4.8 µs per resolution) — a per-resolution
cost dominated by the parameterized forms' parsing and
re-serialization, not the derived components' string
reads, which is the expected shape for a resolver whose
plain path is a URL parse plus a header lookup. The
bench performs zero network I/O and makes no
wall-clock assertions.

The `verifyRequest requireCreated` row is new: it measures
`verifyRequest` with the opt-in `requireCreated` — the
created-presence form a receiver uses to refuse signatures
with no bounded age, which the existing verify rows never
timed (they set no requirement, so the post-cryptographic
`created === undefined` presence check was never a measured
cost). One measured op verifies a hand-built no-`created`
ed25519 signature (minted outside timing with
`buildSignatureBase` + `signatureInputValue` + a raw
ed25519 sign, because `signRequest` always emits `created`)
with `requireCreated: true` at an injected `now`, and
re-pins on every pass that the result is exactly
`MISSING_CREATED` with the pinned reason — the measured
steady state is the rejecting path, unlike the
accepting-path verify rows. Outside timing the bench also
pins the other halves of the contract: the same
no-`created` signature still verifies with the option
unset (the requirement is opt-in), a dated `signRequest`
fixture verifies under `requireCreated: true`, and a
forged (tampered signature bytes) no-`created` signature
returns `SIGNATURE_MISMATCH`, because the cryptographic
check runs before the presence check — so a forgery is
never mistaken for a policy violation. In this run it
measured ~4,915 ops/sec (~203.48 µs/op) — the same order
as an ed25519 verify on this host class, which is the
expected shape: the row exists so the created-presence
form has a checked steady-state number of its own, not
because one presence comparison moves the needle. The
bench performs zero network I/O and makes no
wall-clock assertions (every verify instant is
injected).

The `verifyRequest expectedTag` row is new: it measures
`verifyRequest` with the opt-in `expectedTag` — the
application-tag-pinning form a receiver uses for
cross-protocol replay protection (RFC 9421 §2.3), which
the existing verify rows never timed (they set no
expectation, so the post-cryptographic tag comparison
was never a measured cost). One measured op verifies one
pinned ed25519 fixture (signed outside timing over the
shared fixture with `created` pinned at 1700000000 and
`tag` pinned to `"payment-webhook-v1"`) with the matching
`expectedTag` at an injected `now` equal to `created`,
and re-pins on every pass that the result is ok and the
returned `tag` equals the pinned value. Outside timing
the bench also pins the other halves of the contract:
the same signature under a different `expectedTag`
returns exactly `TAG_MISMATCH` with the pinned reason
`tag mismatch: expected "refund-webhook-v1", got
"payment-webhook-v1"`, a fixture signed with no `tag` at
all returns `TAG_MISMATCH` with the pinned `got no tag`
reason shape, and the same tagged signature still
verifies with the option unset, because the requirement
is opt-in. In this run it measured ~4,977 ops/sec
(~200.94 µs/op) — the same order as the same run's
static-key ed25519 verify (~205.72 µs/op), which is the
expected shape: the row exists so the tag-pinning form
has a checked steady-state number of its own, not
because one string comparison moves the needle. The
bench performs zero network I/O and makes no
wall-clock assertions (every verify instant is
injected).

The `verifyRequest replayCache` row is new: it measures
`verifyRequest` with the opt-in `replayCache` — the
replay-defense form a receiver uses to refuse an
already-seen request (RFC 9421 nonce replay protection),
which the existing verify rows never timed (they pass
no cache, so the post-cryptographic cache consultation
was never a measured cost). One measured op verifies
one pinned ed25519 fixture (signed outside timing over
the shared fixture with `created` pinned at 1700000000
and `nonce` pinned to `"bench-replay-nonce-1"`) twice
against a fresh `ReplayCache` sharing the injected
`now` of 1700000000: the first verify records the
nonce and is ok, the second is rejected with exactly
the pinned `NONCE_REPLAY` code and reason
`nonce replay detected: "bench-replay-nonce-1" was
already seen`. Outside timing the bench also pins the
other halves of the contract: without a cache the
same fixture verifies twice (replay defense is
opt-in), a nonce-less signature verifies twice under
a cache (nonce-less signatures bypass the cache
entirely), and a forged signature (signature bytes
tampered) returns `SIGNATURE_MISMATCH` without
polluting the cache — the cryptographic check runs
before the cache consultation, so the unmodified
fixture still verifies (and is then replay-rejected)
afterwards. In this run it measured ~1,780 ops/sec
(~561.89 µs/op) — slower than the same run's plain
ed25519 verify row, which is the expected shape: one
measured op performs two full verifications plus a
cache allocation, and the row exists so the
replay-defense form has a checked steady-state number
of its own. The bench performs zero network I/O and
makes no wall-clock assertions (every verify instant
is injected).

The `verifyRequest custom NonceStore (2 keyids)` row is new: it measures
`verifyRequest` with a caller-supplied `NonceStore` — the
scoped accepting path a multi-tenant gateway pays when
its nonce store is its own (shared storage behind the
`NonceStore` interface) rather than the built-in
`ReplayCache`, which the existing rows never timed
(they pass either no store or the built-in cache, so
the per-scope lookup a custom store performs was never
a measured cost). One measured op verifies two pinned
ed25519 fixtures against a fresh `Map`-backed store:
both fixtures share the nonce
`"bench-custom-nonce-1"` and `created` pinned at
1700000000 but are signed under different keyids
(`bench-custom-nonce-store-key-a` /
`bench-custom-nonce-store-key-b`), the verifier's `now`
injected at the `created` instant with
`maxSignatureAgeSec: 3600`; both results are ok and
the store holds exactly one entry per keyid scope, so
the measured path cannot be one that collapses the
scopes. Outside timing the bench also pins the other
halves of the contract: the same keyid presenting the
same nonce a second time is rejected with exactly the
pinned `NONCE_REPLAY` code and reason, a keyid-less
signature records under the `""` scope and neither
collides with the keyed scopes nor shares their
entries, and a forged signature (signature bytes
tampered) returns `SIGNATURE_MISMATCH` without
polluting the store — the genuine fixture still
verifies (and is then replay-rejected) afterwards.
Measured 2026-11-28 it came in at 2,733 ops/sec
(365.85 µs/op), against 2,940 ops/sec (340.13 µs/op)
for the same run's `verifyRequest replayCache` row —
the expected shape, since one measured op performs
two full verifications against a fresh store while the
replayCache op performs one acceptance plus one
replay rejection. The bench performs zero network I/O
and makes no wall-clock assertions (every verify
instant is injected).

The `verifyRequest requireNonce` row is new: it measures
`verifyRequest` with the opt-in `requireNonce` — the
nonce-presence form a receiver runs to refuse nonce-less
signatures before they ever reach the replay store,
which the existing verify rows never timed (they pass
no such requirement, so the post-cryptographic
presence check was never a measured cost). One
measured op verifies one pinned ed25519 fixture
(signed outside timing over the shared fixture with
`created` pinned at 1700000000 and `nonce` pinned to
`"bench-require-nonce-1"`) with `requireNonce: true`,
self-checking that the result is ok and the returned
`nonce` equals the pinned value. Outside timing the
bench also pins the rejecting half of the contract: a
nonce-less signature under the option returns exactly
`MISSING_NONCE` with the pinned reason (so the measured
path cannot be an empty one), and the same nonce-less
signature still verifies with the option unset —
the requirement is opt-in. In this run it measured
~4,355 ops/sec (~229.62 µs/op), in the expected band
just above the plain ed25519 verify row (one presence
check on top of a full verification). The bench
performs zero network I/O and makes no wall-clock
assertions (every verify instant is injected).

The `verifyRequest candidateKeys (2 keys)` row is new: it measures
`verifyRequest` with the opt-in `candidateKeys` — the key-rotation
form a receiver runs while a signer rolls keys during a rotation
window, which the existing verify rows never timed (they pass a
single fixed `key` or resolve once through a `keyResolver`, so the
ordered candidate walk was never a measured cost). One measured op
verifies one pinned ed25519 fixture (signed outside timing over the
shared fixture with `created` pinned at 1700000000 under the new
key) with `candidateKeys: [old, new]`, self-checking that the result
is ok. Outside timing the bench also pins the walk: the same fixture
against `[old]` alone returns exactly `SIGNATURE_MISMATCH`, so the
measured acceptance can only come from the second candidate — and
the old-key fixture still verifies against the same `[old, new]`
list, pinning that the window accepts the outgoing key; a fixture
signed under a retired key returns `SIGNATURE_MISMATCH`, and
`candidateKeys` together with `key` throws the pinned
mutual-exclusion configuration error. In this run it measured ~3,011
ops/sec (~332.17 µs/op), against 5,316 ops/sec for the same run's
plain ed25519 verify row — about 1.8x slower, the expected shape:
one measured op pays one failed cryptographic attempt against the
stale entry before the second candidate passes. The bench performs
zero network I/O and makes no wall-clock assertions (every verify
instant is injected).

The `verifyRequest requireContentDigest` row is new: it measures
`verifyRequest` with the opt-in `requireContentDigest` — the
digest-presence form a receiver runs to refuse a non-empty body
that carries no `content-digest` header before any key resolution
or crypto runs, which the existing verify rows never timed (they
pass no such requirement, so the pre-cryptographic presence check
was never a measured cost). One measured op verifies one pinned
ed25519 fixture (signed outside timing over the shared fixture
with `created` pinned at 1700000000; the signer mints a sha-512
`content-digest` over the fixed payment body and covers it) with
`requireContentDigest: true`, self-checking that the result is ok
and the covered components include `content-digest`. Outside
timing the bench also pins the rejecting half of the contract: a
digest-less signature under the option returns exactly
`MISSING_CONTENT_DIGEST` with the pinned reason (so the measured
path cannot be an empty one), and the same digest-less signature
still verifies with the option unset — the requirement is opt-in.
The digest-less fixture is hand-built with `buildSignatureBase` +
`signatureInputValue` + a raw ed25519 sign over
`["@method", "@authority", "@path"]`, the shape
`test/requireContentDigest.test.ts` uses, because `signRequest`
always emits a digest when the body is covered and cannot mint a
digest-less body at all. In this run it measured ~5,517 ops/sec
(~181.24 µs/op), in the expected band just below the same run's
`verifyRequest requireNonce` row (5,675 ops/sec) — one full
verification plus a gate that runs before any crypto. The bench
performs zero network I/O and makes no wall-clock assertions
(every verify instant is injected).

The `verifyRequest oversized signature-input (rejected)` row is new: it measures the pre-parse length gate a receiver runs against a hostile oversized `signature-input` header — the DoS shape the existing malformed-input row never timed (that row parses before it fails, so the gate's short circuit was never a measured cost). One measured op runs `verifyRequest` over the same signed fixture with its `signature-input` header bloated past the default 65,536-byte limit by repeating the `"@path"` covered component inside the component list, self-checking that the result is exactly `{ ok: false, code: "SIGNATURE_INPUT_TOO_LARGE" }` with the pinned reason carrying the oversized byte count. Outside timing the bench also pins the per-label half of the contract: a dual-signed request under `verifyAllLabels` with `maxSignatureInputLengthByLabel: { sig1: 50 }` rejects only the over-limit label with the same code while the other label still verifies. In this run it measured 24,474 ops/sec (40.86 µs/op) — about 9.8x faster than the side-by-side within-limit control row in the same run (2,495 ops/sec), which is the expected shape: the gate measures the header and returns before any parsing or cryptography runs, and about 2.4x faster than the malformed-input rejection row in the same run (10,249 ops/sec), which pays the parse before it fails. The bench performs zero network I/O and makes no wall-clock assertions (every verify instant is injected).

The `verifyRequest signature-input within limit` row is new: it measures the same signed fixture verified whole — the control for the oversized rejection row above, so the two rows sit side by side on the same request (same fixture, same pinned `keyid` and `created`, same body) and only the header length differs. One measured op verifies the legal-length request and self-checks that the result is ok. In this run it measured 2,495 ops/sec (400.76 µs/op). The bench performs zero network I/O and makes no wall-clock assertions (every verify instant is injected).

The `verifyAllLabels requireNonceByLabel (2 labels)` row is new: it measures
`verifyAllLabels` with `requireNonceByLabel: { merchant: true }` and the
global `requireNonce` unset — the per-label nonce-presence form a
multi-party receiver runs when only the merchant signature must carry a
nonce and the gateway signature historically carries none, which the
existing verify rows never timed (they pass no per-label requirement, so
the per-label map resolution and the mapped label's post-cryptographic
presence check were never a measured cost). One measured op verifies two
dual-label fixtures signed outside timing with `created` pinned: the
nonce-carrying dual (both labels ok, merchant nonce returned) and the
nonce-less-merchant dual (merchant exactly `MISSING_NONCE` with the
pinned reason while the unmapped gateway label still verifies, proving
the gateway falls back to the unset global rather than inheriting the
merchant's map entry). Outside timing the bench also pins the opt-in
half: the same nonce-less dual verifies with no option passed, and an
explicit `merchant: false` map entry likewise lets it through. In this
run it measured ~1,417 ops/sec (~705.51 µs/op) — slower than the same
run's plain `verifyAllLabels` row, which is the expected shape: one
measured op performs two dual-label verifications (four ed25519
verifications in total), and the row exists so the per-label
nonce-presence form has a checked steady-state number of its own. The
bench performs zero network I/O and makes no wall-clock assertions
(every verify instant is injected).

The `verifyAllLabels candidateKeysByLabel (2 labels)` row is new: it measures
`verifyAllLabels` with `candidateKeysByLabel: { merchant: [merchant key],
gateway: [old secret, new secret] }` and no global `candidateKeys` — the
per-label rotation form a multi-party receiver runs when each signer rotates
keys on its own schedule, which the existing verify rows never timed (they
pass a single fixed key per label, so the per-label map resolution and the
ordered candidate walk were never a measured cost). One measured op verifies
three dual-label fixtures signed outside timing with `created` pinned: the
new-secret dual (both labels ok, the gateway found at the second candidate,
proving the walk reaches past the stale entry), the old-secret dual (both
labels ok inside the rotation window), and the swapped-merchant-list dual
(merchant exactly `SIGNATURE_MISMATCH` while the gateway label still
verifies, proving each label tries only its own candidate list). Outside
timing the bench also pins the fallback half (the gateway label missing from
the map verifies off the global `candidateKeys` rotation list) and the
mutual-exclusion configuration error for `candidateKeysByLabel` combined
with `keys`. In this run it measured ~1,406 ops/sec (~711.03 µs/op) — slower
than the same run's plain `verifyAllLabels` row, which is the expected shape:
one measured op performs three dual-label verifications (six verifications
in total, including two candidate walks), and the row exists so the per-label
rotation form has a checked steady-state number of its own. The bench
performs zero network I/O and makes no wall-clock assertions (every verify
instant is injected).

The `verifyAllResponseLabels candidateKeysByLabel (2 labels)` row is new: it measures
`verifyAllResponseLabels` with `candidateKeysByLabel: { merchant: [merchant key],
gateway: [old secret, new secret] }` and no global `candidateKeys` — the
response-side twin of the request-side row above, and the per-label rotation
form a multi-party receiver runs on the settlement-callback path when each
signer rotates keys on its own schedule, which the existing response verify
rows never timed (they pass a single fixed key per label, so the per-label
map resolution and the ordered candidate walk were never a measured cost on
the response side; the response path forwards to `verifyAllLabels`). One
measured op verifies three dual-label fixtures signed outside timing with
`created` pinned over the same settlement response fixture as the plain
`verifyAllResponseLabels` row: the new-secret dual (both labels ok, the
gateway found at the second candidate, proving the walk reaches past the
stale entry), the old-secret dual (both labels ok inside the rotation
window), and the retired-merchant-list dual (merchant exactly
`SIGNATURE_MISMATCH` while the gateway label still verifies, proving each
label tries only its own candidate list). Outside timing the bench also pins
the fallback half (the gateway label missing from the map verifies off the
global `candidateKeys` rotation list) and the mutual-exclusion configuration
error for `candidateKeysByLabel` combined with `keys`. In this run it
measured ~364 ops/sec (~2,744 µs/op) — about 3.6x slower than the same run's
plain `verifyAllResponseLabels` row (~1,303 ops/sec), which is the expected
shape: one measured op performs three dual-label verifications (six
verifications in total, including two candidate walks), and the row exists so
the per-label rotation form has a checked steady-state number of its own on
the response side. It also lands about 1.75x slower than the same run's
request-side twin (~639 ops/sec), in line with the plain-row response/request
gap in the same run (~1.6x). The host was loaded during this run (the same
run's plain row lands at ~1,303 ops/sec against its ~3,910 table value), so
treat the absolute number as a loaded-host figure and the ratios as the
signal. The bench performs zero network I/O and makes no wall-clock
assertions (every verify instant is injected).

The `verifyAllResponseLabels requireTagByLabel (2 labels)` row is new: it measures
`verifyAllResponseLabels` with `requireTagByLabel: { merchant: true }` and the
global `requireTag` left unset — the response-side twin of the request-side row
above, and the per-label tag-presence form a multi-party receiver runs on the
settlement-callback path when only one signer must carry a tag, which the
existing response verify rows never timed (they pass no tag requirement, so the
per-label map resolution and the post-cryptographic tag-presence check were
never a measured cost on the response side; the response path forwards to
`verifyAllLabels`). One measured op verifies two dual-label fixtures signed
outside timing with `created` pinned over the same settlement response fixture
as the plain `verifyAllResponseLabels` row: the tag-carrying dual (both labels
ok, the merchant tag returned at its pinned value) and the tag-less-merchant
dual (merchant exactly `MISSING_TAG` with the pinned reason while the unmapped
gateway label still verifies by falling back to the unset global). Outside
timing the bench also pins the other three halves of the contract: the same
tag-less dual verifies with no option passed, an explicit `merchant: false`
map entry likewise lets it through, and a differently-tagged merchant fixture
still verifies (requireTag checks presence, never value). In this run it
measured ~1,975 ops/sec (~506.28 µs/op) — about 1.9x slower than the same
run's plain `verifyAllResponseLabels` row (~3,728 ops/sec), which is the
expected shape: one measured op verifies two duals (four label verifications)
instead of one, and it lands in the same band as the same run's
`replayCacheByLabel` response row (~1,874 ops/sec), the other two-dual-per-op
response row. It is about 1.5x faster than the same run's request-side twin
(~1,328 ops/sec), also expected: the response fixture pairs merchant ed25519
with gateway hmac-sha256, so one measured op pays one ed25519 verify per dual
plus a cheap HMAC, while the request-side twin pays two ed25519 verifies per
dual. The bench performs zero network I/O and makes no wall-clock assertions
(every verify instant is injected).

The `verifyAllResponseLabels requireCreatedByLabel/requireExpiresByLabel (2 labels)` row is new: it measures `verifyAllResponseLabels` with `requireCreatedByLabel: { merchant: true }` and `requireExpiresByLabel: { gateway: true }`, both globals unset — the response-side twin of the request-side `verifyAllLabels requireFreshnessByLabel` row, and the per-label freshness-existence form a multi-party receiver runs on the settlement-callback path when each signer must bound its own signature differently (the merchant signature must carry a `created` timestamp so its age is auditable; the gateway signature must carry an `expires` timestamp so its lifetime is bounded), which the existing response verify rows never timed (they pass no freshness requirement, so the per-label map resolution and the post-cryptographic presence check were never a measured cost on the response side; the response path forwards to `verifyAllLabels`). One measured op verifies three dual-label fixtures signed outside timing with `created` / `expires` pinned over the same settlement response fixture as the plain `verifyAllResponseLabels` row (merchant ed25519 + gateway hmac-sha256, `created` pinned at 1700000000, `expires` 600 seconds later, verified at the injected `created + 60`): the fully dated dual (both labels ok, with the pinned `created` / `expires` returned), the no-created-merchant dual (merchant exactly `MISSING_CREATED` with the pinned reason while the fully dated gateway label still verifies), and the no-expires-gateway dual (gateway exactly `MISSING_EXPIRES` with the pinned reason while the fully dated merchant label still verifies). Outside timing the bench also pins the opt-in halves of the contract: both undated duals verify with no option passed, and explicit `merchant: false` / `gateway: false` map entries likewise let them through. The merchant no-created fixture is hand-built with `buildSignatureBase` + `signatureInputValue` + a raw ed25519 sign over the exact `RequestLike` shape `verifyResponse` synthesizes internally, because `signResponse` always mints `created`; the gateway no-expires fixture needs no hand-building, since `expires` is never auto-minted. Measured 2026-12-08 it came in at 1,484 ops/sec (674.06 µs/op) — about 3.0x slower than the same run's plain `verifyAllResponseLabels` row (4,491 ops/sec), the expected shape: one measured op verifies three duals (six label verifications) instead of one, and in the same band as the same run's `replayCacheByLabel` response row (1,972 ops/sec), the other multi-dual-per-op response row. It is about 1.5x faster than the same run's request-side twin (997.7 ops/sec), also expected: the response fixture pairs merchant ed25519 with gateway hmac-sha256, so one measured op pays one ed25519 verify per dual plus a cheap HMAC, while the request-side twin pays two ed25519 verifies per dual. The bench performs zero network I/O and makes no wall-clock assertions (every verify instant is injected).

The `JwksKeyStore.refresh (fetchRetries 2, 500/500/200)` row is new: it measures
`JwksKeyStore.refresh` with `fetchRetries: 2` over a counting fake fetch scripted
500, 500, 200 — the retry direction the serial `refreshIfStale` row and the
single-flight row never pay, since both refresh against a healthy endpoint on
the first attempt. One measured op is one refresh that pays the full scripted
cycle: two 500 responses, two recorded sleeps of the pinned 250ms backoff (a
stub sleep records the delay without waiting, so no wall-clock backoff is
measured), then the 200 JWKS document, a JWK import and a snapshot swap.
Every measured pass self-checks that the refresh made exactly three fetches,
recorded exactly two sleeps of the pinned backoff, counted exactly one
`stats().refreshes` (retries never multiply the counters), and resolves the
pinned kid afterwards; after the run the totals must equal the scripted cycle
times warmup plus timed calls exactly. Outside timing the bench also pins the
two terminal halves of the contract on separate stores: a 404 endpoint fails
with the pinned HTTP 404 error after exactly one fetch and zero sleeps (a 4xx
is never retried), and an always-500 endpoint exhausts the budget with exactly
three fetches, two sleeps, the pinned HTTP 500 error, and exactly one
`stats().refreshFailures`. In this run it measured ~32,006 ops/sec
(~31.24 µs/op) — close to the same run's serial stale refresh (~25,616
ops/sec) and single-flight refresh (~26,568 ops/sec), which is the expected
shape: one refresh pays three cheap fake-fetch attempts and one JWK import,
and the stub sleep costs no wall time, so the retry loop adds fetch-attempt
bookkeeping rather than a new cost class; treat the small lead over the other
refresh rows as shared-host noise, not a speedup claim. The bench performs
zero network I/O and makes no wall-clock assertions (the sleep is stubbed and
the fetch is fake).

The `JwksKeyStore.refresh (Retry-After 2s, 429/200)` row is new: it measures
the rate-limited refresh a gateway pays when its JWKS endpoint answers 429
with `Retry-After: 2` — the store's default fetch (global `fetch`, zero
configuration) against a loopback `http` server that rate-limits the first
fetch of every refresh cycle and serves the pinned JWKS document on the
retry. One measured op is one refresh that pays the full cycle: a 429, one
recorded sleep of the honoured 2000 ms (a stub sleep records the delay
without waiting, so no wall-clock wait is measured), then the 200 JWKS
document, a JWK import and a snapshot swap. Every measured pass self-checks
that the refresh made exactly two fetches, recorded exactly one sleep of
2000 ms, counted exactly one `stats().refreshes` (retries never multiply
the counters), and resolves the pinned kid afterwards; after the run the
totals must equal the cycle times warmup plus timed calls exactly. Outside
timing the bench also pins the cap half of the contract: a `Retry-After:
3600` endpoint is waited out for exactly the default `fetchMaxRetryDelayMs`
of 60,000 ms, never the hour it asked for. In this run it measured ~1,956
ops/sec (~511.37 µs/op) — close to the same run's loopback row (~1,827
ops/sec) and about 70x slower than the same run's fake-fetch fetch-retries
row (~135,755 ops/sec), which is the expected shape: both loopback rows pay
real TCP round-trips, while the fake-fetch row pays in-memory responses, so
the gap is the endpoint cost, not a regression; treat the small lead over
the loopback row as shared-host noise, not a speedup claim. The bench
performs no external network I/O (loopback only) and makes no wall-clock
assertions (the sleep is stubbed).

The `JwksKeyStore.refresh (loopback, 3 keys)` row is new: it measures
the serial refresh a gateway pays at cold start and rotation time over
a real endpoint — the store's default fetch (global `fetch`, zero
configuration) against a loopback `http` server serving a fixed
three-shape JWKS document (ed25519 / P-256 / RSA). One measured op
builds a fresh store and refreshes it once, so the number prices one
cold refresh end to end: construction, a real TCP loopback round-trip,
three JWK imports and an index rebuild by kid. Every measured pass
self-checks that the fresh store made exactly one refresh with zero
failures and resolves all three pinned kids afterwards; outside timing
the bench pins that the endpoint serves exactly the three pinned kids
(by fetching it directly) and that one priming refresh resolves them
all. In this run it measured ~774.2 ops/sec (~1291.66 µs/op) — about
45x slower than the same run's fake-fetch refresh rows (stale
`refreshIfStale` ~34,997 ops/sec, single-flight ~29,432 ops/sec,
fetch-retries ~31,356 ops/sec), which is the expected shape: the
fake-fetch rows pay one in-memory document and one ed25519 import,
while this row pays a real HTTP round-trip plus three key imports
including RSA-2048, so the gap is the endpoint and import cost, not a
regression. The bench performs no external network I/O (loopback
only) and makes no wall-clock assertions.

The `JwksKeyStore.refresh (Cache-Control max-age=60)` row is new: it measures the refresh a gateway pays when its JWKS publisher declares a short `max-age` — the store's default fetch against a loopback `http` server stamping its 200 with `Cache-Control: max-age=60`, against a store configured with `ttlSec: 300` and an injected clock, so the effective TTL is `min(300, 60) = 60`. One measured op builds a fresh store and refreshes it once, then re-proves the shortened TTL — fresh at the refresh instant, still fresh at +59s, stale at +61s — and resolves the pinned kid; outside timing the bench also pins the never-lengthens half: a `max-age=3600` refresh leaves the effective TTL at the configured 300. In this run it measured ~4,983 ops/sec (~200.70 µs/op) — about 2.5x faster than the same run's loopback row (~1,961 ops/sec), which is the expected shape: this row imports one ed25519 key where the loopback row imports three keys including RSA-2048, so the gap is the import cost, not a regression. The bench performs no external network I/O (loopback only) and makes no wall-clock assertions (the clock is injected).

The `JwksKeyStore.refresh (maxBodyBytes 128, loopback reject)` row is new: it measures the rejection a gateway pays when its JWKS endpoint serves an over-limit body — the store's default fetch against a real loopback `http` server that serves the small pinned one-key document on the first request only (the priming refresh) and the oversized three-shape document on every later request, both with an honest Content-Length, against a store capped at `maxBodyBytes: 128` with a recording stub sleep injected. One measured op refreshes once and re-proves the rejection: the refresh throws the exact Content-Length rejection carrying the endpoint URL, makes exactly one fetch, counts exactly one more `stats().refreshFailures` and no more `stats().refreshes`, leaves `lastRefreshedAt` unchanged, and the primed kid still resolves; outside timing the bench also pins the lying-Content-Length half — an advertised 10-byte length over an over-cap body is still intercepted by the post-read byte check, with the same old-snapshot-kept pins — and that the rejection records zero sleeps (the rejection is terminal for retries, so no wall clock is ever spent waiting). In this run it measured ~6,544 ops/sec (~152.82 µs/op) — about 3.6x faster than the same run's loopback row (~1,824 ops/sec), which is the expected shape: the rejection pays the HTTP round-trip and the precheck but imports no keys, while the loopback row imports three keys including RSA-2048. The bench performs no external network I/O (loopback only) and makes no wall-clock assertions.

The `JwksKeyStore.refresh (signal, pre-aborted)` row is new: it measures the fail-fast cancellation a gateway pays when it cancels a JWKS refresh before the refresh starts — `refresh()` with a signal that is already aborted. One measured op calls `refresh()` with a freshly aborted signal on a primed one-key store and re-proves the fail-fast half: the refresh throws exactly `JwksKeyStore: JWKS refresh aborted`, makes zero fetches, leaves `lastRefreshedAt` and the `stats()` counters untouched, and the primed kid still resolves. Outside timing the bench also pins the in-flight half — the loopback server holds the response, the bench aborts only once the request is known to be in flight, and the refresh rejects with the same pinned error, keeps the old snapshot and freshness, and counts exactly one more `stats().refreshFailures` — and that a plain refresh afterwards still succeeds, so cancellation never wedges the store. In this run it measured ~7,745 ops/sec (~129.12 µs/op) — about 4.8x faster than the same run's maxBodyBytes reject row (1,609 ops/sec) and about 18x faster than the same run's loopback row (423.1 ops/sec), the expected shape: the fail-fast path pays no HTTP round-trip, no key import, and no crypto. It is far slower than the same run's refreshIfStale fresh row (1,343,242 ops/sec), which is also the expected shape: the cancellation is delivered by throwing an Error — the pass pays the `abort()` call, the throw with its stack capture, and the per-pass snapshot pins — where the fresh check is a clock comparison and a boolean return. A standalone probe of the same pass shape lands near 30 µs/op on this host right after the run (the `abort()` call and the throw dominate), so the table figure also carries this run's host load — the same run's loopback row sits ~5x below its 2026-11-23 value — and the within-run ratios are the stable comparison. The timed passes make no network call at all (the loopback server exists only to prime the snapshot and to pin the in-flight abort outside timing) and the bench makes no wall-clock assertions.

The `JwksKeyStore.refresh (fetchTimeoutMs 10, loopback hang)` row is new: it measures the fail-closed cost a gateway pays when its JWKS publisher goes quiet mid-refresh — one measured op refreshes a primed one-key store against a loopback `http` server that holds the response (never a byte) under a pinned `fetchTimeoutMs` of 10ms, re-pinning on every pass that the refresh rejects with exactly `JwksKeyStore: JWKS fetch timed out after 10ms`, makes exactly one fetch, counts exactly one more `stats().refreshFailures` and no more `stats().refreshes`, and leaves the snapshot and freshness untouched with the primed kid still resolving. Outside timing the bench also pins the priming refresh (one fetch, the kid resolves, exactly one `stats().refreshes`) and that a plain refresh afterwards still succeeds under the same `fetchTimeoutMs` configuration, so a timeout never wedges the store — the normal endpoint under the same deadline is the proof the row only prices the hung path. Measured 2026-12-08 it came in at 94.1 ops/sec (10625.75 µs/op), against 93.9 ops/sec (10650.13 µs/op) for the same run's `verifiedFetch timeout` row — the same 10ms deadline floor, and the expected shape: each pass pays the deadline wait, so the row prices the hung-endpoint bound, not CPU — and about 17.6x slower than the same run's loopback row (1,658 ops/sec), which pays one HTTP round trip plus three key imports instead of the wait. The 10ms deadline is a bench-only pin, not the demo's 50ms tiny deadline: at 50ms the standard 3,200 passes would cost ~160s of wall clock for a row whose number is the deadline floor, while 10ms keeps the row bounded at ~32s and still sits well above Node's ~1ms timer granularity (the same call the `verifiedFetch timeout` row makes); the timeout path itself is deadline-agnostic, and the unit tests pin the 50ms behaviour verbatim. The bench performs no external network I/O (loopback only) and makes no wall-clock assertions — only the pinned message and the counters — so a loaded host moves the ops/sec figure toward the deadline floor without ever turning the row red.

The `JwksKeyStore.refreshIfStale (fresh)` row is new: it measures the
no-op direction the stale row never pays — a gateway calls
`refreshIfStale()` on every request, and while the snapshot is fresh
it must cost only the staleness check (zero fetch). One measured op
calls `refreshIfStale()` on a primed fresh store and self-checks that
it reports no refresh, that the fetch count does not move, and that
the pinned kid still resolves; outside timing the bench pins the
priming refresh (one fetch, the kid resolves). In this run it measured
~3,181,964 ops/sec (~0.31 µs/op) — the cheapest refresh row by orders
of magnitude, which is the expected shape: the fresh path is a clock
comparison and a boolean return, no fetch, no import. The bench
performs zero network I/O (a counting fake fetch serves the one pinned
JWKS document) and makes no wall-clock assertions.

The `verifyRequest requireTag` row is new: it measures the tag-presence
form a receiver runs when a signature must be bound to one application
protocol — one measured op verifies a pinned ed25519 fixture carrying the
pinned tag with `requireTag: true` and re-pins that the result is ok and
the returned tag is the pinned value. Outside timing the bench pins the
other three halves of the contract: the same request signed without a tag
under the option returns exactly `MISSING_TAG` with the pinned reason, a
differently-tagged fixture still verifies (requireTag checks presence,
never value — pinning a tag value is the separate `expectedTag` row),
and with no option passed the tag-less fixture verifies because the
requirement is opt-in. In this run it measured ~4,103 ops/sec
(243.72 µs/op) — within noise of the same run's `requireNonce` row
(~4,197 ops/sec), which is the expected shape: both rows pay one ed25519
verify plus one presence check, and the tag check adds no new cost class
over the nonce check. The bench performs zero network I/O and makes no
wall-clock assertions (every verify instant is injected).

The `verifyAllLabels requireTagByLabel (2 labels)` row is new: it measures
the per-label tag-presence form a multi-party receiver runs when only one
signer must bind its signature to an application protocol — one measured
op verifies two dual-label fixtures with `requireTagByLabel: { merchant:
true }` and the global `requireTag` left unset: the tag-carrying dual
(both labels ok, merchant tag returned, tag-less gateway still ok because
it falls back to the unset global) and the tag-less-merchant dual
(merchant exactly `MISSING_TAG` with the pinned reason while the gateway
label still verifies). Outside timing the bench pins the other three
halves of the contract: the same tag-less dual verifies with no option
passed, an explicit `merchant: false` map entry likewise lets it through,
and a differently-tagged merchant fixture still verifies (requireTag
checks presence, never value). In this run it measured ~565.4 ops/sec
(1768.60 µs/op) — effectively identical to the same run's
`requireNonceByLabel` row (~565.3 ops/sec), which is the expected shape:
both rows pay the same measured work, two dual-label ed25519 verifications
with one per-label presence check. The bench performs zero network I/O
and makes no wall-clock assertions (every verify instant is injected).

The `verifyAllLabels requireFreshnessByLabel (2 labels)` row is new: it measures
the per-label freshness-existence form a multi-party receiver runs when each
signer must bound its own signature differently — one measured op verifies
three dual-label fixtures with `requireCreatedByLabel: { merchant: true }` /
`requireExpiresByLabel: { gateway: true }` and both globals left unset: the
fully dated dual (both labels ok), the no-created-merchant dual (merchant
exactly `MISSING_CREATED` with the pinned reason while the fully dated
gateway label still verifies) and the no-expires-gateway dual (gateway
exactly `MISSING_EXPIRES` with the pinned reason while the fully dated
merchant label still verifies). Outside timing the bench pins the opt-in
halves of the contract: both undated duals verify with no option passed, and
explicit `merchant: false` / `gateway: false` map entries likewise let them
through. In this run it measured ~195.3 ops/sec (5120.31 µs/op) — slower
than the same run's `requireTagByLabel` row (~291.8 ops/sec), which is the
expected shape: this row verifies three duals per measured op instead of two,
and the hand-built fixtures pay one extra signature-base build per label
outside timing only. The bench performs zero network I/O and makes no
wall-clock assertions (every verify instant is injected).

The `verifyAllLabels requireCreatedExpiresByLabel (2 labels)` row is new: it measures
the per-label dual-required freshness-existence form a multi-party receiver runs when one
signer must carry both timestamps while the other carries neither — one measured op verifies
four dual-label fixtures with `requireCreatedByLabel: { merchant: true }` /
`requireExpiresByLabel: { merchant: true }` and both globals left unset: the
fully dated dual (both labels ok), the no-created-merchant dual (merchant
exactly `MISSING_CREATED` with the pinned reason while the fully dated
gateway label still verifies), the no-expires-merchant dual (merchant
exactly `MISSING_EXPIRES` with the pinned reason while the fully dated
gateway label still verifies), and the undated-gateway dual (both labels
ok, proving the gateway's unmapped state passes under the same options).
Outside timing the bench pins the opt-in halves of the contract: a
both-missing merchant dual reports `MISSING_CREATED` first, all undated
duals verify with no option passed, and explicit `false` map entries
likewise let them through. In this run it measured ~793.7 ops/sec
(1259.86 µs/op) — slower than the same run's `requireFreshnessByLabel`
row (~1,041 ops/sec), which is the expected shape: this row verifies four
duals per measured op instead of three (eight ed25519 verifications
instead of six). The bench performs zero network I/O and makes no
wall-clock assertions (every verify instant is injected).

The `verifyAllLabels candidateKeysByLabel expectedKeyIds (2 labels)` row is new: it measures
the per-label rotation-plus-pinning form a multi-party receiver runs when the
merchant rotates keys on its own schedule while each label's keyid is pinned to
the key that actually signed — one measured op verifies four dual-label fixtures
with `candidateKeysByLabel: { merchant: [old, new] }`,
`keys: { gateway }` and `expectedKeyIds: { merchant: new-kid, gateway: gateway-kid }`:
the new-key dual (both labels ok, each returned `keyId` echoing its pinned value,
the merchant found at the second candidate, proving the walk actually reaches past
the stale entry), the old-key dual re-pinned to the old key's keyid (both labels ok,
proving list membership — not the pin value — decides the crypto walk), the
wrong-kid dual (merchant exactly `KEYID_MISMATCH` with the pinned reason while the
gateway label still verifies, proving the pin check, not the rotation walk, fails it),
and the retired-key dual re-pinned to the retired key's keyid (merchant exactly
`SIGNATURE_MISMATCH` while the gateway label still verifies, proving a pin cannot
rescue a key the rotation list no longer contains). Outside timing the bench pins
the opt-in and fallback halves of the contract: the new-key dual verifies with no
pinning configured (rotation alone does not pin); a gateway label missing from the
map falls back to the global `expectedKeyId` (both labels ok, and a wrong global
fails only the gateway label); and combining `candidateKeysByLabel` with `keys` on
the same label throws the pinned mutual-exclusion configuration error. In this run
it measured ~446.0 ops/sec (2241.96 µs/op) — slower than the same run's
`candidateKeysByLabel` row (~1,073 ops/sec), which is the expected shape: one
measured op verifies four duals instead of three (eight label verifications
instead of six), and the merchant walk pays a failed stale-candidate attempt on
three of the four duals. The bench performs zero network I/O and makes no
wall-clock assertions (every verify instant is injected).

The `verifyAllLabels expectedKeyIds requireTag (2 labels)` row is new: it measures
the combined keyid-pinning plus global tag-presence form a multi-party receiver
runs when every signer must both be the expected key and bind its signature to
the application protocol — one measured op verifies three dual-label fixtures
with `expectedKeyIds: { merchant, gateway }` and the global `requireTag: true`:
the fully tagged dual (both labels ok, each returned `keyId` equal to its pinned
value and each tag echoed), the merchant-untagged dual (merchant exactly
`MISSING_TAG` with the pinned reason and its keyid still echoed — the failure is
the missing tag, not a keyid error — while the tagged gateway label still
verifies), and the wrong-gateway-keyid dual (gateway exactly `KEYID_MISMATCH`
with the pinned reason while the merchant label still verifies). Outside timing
the bench pins the opt-in halves of the contract: the merchant-untagged dual
verifies with no option passed, an explicit global `requireTag: false` likewise
lets it through, and the wrong-keyid dual verifies when no keyid pins are
configured. In this run it measured ~211.4 ops/sec (4731.06 µs/op) — slower
than the same run's `requireTagByLabel` row (~324.3 ops/sec), which is the
expected shape: one measured op performs three dual-label verifications (six
ed25519 verifications in total) instead of two, and the row exists so the
combined pinning-plus-tag form has a checked steady-state number of its own.
The bench performs zero network I/O and makes no wall-clock assertions
(every verify instant is injected).

The `verifyResponseOrThrow (signed response, @status)` and `verifyAllResponseLabelsOrThrow (tampered response, @status)` rows are new: they measure the throwing twins of the response-side verify paths. The single-label row verifies the same ed25519-signed settlement response as the `verifyResponse` row above through `verifyResponseOrThrow`, returning the verified identity (label, keyid, alg, `created`, covered components) instead of a result object, with the 200 -> 500 status tamper pinned outside timing to throw the pinned `SIGNATURE_MISMATCH` VerifyError. The dual-label row runs the same dual-signed fixture (merchant ed25519 + gateway hmac) with `@status` flipped 200 -> 500 through `verifyAllResponseLabelsOrThrow`, so every call throws a `VerifyError` carrying the first failing label's `SIGNATURE_MISMATCH` code with the full per-label array attached as `verifyResults` (both labels fail, because both cover `@status`), re-pinned on every measured call with the throw count pinned to warmup + timed iterations. In this run the success row measured 5,573 ops/sec (179.43 µs/op) against 4,868 ops/sec for the same run's non-throwing `verifyResponse` row, and the tampered row measured 4,794 ops/sec (208.59 µs/op) against 4,522 ops/sec for the same run's non-throwing `verifyAllResponseLabels` row — both throwing rows land in the same band as their non-throwing twins, with the gaps either way within the shared host's run-to-run noise (see the load note above), so the throwing wrappers add no visible steady-state cost beyond the verification they wrap. The bench performs zero network I/O and makes no wall-clock assertions (every verify instant is injected).

The `verifyResponseOrThrowAsync (ed25519, @status)` and `verifyAllResponseLabelsOrThrowAsync (2 labels)` rows are the throwing twins of those async response rows: the same fixtures and the same one-`setImmediate`-tick resolvers, with the throw replacing the result union on the measured path. In this run the single-label row measured 4,041 ops/sec (247.45 µs/op) and the dual-label row 1,860 ops/sec (537.70 µs/op). Against the same run's twins the single-label row sits above both its sync throwing twin (2,387 ops/sec) and its non-throwing async twin (3,499 ops/sec), while the dual-label row sits about 27% under its non-throwing async twin (2,560 ops/sec) — the gaps either way are within this shared host's run-to-run noise (see the load note above; the same run's `verifyRequestOrThrowAsync` row measured 4,527 ops/sec against 1,711 ops/sec in the #1496 run), so the throwing wrappers show no systematic steady-state cost beyond the verification they wrap. Outside timing both rows pin the fail-closed halves of their sync twins: the 200 -> 500 status flip throws `SIGNATURE_MISMATCH` for the `sig1` label on the single-label row, and for the first label (`merchant`) on the dual-label row with the full per-label array attached as `verifyResults` (both labels fail, because both cover `@status`). The bench performs zero network I/O and makes no wall-clock assertions (every verify instant is injected).

The `verifyAllLabels maxSignatureLengthByLabel` row is new: it promotes the per-label `signature`-value limit from an outside-timing self-check inside the oversized signature-input row to its own measured path — the `maxSignatureInputLengthByLabel` twin had a measured row only for the input header, so the value header's per-label gate had no measured cost of its own. One measured op verifies the same dual-signed fixture (merchant ed25519 + gateway hmac, `created` pinned, verifier `now` injected) under `verifyAllLabels` with `maxSignatureLengthByLabel: { gateway: 100 }`, re-pinning on every pass that the merchant label still verifies while the gateway label is rejected with exactly `SIGNATURE_TOO_LARGE` and the pinned reason carrying the shared 155-byte `Signature` header's byte count. Outside timing the boundary is pinned: a limit exactly equal to the shared header length lets both labels verify, because a limit rejects only a strictly-over header. In this run it measured 5,991 ops/sec (166.93 µs/op) — about 1.5x faster than the same run's plain dual-label row (4,013 ops/sec), which is the expected shape: the rejected gateway label never pays its HMAC verification, so the call does one ed25519 verification plus the parse and the gate instead of two verifications, landing in the same band as the same run's single-label within-limit row (5,899 ops/sec), and about 8.3x slower than the same run's pre-parse oversized gate (49,544 ops/sec), which rejects before any parsing runs while this gate runs after parsing. The bench performs zero network I/O and makes no wall-clock assertions (every verify instant is injected).

Environment: Node v24.22.1, linux/x64, AMD EPYC 9D25 (virtualized; shared
host, so numbers vary run to run). Request fixture: POST with a 31-byte JSON
body, covered components `@method @authority @path content-digest`.
Machine-local measurements for capacity planning, not guaranteed
throughput — run `npm run bench` on your own hardware.

## Error codes

`verifyRequest` never throws: every failure returns `{ ok: false, code, reason, label, ... }`.
`verifyRequestOrThrow` is the throwing twin — it raises a `VerifyError`
(an `Error` subclass, so existing generic `catch (e)` handlers keep working)
carrying the same machine-readable `.code`, plus the wire fields the
failure was read from (`.label`, `.keyId`, `.alg`, `.nonce`, `.tag`,
`.signatureAgent`, `.created`, `.expires`).
The async entry points have the same twins: `verifyRequestOrThrowAsync` /
`verifyAllLabelsOrThrowAsync` throw the same codes over
`verifyRequestAsync` / `verifyAllLabelsAsync` (the multi-label one
attaches the full per-label array as `.verifyResults`, like its sync
twin).
The response side uses the same codes: `verifyResponse` /
`verifyAllResponseLabels` return them, `verifyResponseOrThrow` /
`verifyAllResponseLabelsOrThrow` throw them (the multi-label one
attaches the full per-label array as `.verifyResults` on the error).
The request-side `verifyAllLabelsOrThrow` attaches the same full
per-label array as `.verifyResults` on its thrown error.

`VerifyError` is constructed as `new VerifyError(code, reason, options)`:
the first two arguments land on the instance unchanged (`.code` is the
`VerifyFailureCode` from the table below; `.reason` is the human text,
and it is also the `Error` `.message`, with `.name` set to
`"VerifyError"`), and `options` is a `VerifyErrorOptions` bag whose
fields the constructor copies onto the instance one for one:

| Field | Type | Notes |
| --- | --- | --- |
| `label` | `string` (required) | The signature label the failure belongs to. A failure no single label owns — a multi-label gate failure before any label could be read, or a multi-label call with no labels on the wire — reports under `""`. |
| `keyId?` | `string` | The `keyid` read from the signature-input, as seen on the wire. |
| `alg?` | `string` | The signature's algorithm: the wire `alg` parameter, or the effective algorithm on the paths that settle one when `alg` is absent (the `allowedAlgs` policy check reports the effective value). |
| `nonce?` | `string` | The `nonce` signature parameter, as seen on the wire. |
| `tag?` | `string` | The `tag` signature parameter, as seen on the wire. |
| `signatureAgent?` | `string` | The `Signature-Agent` member for this label, as seen on the wire. Echoed even on failure — on an `INVALID_SIGNATURE_AGENT` failure it carries the rejected member string, so the audit log shows exactly what was refused. |
| `created?` | `number` | The `created` signature parameter, Unix seconds as read on the wire. |
| `expires?` | `number` | The `expires` signature parameter, Unix seconds as read on the wire. |
| `verifyResults?` | `VerifyResult[]` | Per-label results in wire order, set only when the failure came out of a multi-label verification; the error itself reports the first failing label's code/reason/label, and the whole array rides along so a bad gateway signature cannot hide the merchant signature that verified. Stored as a detached copy of the array (the elements are shared), so mutating either array never affects the other. An empty array is stored as `[]`, distinct from absent. |

Every field above is an own property of the instance, in the order
`code`, `reason`, `label`, `keyId`, `alg`, `nonce`, `tag`,
`signatureAgent`, `created`, `expires`, `verifyResults`, `name`
(`message` and `stack` stay the non-enumerable `Error` plumbing).
An option the caller omitted — or passed explicitly as `undefined` —
reads back as `undefined` with the key still present, and
`JSON.stringify` omits it, so a structured log line carries exactly
the fields the failure had. Construction snapshots the options:
editing the bag (or its `verifyResults` array) afterwards never
reaches the error. The wire fields mirror `VerifyResult` one for
one, so a handler that catches the error audits the same values the
non-throwing call would have returned.

Codes are stable across versions; the human-readable `reason` strings are not.

Caller configuration errors are a separate channel from the codes above:
they throw a plain `Error`, never a `VerifyError`. One of them is the
fail-closed unknown-option check: `signRequest`, `verifyRequest`,
`verifyAllLabels`, `signResponse`, `verifyResponse`, and
`verifyAllResponseLabels` each scan their own options object first and
throw `invalid <caller> options: unknown option "<key>"` for any key the
entry point never reads — a misspelled freshness key (`maxSignatureAge`
for `maxSignatureAgeSec`, `requireNonces` for `requireNonce`) is rejected
instead of silently disabling the check it names. The same scan guards
the passthrough helpers at their own boundary (`verifiedFetch`,
`createVerifiedHandler`, `createVerifiedFetchHandler`); their nested
`sign` / `verify` objects are scanned by the entry points they delegate
to, in the pre-flight dry runs, before any network happens. `addSignature`
and `addResponseSignature` inherit the check through delegation.

| `code` | meaning |
|--------|---------|
| `MISSING_SIGNATURE_INPUT` | `signature-input` header absent |
| `MISSING_SIGNATURE` | `signature` header absent |
| `MALFORMED_SIGNATURE_INPUT` | `signature-input` present but unparseable — including a repeated covered component or more than 64 covered components (see `MAX_COVERED_COMPONENTS`) |
| `SIGNATURE_BASE_BUILD_FAILED` | covered components could not be rebuilt from the request |
| `MALFORMED_SIGNATURE` | `signature` present but unparseable |
| `SIGNATURE_INPUT_TOO_LARGE` | `signature-input` header exceeds the `VerifyOptions.maxSignatureInputLength` byte limit (default 65,536), rejected before any parsing |
| `SIGNATURE_TOO_LARGE` | `signature` header exceeds the `VerifyOptions.maxSignatureLength` byte limit (default 65,536), rejected before any parsing |
| `UNSUPPORTED_ALG` | `alg` parameter names an unsupported algorithm |
| `ALG_NOT_ALLOWED` | signature's algorithm (wire `alg`, or the effective algorithm when `alg` is absent: legacy `ed25519` default or `algFallback: "infer"` inference) is outside the opt-in `VerifyOptions.allowedAlgs` whitelist (or, per label, `VerifyAllOptions.allowedAlgsByLabel`); checked before any crypto work |
| `VERIFICATION_ERROR` | the crypto layer itself threw (e.g. malformed key material); also a request body that is neither a string, a Buffer, nor a Uint8Array when a body binding is checked |
| `SIGNATURE_MISMATCH` | cryptographic signature does not verify (wrong key or tampering) |
| `KEYID_MISMATCH` | signature's `keyid` does not match the verifier's `expectedKeyId` (or no `keyid` present) |
| `TAG_MISMATCH` | signature's `tag` does not match the verifier's `expectedTag` (or no `tag` present) |
| `KEY_RESOLUTION_FAILED` | `keyResolver` could not map the signature's `keyid` to a key (missing or unknown `keyid`) |
| `MISSING_CONTENT_DIGEST` | body present but no `sha-512` (preferred) or `sha-256` (fallback) entry in `content-digest`, or (with opt-in `requireContentDigest`) a non-empty body with no `content-digest` header at all |
| `BODY_DIGEST_MISMATCH` | body bytes do not match the signed `sha-512` (or `sha-256` fallback) digest |
| `EXPIRED` | `expires` timestamp is in the past (beyond tolerance) |
| `CREATED_IN_FUTURE` | `created` timestamp is in the future (beyond clock-skew tolerance) |
| `SIGNATURE_TOO_OLD` | `created` is older than the opt-in `VerifyOptions.maxSignatureAgeSec` window |
| `MISSING_CREATED` | `requireCreated` is set but the signature carries no `created` |
| `MISSING_EXPIRES` | `requireExpires` is set but the signature carries no `expires` |
| `INVALID_TIME_WINDOW` | both timestamps present but `expires` is earlier than `created` (signature already expired at birth; `expires === created` is allowed) |
| `NONCE_REPLAY` | nonce already seen within the replay-cache TTL (`VerifyOptions.replayCache`) |
| `NONCE_TOO_LONG` | `nonce` longer than `MAX_NONCE_LENGTH` (256 characters, the same cap the signer enforces in `signRequest`); checked before any cryptographic work and before the replay cache is consulted, so an over-long nonce never reaches the store; a nonce at exactly 256 characters still verifies (`tag` and `keyid` carry no such verify-side cap) |
| `MISSING_NONCE` | `requireNonce` is set but the signature carries no `nonce` (or an empty-string one) |
| `MISSING_TAG` | `requireTag` is set but the signature carries no `tag` (or an empty-string one) |
| `MISSING_REQUIRED_COMPONENT` | the signature omits a component required by `VerifyOptions.requiredComponents` (or, per label, by `VerifyAllOptions.requiredComponentsByLabel`) |
| `MISSING_STATUS` | `requireStatus` is set on a response verification but the signature does not cover `@status` (response side only: `verifyResponse` / `verifyAllResponseLabels` and their async twins; a `@status;req` component does not satisfy it) |
| `INVALID_SIGNATURE_AGENT` | the `Signature-Agent` member for this label is present but not a usable `https` URI (malformed header, non-string member, non-`https` or relative URI); checked after the cryptographic check and after keyid/tag pinning, and only when the signature binds the field as this label's agent member (bare `signature-agent` or `signature-agent;key="<label>"`) |
| `SIGNATURE_AGENT_MISMATCH` | the attributed `Signature-Agent` member does not match the verifier's `expectedSignatureAgent` pin (only when the caller opted in); includes a signature with no member and a member the signature never bound as this label's agent member; checked after the cryptographic check and after the `INVALID_SIGNATURE_AGENT` validity check, so forgeries still report `SIGNATURE_MISMATCH` |
| `EMPTY_COVERED_COMPONENTS` | the signature covers no components at all (`sig1=();…`); opt out per call with `VerifyOptions.allowEmptyCoveredComponents` (the RFC 9421 Appendix B.2.1 example is the canonical case for the opt-in) |
| `MISSING_REQUIRED_LABEL` | a label required by `VerifyAllOptions.requiredLabels` never appears on the wire (no entry for it in `signature-input`, or no `signature-input` header at all); reported as a synthetic per-label failure appended after the wire-order results |

```ts
import { verifyRequestOrThrow, isVerifyError } from "rfc9421-signing-demo";

try {
  const { label, keyId, alg } = verifyRequestOrThrow(req, { key: publicKey });
  // ...
} catch (e) {
  if (isVerifyError(e)) {
    if (e.code === "EXPIRED") { /* ask the client to re-sign */ }
    // e.reason carries the human-readable detail; e is still an Error.
  }
  throw e;
}
```

## Reproducibility

`npm test` runs 3721 tests including the RFC 9421 Appendix B.2.1, B.2.2, B.2.3, B.2.4, B.2.5 and B.2.6 independent interop vectors (all six verify end-to-end;
every vector's base also matches byte-for-byte — see Interoperability), a golden signature-base vector and a golden
`Content-Digest` vector (the latter cross-checked against `openssl`).
No external network access (the JWKS tests serve their key documents from
a loopback-only `http` server on an ephemeral port), no randomness in
assertions (keys are generated per-test but only round-trip properties
are asserted).

## License

MIT

See [CHANGELOG.md](CHANGELOG.md) for the release history.
