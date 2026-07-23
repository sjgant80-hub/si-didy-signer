# SPEC · si-didy-signer

Design note for the `si-didy-signer` module. Engineering scope only: data
model, algorithms, invariants, public API, determinism, and versioning. This
document is the durable record of what the code is supposed to do, so that a
reviewer can decide whether an observed behaviour is correct or a defect.

- **Status:** Accepted
- **Envelope version:** `1` (the `X-Konomi-V` header value)
- **Module:** `si-didy-signer.js` (ES module; runs unmodified in Node ≥18 and in
  browsers via Web Crypto)

## 1. Purpose

Outbound HTTP calls today authenticate with a bearer token in a header. Anyone
who captures that token can replay it until it is revoked. This module adds a
per-request **proof of possession**: each request carries an Ed25519 signature
over a canonical digest of its body, made with a private key that never leaves
the origin device. A stolen bearer token alone can no longer forge a request,
because the attacker does not hold the signing key.

The signature travels as a small set of headers (the "envelope"). A verifier —
the bundled `verifier-server.mjs`, or the peer receiving the request —
recomputes the digest and checks the signature before trusting the call.

## 2. Data model

### 2.1 Key material

| Runtime | Storage | Extractable |
|---------|---------|-------------|
| Browser | non-extractable `CryptoKey` in IndexedDB (`si-didy-signer` db) | no |
| Node    | PKCS#8 PEM at `~/.niceassos/konomi.private.pem`, read once into memory | key stays on disk, mode `0600` |

The public key is published in raw 32-byte Ed25519 form, encoded base64url
(43 characters, unpadded). On Node, if no PEM exists one is generated and
persisted locally; the private key is never transmitted.

### 2.2 The signature envelope

Every wrapped request gains seven headers:

| Header             | Meaning                                             |
|--------------------|-----------------------------------------------------|
| `X-Konomi-V`       | envelope version, currently `1`                     |
| `X-Konomi-Alg`     | signature algorithm, `Ed25519`                      |
| `X-Konomi-Pub`     | base64url raw 32-byte public key                    |
| `X-Konomi-Ts`      | millisecond Unix timestamp of signing               |
| `X-Konomi-Nonce`   | 16 random bytes, base64url                          |
| `X-Konomi-Digest`  | base64url SHA-256 of the canonical body (empty if no body) |
| `X-Konomi-Sig`     | base64url Ed25519 signature over the signed material |

The **signed material** is the byte string:

```
METHOD "\n" TIMESTAMP "\n" NONCE "\n" DIGEST
```

Signing the digest rather than the whole body keeps the header small; the digest
is taken over the canonical body so a byte-order rearrangement cannot produce a
body that hashes differently from what was signed.

## 3. Canonicalisation

`canonicalise(value)` produces deterministic JSON (an RFC 8785-style subset):

1. Object keys are sorted lexicographically **at every depth**.
2. Array element order is **preserved** (arrays are ordered data).
3. No insignificant whitespace is emitted.
4. Primitives and string escaping follow standard `JSON.stringify` semantics.

The defining property: two inputs that differ only in object-key order produce
byte-identical output, and therefore the same digest and the same signature
input.

## 4. Public API

Exported from `si-didy-signer.js`:

- `canonicalise(value) -> string` — deterministic JSON of a JSON-compatible value.
- `toB64u(bytes) -> string` — url-safe, unpadded base64 of a byte array.
- `fromB64u(string) -> Uint8Array` — inverse of `toB64u`.
- `class SiDidySigner`
  - `new SiDidySigner({ source, pemPath?, keypair? })` — `source` is `'idb'`
    (browser) or `'file'` (Node).
  - `loadKey()` — resolve key material; idempotent.
  - `pubB64u()` — the base64url public key.
  - `sign(bytes) -> Uint8Array` — raw Ed25519 signature (64 bytes).
  - `verify(bytes, sig, pubRaw) -> boolean` — verify against a raw 32-byte key.
  - `wrap(fetchInit) -> fetchInit'` — return the request with envelope headers added.
  - `verifyWrapped({ method, headers, bodyStr }) -> { ok, reason, pub? }` —
    recompute and check an incoming envelope.

## 5. Invariants

These are the properties the test suite pins to observed behaviour:

- **I1 — Canonical determinism.** `canonicalise` sorts keys at every depth,
  preserves array order, and is order-independent for objects.
- **I2 — Codec round-trip.** `fromB64u(toB64u(b))` reproduces `b`; the alphabet
  is url-safe (`-`, `_`) and unpadded.
- **I3 — Key shape.** The public key is exactly 32 raw bytes / 43 base64url chars;
  a signature is exactly 64 bytes.
- **I4 — Envelope completeness.** `wrap` attaches all seven `X-Konomi-*` headers
  and preserves caller-supplied headers.
- **I5 — Canonical binding.** The digest and signature are taken over the
  canonical body, so reordered object keys yield an identical digest.
- **I6 — Accept path.** A freshly wrapped request verifies with `reason: "valid"`.
- **I7 — Rejection paths.** Verification fails with a specific reason for each
  failure mode: `digest-mismatch` (body tampered), `bad-sig` (signature forged),
  `missing-headers` (envelope absent), `stale` (timestamp older than 5 minutes),
  `future` (timestamp more than 30 seconds ahead).
- **I8 — Case tolerance.** Header lookup is case-insensitive and the method is
  upper-cased before verification.

## 6. Determinism and freshness

The signed material is fully determined by method, timestamp, nonce, and digest.
Given the same key and the same four inputs, signing is reproducible. Two
sources of non-determinism are deliberate and confined to `wrap`: the timestamp
(`Date.now()`) and the 16-byte random nonce. They exist to bound replay — a
captured envelope is only accepted inside a ±5-minute / −30-second window, and
an optional public-key allowlist narrows acceptance further.

## 7. Versioning

The envelope version is carried in `X-Konomi-V`. Any change to the signed-material
layout, the header set, or the canonicalisation rules is a breaking change and
must increment that version so a verifier can refuse envelopes it does not
understand.
