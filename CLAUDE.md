# CLAUDE.md · si-didy-signer

Guidance for an AI agent working in this repository.

## What this is

`si-didy-signer` is a small, dependency-free ES module that adds a per-request
Ed25519 signature envelope to outbound HTTP calls. The signing key stays on the
origin device (non-extractable `CryptoKey` in the browser, a local PEM in Node),
so a stolen bearer token cannot forge a request. A verifier recomputes a digest
of the canonical request body and checks the signature.

Read `SPEC.md` for the full data model, header set, and invariants before
changing anything.

## Files

- `si-didy-signer.js` — the module: `SiDidySigner` class, `canonicalise`, and the
  `toB64u` / `fromB64u` base64url codec. This is the code under test.
- `verifier-server.mjs` — a local Node proxy that verifies envelopes and forwards.
- `index.html` — a single-file dashboard for signing and verifying by hand.
- `test.mjs` — the behavioural test suite (run with `npm test`).
- `SPEC.md` — the design note and the list of invariants.

## Invariants an agent must preserve

Do not change behaviour that the suite pins down (see `SPEC.md` §5 for the full
list). In particular:

1. **Canonicalisation is deterministic** — object keys sorted at every depth,
   array order preserved, no whitespace. Reordering object keys must not change
   the digest.
2. **The base64url codec round-trips** and uses the url-safe, unpadded alphabet.
3. **The envelope is complete** — `wrap` attaches all seven `X-Konomi-*` headers
   and keeps caller headers.
4. **The rejection reasons are stable** — `verifyWrapped` returns exactly
   `digest-mismatch`, `bad-sig`, `missing-headers`, `stale`, or `future` for the
   corresponding failure, and `valid` on success.
5. **The private key never leaves the device** — never add a code path that
   serialises or transmits private key material.

If you change the signed-material layout, the header set, or the canonical form,
bump the envelope version (`X-Konomi-V`) as required by `SPEC.md` §7.

## How to run the tests

```
npm test
```

This runs `node test.mjs`, which imports `./si-didy-signer.js`, exercises the
canonicaliser, the codec, and the full sign/verify envelope (accept plus every
rejection path), and exits non-zero if any assertion fails. The suite writes a
throwaway key under the OS temp directory and removes it afterwards; it does not
touch a real key store.
