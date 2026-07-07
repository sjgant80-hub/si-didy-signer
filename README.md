# si-didy-signer

> ◊ · κ = 1 · **PRIVATE** · Konomi identity binding for every outbound Claude call
> NiceAssOS L1 sensor upgrade · pairs with L7 identity (konomi-signer)
> Architecture: Simon Gant · builds on the Thomas-authored Ed25519 primitive

## Why this exists

Today, si-didy calls Claude with an OAuth token in the header. If that token
gets exfiltrated — by a compromised browser extension, a leaked env var, a
sloppy screenshot — an attacker can impersonate Simon indefinitely, until the
token is revoked. The attacker's requests look identical to Simon's.

**si-didy-signer breaks that.** Every outbound Claude call is signed with a
Konomi Ed25519 private key that never leaves the device:

- **browser** → non-extractable Web Crypto `CryptoKey` in IndexedDB
- **Node**    → `~/.niceassos/konomi.private.pem` (mode 0600), read once, kept in memory

Claude-side (or a local verifying proxy) checks the signature against Simon's
registered public key. If sig is missing, malformed, or was made against a
different body → **refuse the call**. Token theft alone is no longer enough.
The attacker would also need the private key material, which never touches
any wire.

## Signature envelope

Every request gains six headers:

| Header             | Meaning                                                 |
|--------------------|---------------------------------------------------------|
| `X-Konomi-V`       | envelope version (`1`)                                  |
| `X-Konomi-Alg`     | `Ed25519`                                               |
| `X-Konomi-Pub`     | base64url raw 32-byte public key                        |
| `X-Konomi-Ts`      | millisecond unix timestamp (freshness window: ±5 min)   |
| `X-Konomi-Nonce`   | 16 random bytes, base64url                              |
| `X-Konomi-Digest`  | base64url SHA-256 of canonical body                     |
| `X-Konomi-Sig`     | base64url Ed25519 signature over the material below     |

The signed material is:

```
METHOD \n TIMESTAMP \n NONCE \n DIGEST
```

Signing the digest keeps the header small; the digest is over the
**canonical** body (deterministic JSON, keys sorted lexicographically at every
depth, no whitespace) so byte-order rearrangement can't smuggle a mismatch
between what was signed and what was sent.

## Integration hook

Where si-didy calls Claude today:

```js
const res = await fetch('https://api.anthropic.com/v1/messages', {
  method: 'POST',
  headers: { 'content-type': 'application/json', 'x-api-key': KEY },
  body: JSON.stringify(payload)
});
```

Replace with:

```js
import { SiDidySigner } from './si-didy-signer.js';
const signer = new SiDidySigner({ source: 'idb' }); // or 'file' in Node
await signer.loadKey();

const signed = await signer.wrap({
  method:  'POST',
  headers: { 'content-type': 'application/json', 'x-api-key': KEY },
  body:    JSON.stringify(payload)
});
const res = await fetch('https://api.anthropic.com/v1/messages', signed);
```

Or point at the local verifying proxy and get an extra defensive layer for
free:

```js
const res = await fetch('http://127.0.0.1:4319/v1/messages', signed);
```

## Local verifier

`verifier-server.mjs` runs on `127.0.0.1:4319`. It:

1. Reads every incoming POST body.
2. Recomputes the canonical body → digest.
3. Verifies the Ed25519 signature over `METHOD \n TS \n NONCE \n DIGEST`.
4. Enforces a ±5-minute timestamp freshness window.
5. Optionally checks pub against `ALLOWED_PUBS` env allowlist.
6. Forwards to `api.anthropic.com` on success. Returns 401/403 on failure.

```bash
# default: any well-signed request accepted (trust-on-first-use)
node verifier-server.mjs

# strict mode: only Simon's registered pub accepted
ALLOWED_PUBS=YOUR_KONOMI_PUB_BASE64URL node verifier-server.mjs
```

Live stats at `http://127.0.0.1:4319/__konomi/stats`. The dashboard polls
this every 8s.

## Why identity binding beats OAuth alone

OAuth tokens are **bearer credentials** — whoever possesses the string is
treated as the principal. They rotate. They can be revoked. But between
compromise and detection, the attacker has full authority.

Konomi identity binding is **proof of possession** — every request carries a
fresh proof that the caller controls a private key that never leaves the
origin device. Token theft alone yields nothing. Even if the token AND the
signed request are captured together, the nonce + timestamp make replay a
five-minute window; an allowlist of registered pubs shrinks that further.

This is the same shape as SPIFFE workload identity, mTLS, or Sigstore
attestations — pushed down into a header the app layer can enforce.

## Dashboard

`index.html` is a private single-file dashboard:

- Displays the device's Konomi pubkey (base64url, one-click copy)
- Sign panel: paste any JSON payload → see the canonicalised body,
  digest, and signature envelope
- Verify panel: three attack scenarios
  - **verify last envelope** → VALID
  - **tamper &amp; verify** → REFUSED (digest-mismatch)
  - **forge sig &amp; verify** → REFUSED (bad-sig)
- Verifier stats panel: live poll of the local proxy

## Files

- `si-didy-signer.js` — the module. `SiDidySigner` class + canonicaliser + b64u helpers.
- `verifier-server.mjs` — Node middleware proxy (127.0.0.1:4319).
- `index.html` — dashboard.
- `manifest.webmanifest`, `sw.js`, `.nojekyll` — PWA + Pages plumbing.
- `LICENSE` — MIT (module code) · dashboard framing stays private.

## Status

Private. L1 sensor upgrade for si-didy. Not yet load-bearing across the
estate — grafts in once Simon points si-didy's fetch layer through it.

---

*◊·κ=1 · the body is the receipt · do not redistribute*
