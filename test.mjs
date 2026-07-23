/**
 * test.mjs · behavioural test suite for si-didy-signer
 * ----------------------------------------------------
 * Every assertion is derived from actually importing ./si-didy-signer.js,
 * calling it, and asserting the observed return value. The suite exercises
 * the canonicaliser, the base64url codec, and the full sign/verify envelope
 * (accept path plus every documented rejection path).
 *
 * Run:  node test.mjs        (or)  npm test
 * A failing assertion throws and the process exits non-zero.
 *
 * The signer's Node key source reads a private PEM once and keeps it in
 * memory. The suite points it at a throwaway PEM under the OS temp dir so it
 * never touches a real key store, and removes the directory afterwards.
 */

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { mkdtemp, rm } from 'node:fs/promises';

import { SiDidySigner, canonicalise, toB64u, fromB64u } from './si-didy-signer.js';

let dir;
let signer;

before(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), 'sds-test-'));
  // filename must contain "private" so the module derives the public PEM name correctly
  signer = new SiDidySigner({ source: 'file', pemPath: path.join(dir, 'konomi.private.pem') });
  await signer.loadKey();
});

after(async () => {
  if (dir) await rm(dir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// canonicalisation — deterministic JSON, keys sorted at every depth
// ---------------------------------------------------------------------------

test('canonicalise sorts object keys lexicographically', () => {
  assert.equal(canonicalise({ b: 1, a: 2 }), '{"a":2,"b":1}');
});

test('canonicalise preserves array element order', () => {
  assert.equal(canonicalise([3, 1, 2]), '[3,1,2]');
});

test('canonicalise sorts nested objects but keeps arrays ordered', () => {
  assert.equal(
    canonicalise({ z: { y: 1, x: 2 }, a: [{ d: 4, c: 3 }] }),
    '{"a":[{"c":3,"d":4}],"z":{"x":2,"y":1}}'
  );
});

test('canonicalise renders primitives via JSON semantics', () => {
  assert.equal(canonicalise(null), 'null');
  assert.equal(canonicalise(42), '42');
  assert.equal(canonicalise(true), 'true');
  // string is JSON-escaped: a "b\c  ->  "a\"b\\c"
  assert.equal(canonicalise('a"b\\c'), '"a\\"b\\\\c"');
});

test('canonicalise is order-independent: two key orders collapse to one form', () => {
  assert.equal(canonicalise({ a: 1, b: 2 }), canonicalise({ b: 2, a: 1 }));
  assert.equal(canonicalise({ a: 1, b: 2 }), '{"a":1,"b":2}');
});

// ---------------------------------------------------------------------------
// base64url codec
// ---------------------------------------------------------------------------

test('toB64u emits url-safe, unpadded base64', () => {
  assert.equal(toB64u(new Uint8Array([0, 1, 2, 3])), 'AAECAw');   // padding stripped
  assert.equal(toB64u(new Uint8Array([0xfb, 0xff])), '-_8');      // '+'->'-', '/'->'_'
  assert.equal(toB64u(new Uint8Array([])), '');
});

test('fromB64u inverts toB64u and decodes a known value', () => {
  assert.deepEqual(Array.from(fromB64u('AAECAw')), [0, 1, 2, 3]);
  const bytes = new Uint8Array([10, 20, 30, 200, 255, 0, 1]);
  assert.deepEqual(Array.from(fromB64u(toB64u(bytes))), Array.from(bytes));
});

// ---------------------------------------------------------------------------
// key material
// ---------------------------------------------------------------------------

test('public key is a raw 32-byte Ed25519 key, 43 chars base64url', async () => {
  const kp = await signer.loadKey();
  assert.equal(kp.pubRaw.length, 32);
  const pub = await signer.pubB64u();
  assert.equal(pub.length, 43);
});

// ---------------------------------------------------------------------------
// wrap — attaching the signature envelope
// ---------------------------------------------------------------------------

test('wrap attaches the full envelope and preserves caller headers', async () => {
  const w = await signer.wrap({
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ hello: 'world', n: 2 })
  });
  assert.equal(w.headers['X-Konomi-Alg'], 'Ed25519');
  assert.equal(w.headers['X-Konomi-V'], '1');
  assert.equal(w.headers['content-type'], 'application/json');
  for (const h of ['X-Konomi-Pub', 'X-Konomi-Ts', 'X-Konomi-Nonce', 'X-Konomi-Digest', 'X-Konomi-Sig']) {
    assert.ok(w.headers[h], `expected header ${h} to be present`);
  }
});

test('wrap signs over the canonical body, not the raw bytes', async () => {
  const w = await signer.wrap({ method: 'POST', body: JSON.stringify({ n: 2, hello: 'world' }) });
  assert.equal(w._konomi.canonical, '{"hello":"world","n":2}');
});

// ---------------------------------------------------------------------------
// verifyWrapped — accept path and every rejection path
// ---------------------------------------------------------------------------

test('verifyWrapped accepts a genuine envelope', async () => {
  const w = await signer.wrap({ method: 'POST', body: JSON.stringify({ ok: 1 }) });
  const v = await signer.verifyWrapped({ method: 'POST', headers: w.headers, bodyStr: w.body });
  assert.equal(v.ok, true);
  assert.equal(v.reason, 'valid');
});

test('verifyWrapped rejects a tampered body with digest-mismatch', async () => {
  const w = await signer.wrap({ method: 'POST', body: JSON.stringify({ hello: 'world', n: 2 }) });
  const v = await signer.verifyWrapped({
    method: 'POST',
    headers: w.headers,
    bodyStr: JSON.stringify({ hello: 'WORLD', n: 2 })
  });
  assert.deepEqual({ ok: v.ok, reason: v.reason }, { ok: false, reason: 'digest-mismatch' });
});

test('verifyWrapped rejects a forged signature with bad-sig', async () => {
  const w = await signer.wrap({ method: 'POST', body: JSON.stringify({ hello: 'world' }) });
  const headers = { ...w.headers };
  const sig = fromB64u(headers['X-Konomi-Sig']);
  sig[0] ^= 0xff;                       // flip a bit — body/digest still match
  headers['X-Konomi-Sig'] = toB64u(sig);
  const v = await signer.verifyWrapped({ method: 'POST', headers, bodyStr: w.body });
  assert.deepEqual({ ok: v.ok, reason: v.reason }, { ok: false, reason: 'bad-sig' });
});

test('verifyWrapped rejects when envelope headers are missing', async () => {
  const w = await signer.wrap({ method: 'POST', body: JSON.stringify({ ok: 1 }) });
  const v = await signer.verifyWrapped({ method: 'POST', headers: {}, bodyStr: w.body });
  assert.deepEqual({ ok: v.ok, reason: v.reason }, { ok: false, reason: 'missing-headers' });
});

test('verifyWrapped rejects a stale timestamp (older than 5 min)', async () => {
  const w = await signer.wrap({ method: 'POST', body: JSON.stringify({ ok: 1 }) });
  const headers = { ...w.headers, 'X-Konomi-Ts': String(Date.now() - 6 * 60_000) };
  const v = await signer.verifyWrapped({ method: 'POST', headers, bodyStr: w.body });
  assert.deepEqual({ ok: v.ok, reason: v.reason }, { ok: false, reason: 'stale' });
});

test('verifyWrapped rejects a future timestamp (more than 30s ahead)', async () => {
  const w = await signer.wrap({ method: 'POST', body: JSON.stringify({ ok: 1 }) });
  const headers = { ...w.headers, 'X-Konomi-Ts': String(Date.now() + 60_000) };
  const v = await signer.verifyWrapped({ method: 'POST', headers, bodyStr: w.body });
  assert.deepEqual({ ok: v.ok, reason: v.reason }, { ok: false, reason: 'future' });
});

test('reordered keys produce an identical digest (canonical binding)', async () => {
  const a = await signer.wrap({ method: 'POST', body: JSON.stringify({ a: 1, b: 2 }) });
  const b = await signer.wrap({ method: 'POST', body: JSON.stringify({ b: 2, a: 1 }) });
  assert.equal(a._konomi.canonical, b._konomi.canonical);
  assert.equal(a.headers['X-Konomi-Digest'], b.headers['X-Konomi-Digest']);
});

test('verifyWrapped tolerates lower-cased header names and method', async () => {
  const w = await signer.wrap({ method: 'POST', body: JSON.stringify({ ok: 1 }) });
  const lower = {};
  for (const [k, val] of Object.entries(w.headers)) lower[k.toLowerCase()] = val;
  const v1 = await signer.verifyWrapped({ method: 'POST', headers: lower, bodyStr: w.body });
  assert.equal(v1.ok, true);
  const v2 = await signer.verifyWrapped({ method: 'post', headers: w.headers, bodyStr: w.body });
  assert.equal(v2.ok, true);
});

test('an empty body yields an empty digest and still verifies', async () => {
  const w = await signer.wrap({ method: 'POST', body: '' });
  assert.equal(w.headers['X-Konomi-Digest'], '');
  const v = await signer.verifyWrapped({ method: 'POST', headers: w.headers, bodyStr: '' });
  assert.equal(v.ok, true);
});

// ---------------------------------------------------------------------------
// sign / verify primitives
// ---------------------------------------------------------------------------

test('sign produces a 64-byte signature that verify accepts and rejects on change', async () => {
  const kp = await signer.loadKey();
  const msg = new TextEncoder().encode('bind-this-message');
  const sig = await signer.sign(msg);
  assert.equal(sig.length, 64);
  assert.equal(await signer.verify(msg, sig, kp.pubRaw), true);
  const altered = new TextEncoder().encode('bind-this-messagX');
  assert.equal(await signer.verify(altered, sig, kp.pubRaw), false);
});
