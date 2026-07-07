#!/usr/bin/env node
/**
 * verifier-server.mjs · local Konomi-verifying proxy for outbound Claude calls
 * ---------------------------------------------------------------------------
 * Point si-didy at http://127.0.0.1:4319/v1/messages instead of
 * https://api.anthropic.com/v1/messages. This proxy verifies the Konomi
 * signature FIRST, then forwards to Anthropic. Unsigned or bad-sig
 * requests are refused with 401 before ever hitting the wire.
 *
 * Env:
 *   PORT              default 4319
 *   ANTHROPIC_BASE    default https://api.anthropic.com
 *   ALLOWED_PUBS      comma-separated base64url raw Ed25519 pubkeys
 *                     (Simon's Konomi pub). If unset, any well-signed
 *                     request is accepted — trust-on-first-use mode.
 */

import http from 'node:http';
import https from 'node:https';
import { URL } from 'node:url';
import { SiDidySigner } from './si-didy-signer.js';

const PORT           = Number(process.env.PORT || 4319);
const ANTHROPIC_BASE = process.env.ANTHROPIC_BASE || 'https://api.anthropic.com';
const ALLOWED_PUBS   = (process.env.ALLOWED_PUBS || '').split(',').map(s => s.trim()).filter(Boolean);

const signer = new SiDidySigner({ source: 'file' });
await signer.loadKey();

const stats = { accepted: 0, rejected: 0, forwarded: 0, byReason: {} };

function readBody (req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end',  () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function bump (reason) {
  stats.byReason[reason] = (stats.byReason[reason] || 0) + 1;
}

const server = http.createServer(async (req, res) => {
  // CORS · local browser callers
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin':  '*',
      'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
      'Access-Control-Allow-Headers': 'content-type, x-api-key, anthropic-version, x-konomi-pub, x-konomi-ts, x-konomi-nonce, x-konomi-digest, x-konomi-sig, x-konomi-alg, x-konomi-v'
    });
    return res.end();
  }

  // stats endpoint
  if (req.url === '/__konomi/stats') {
    res.writeHead(200, { 'content-type': 'application/json', 'Access-Control-Allow-Origin': '*' });
    return res.end(JSON.stringify({ ...stats, pub: await signer.pubB64u() }, null, 2));
  }
  if (req.url === '/__konomi/pub') {
    res.writeHead(200, { 'content-type': 'text/plain', 'Access-Control-Allow-Origin': '*' });
    return res.end(await signer.pubB64u());
  }

  if (req.method !== 'POST') {
    res.writeHead(405, { 'content-type': 'text/plain' });
    return res.end('method not allowed · POST only');
  }

  const bodyStr = await readBody(req);
  const verdict = await signer.verifyWrapped({
    method: req.method,
    headers: req.headers,
    bodyStr
  });

  if (!verdict.ok) {
    stats.rejected++;
    bump(verdict.reason);
    res.writeHead(401, { 'content-type': 'application/json', 'Access-Control-Allow-Origin': '*' });
    return res.end(JSON.stringify({ error: 'konomi-verify-failed', reason: verdict.reason }));
  }

  if (ALLOWED_PUBS.length && !ALLOWED_PUBS.includes(verdict.pub)) {
    stats.rejected++;
    bump('pub-not-allowed');
    res.writeHead(403, { 'content-type': 'application/json', 'Access-Control-Allow-Origin': '*' });
    return res.end(JSON.stringify({ error: 'konomi-pub-not-allowed' }));
  }

  stats.accepted++;
  bump('valid');

  // forward to Anthropic
  const target = new URL(req.url, ANTHROPIC_BASE);
  const headers = { ...req.headers };
  delete headers.host;
  delete headers['content-length'];

  const upstream = https.request({
    method: 'POST',
    hostname: target.hostname,
    path: target.pathname + target.search,
    headers
  }, upRes => {
    stats.forwarded++;
    res.writeHead(upRes.statusCode || 502, {
      ...upRes.headers,
      'Access-Control-Allow-Origin': '*',
      'X-Konomi-Verified': verdict.pub
    });
    upRes.pipe(res);
  });

  upstream.on('error', err => {
    res.writeHead(502, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'upstream-failed', message: err.message }));
  });

  upstream.write(bodyStr);
  upstream.end();
});

server.listen(PORT, '127.0.0.1', async () => {
  console.log(`[si-didy-signer] verifier-server listening on 127.0.0.1:${PORT}`);
  console.log(`[si-didy-signer] Konomi pub: ${await signer.pubB64u()}`);
  console.log(`[si-didy-signer] forwarding to ${ANTHROPIC_BASE}`);
  if (ALLOWED_PUBS.length) {
    console.log(`[si-didy-signer] allowlist: ${ALLOWED_PUBS.length} pub(s)`);
  } else {
    console.log(`[si-didy-signer] allowlist empty · trust-on-first-use mode`);
  }
});
