/**
 * si-didy-signer · Konomi identity binding for outbound Claude calls
 * ---------------------------------------------------------------
 * Every fetch to api.anthropic.com is wrapped with an Ed25519 signature
 * over the canonicalised request body. Claude-side (or a local verifying
 * proxy at 127.0.0.1:4319) checks the signature against Simon's registered
 * Konomi pub key. If OAuth token is stolen, attacker still can't forge the
 * signature without the private key. Token compromise stops mattering.
 *
 * Private key stays local:
 *   · browser  → Web Crypto non-extractable CryptoKey in IndexedDB
 *   · Node     → ~/.niceassos/konomi.private.pem read once, kept in memory
 *
 * Never send the private key over any wire. Ever.
 *
 *  ◊·κ=φ⁴ · NiceAssOS L7 identity · L1 sensor upgrade
 */

const IDB_NAME  = 'si-didy-signer';
const IDB_STORE = 'konomi';
const IDB_KEY   = 'keypair';

// ------------------------------------------------------------
// helpers
// ------------------------------------------------------------

const isNode = typeof window === 'undefined'
            && typeof process !== 'undefined'
            && !!process.versions?.node;

function toB64u (bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  const b64 = (isNode ? Buffer.from(b).toString('base64') : btoa(s));
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromB64u (str) {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  if (isNode) return new Uint8Array(Buffer.from(b64, 'base64'));
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function utf8 (str) {
  return new TextEncoder().encode(str);
}

// ------------------------------------------------------------
// canonicalisation · RFC 8785-lite for our subset
// ------------------------------------------------------------

/**
 * Deterministic JSON: keys sorted lexicographically at every depth,
 * no whitespace, standard JSON escaping. Same input → same bytes on
 * every runtime. This is what gets signed.
 */
function canonicalise (value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalise).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalise(value[k])).join(',') + '}';
}

// ------------------------------------------------------------
// storage · browser IndexedDB
// ------------------------------------------------------------

function idbOpen () {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(IDB_STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror   = () => reject(req.error);
  });
}

async function idbGet (key) {
  const db = await idbOpen();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readonly');
    const r  = tx.objectStore(IDB_STORE).get(key);
    r.onsuccess = () => resolve(r.result);
    r.onerror   = () => reject(r.error);
  });
}

async function idbPut (key, val) {
  const db = await idbOpen();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readwrite');
    const r  = tx.objectStore(IDB_STORE).put(val, key);
    r.onsuccess = () => resolve();
    r.onerror   = () => reject(r.error);
  });
}

// ------------------------------------------------------------
// key material
// ------------------------------------------------------------

async function generateBrowserKeypair () {
  // Web Crypto Ed25519 · non-extractable private key
  const kp = await crypto.subtle.generateKey(
    { name: 'Ed25519' },
    false,   // private key non-extractable
    ['sign', 'verify']
  );
  // export the pub for advertisement
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  return { privateKey: kp.privateKey, publicKey: kp.publicKey, pubRaw: rawPub };
}

async function loadOrGenerateBrowserKeypair () {
  let stored = await idbGet(IDB_KEY);
  if (stored?.privateKey && stored?.publicKey) return stored;
  const fresh = await generateBrowserKeypair();
  // CryptoKey objects ARE structured-cloneable; IDB stores them intact
  await idbPut(IDB_KEY, fresh);
  return fresh;
}

// ------------------------------------------------------------
// SiDidySigner class
// ------------------------------------------------------------

class SiDidySigner {
  /**
   * @param {object}  opts
   * @param {'idb'|'file'|'inline'} [opts.source] where the key lives
   * @param {string}  [opts.pemPath]  Node only · path to private PEM (default ~/.niceassos/konomi.private.pem)
   * @param {object}  [opts.keypair]  inline keypair (advanced · testing)
   */
  constructor (opts = {}) {
    this.source  = opts.source  || (isNode ? 'file' : 'idb');
    this.pemPath = opts.pemPath || null;
    this._keypair = opts.keypair || null;
    this._pubB64u = null;
  }

  async loadKey () {
    if (this._keypair) return this._keypair;

    if (this.source === 'idb') {
      this._keypair = await loadOrGenerateBrowserKeypair();
    } else if (this.source === 'file') {
      // Node · read PEM, import via node:crypto, keep in memory only
      const path  = await import('node:path');
      const os    = await import('node:os');
      const fs    = await import('node:fs/promises');
      const nodeC = await import('node:crypto');

      const home    = os.homedir();
      const pemPath = this.pemPath || path.join(home, '.niceassos', 'konomi.private.pem');

      let pem;
      try {
        pem = await fs.readFile(pemPath, 'utf8');
      } catch {
        // generate a fresh keypair, persist locally · never leaves disk
        const { publicKey, privateKey } = nodeC.generateKeyPairSync('ed25519');
        const privPem = privateKey.export({ format: 'pem', type: 'pkcs8' });
        const pubPem  = publicKey .export({ format: 'pem', type: 'spki'  });
        await fs.mkdir(path.dirname(pemPath), { recursive: true });
        await fs.writeFile(pemPath, privPem, { mode: 0o600 });
        await fs.writeFile(pemPath.replace(/private/, 'public'), pubPem, { mode: 0o644 });
        pem = privPem;
      }

      const privateKey = nodeC.createPrivateKey(pem);
      const publicKey  = nodeC.createPublicKey(privateKey);
      const pubRaw     = publicKey.export({ format: 'der', type: 'spki' }).slice(-32);
      this._keypair    = { privateKey, publicKey, pubRaw, _isNode: true };
    } else {
      throw new Error(`si-didy-signer: unknown source "${this.source}"`);
    }
    this._pubB64u = toB64u(this._keypair.pubRaw);
    return this._keypair;
  }

  async pubB64u () {
    if (!this._pubB64u) await this.loadKey();
    return this._pubB64u;
  }

  async sign (bytes) {
    const kp = await this.loadKey();
    if (kp._isNode) {
      const nodeC = await import('node:crypto');
      const sig   = nodeC.sign(null, Buffer.from(bytes), kp.privateKey);
      return new Uint8Array(sig);
    }
    const sig = await crypto.subtle.sign('Ed25519', kp.privateKey, bytes);
    return new Uint8Array(sig);
  }

  async verify (bytes, sig, pubRaw) {
    if (isNode) {
      const nodeC = await import('node:crypto');
      // reconstruct SPKI DER from raw 32-byte pub
      const spki = Buffer.concat([
        Buffer.from([0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]),
        Buffer.from(pubRaw)
      ]);
      const pubKey = nodeC.createPublicKey({ key: spki, format: 'der', type: 'spki' });
      return nodeC.verify(null, Buffer.from(bytes), pubKey, Buffer.from(sig));
    }
    const pubKey = await crypto.subtle.importKey(
      'raw', pubRaw, { name: 'Ed25519' }, false, ['verify']
    );
    return crypto.subtle.verify('Ed25519', pubKey, sig, bytes);
  }

  canonicalise (payload) {
    return canonicalise(payload);
  }

  /**
   * Wrap a fetch init (POST body + headers) with Konomi identity headers.
   *   X-Konomi-Pub    · base64url raw Ed25519 pub (32B)
   *   X-Konomi-Ts     · ms unix timestamp
   *   X-Konomi-Nonce  · 16-byte random base64url
   *   X-Konomi-Sig    · Ed25519 sig over ts + '.' + nonce + '.' + sha256(canonicalBody)
   *
   * Signing over the digest keeps the header small; canonical body is what
   * gets digested so byte-order can't smuggle a mismatch.
   */
  async wrap (fetchInit = {}) {
    await this.loadKey();
    const method = (fetchInit.method || 'POST').toUpperCase();
    const bodyStr = typeof fetchInit.body === 'string'
      ? fetchInit.body
      : (fetchInit.body ? JSON.stringify(fetchInit.body) : '');

    let canonical = '';
    if (bodyStr) {
      try {
        const parsed = JSON.parse(bodyStr);
        canonical = this.canonicalise(parsed);
      } catch {
        canonical = bodyStr; // non-JSON body signed as-is
      }
    }

    const ts   = Date.now().toString();
    const nRaw = new Uint8Array(16);
    if (isNode) {
      const nodeC = await import('node:crypto');
      nodeC.randomFillSync(nRaw);
    } else {
      crypto.getRandomValues(nRaw);
    }
    const nonce = toB64u(nRaw);

    // digest of canonical body
    let digestB64u = '';
    if (canonical) {
      const bytes = utf8(canonical);
      const hash = isNode
        ? new Uint8Array((await import('node:crypto')).createHash('sha256').update(bytes).digest())
        : new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
      digestB64u = toB64u(hash);
    }

    const material = utf8(`${method}\n${ts}\n${nonce}\n${digestB64u}`);
    const sig      = await this.sign(material);

    const headers = { ...(fetchInit.headers || {}) };
    headers['X-Konomi-Pub']    = await this.pubB64u();
    headers['X-Konomi-Ts']     = ts;
    headers['X-Konomi-Nonce']  = nonce;
    headers['X-Konomi-Digest'] = digestB64u;
    headers['X-Konomi-Sig']    = toB64u(sig);
    headers['X-Konomi-Alg']    = 'Ed25519';
    headers['X-Konomi-V']      = '1';

    return {
      ...fetchInit,
      method,
      body: bodyStr || fetchInit.body,
      headers,
      _konomi: { method, ts, nonce, digest: digestB64u, sig: toB64u(sig), pub: await this.pubB64u(), canonical }
    };
  }

  /**
   * Verify a wrapped request (from headers). Used by verifier-server.mjs.
   */
  async verifyWrapped ({ method, headers, bodyStr }) {
    const pub    = headers['x-konomi-pub']    || headers['X-Konomi-Pub'];
    const ts     = headers['x-konomi-ts']     || headers['X-Konomi-Ts'];
    const nonce  = headers['x-konomi-nonce']  || headers['X-Konomi-Nonce'];
    const digest = headers['x-konomi-digest'] || headers['X-Konomi-Digest'];
    const sig    = headers['x-konomi-sig']    || headers['X-Konomi-Sig'];
    if (!pub || !ts || !nonce || !sig) return { ok: false, reason: 'missing-headers' };

    // freshness · reject if older than 5 min or 30s in future
    const age = Date.now() - Number(ts);
    if (age > 5 * 60_000)  return { ok: false, reason: 'stale' };
    if (age < -30_000)     return { ok: false, reason: 'future' };

    // recompute digest of canonical body
    let recomputed = '';
    if (bodyStr) {
      let canonical = bodyStr;
      try { canonical = canonicalise(JSON.parse(bodyStr)); } catch {}
      const bytes = utf8(canonical);
      const hash = isNode
        ? new Uint8Array((await import('node:crypto')).createHash('sha256').update(bytes).digest())
        : new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
      recomputed = toB64u(hash);
    }
    if (recomputed !== digest) return { ok: false, reason: 'digest-mismatch' };

    const material = utf8(`${method.toUpperCase()}\n${ts}\n${nonce}\n${digest}`);
    const ok = await this.verify(material, fromB64u(sig), fromB64u(pub));
    return { ok, reason: ok ? 'valid' : 'bad-sig', pub };
  }
}

// ------------------------------------------------------------
// exports
// ------------------------------------------------------------

if (typeof window !== 'undefined') {
  window.SiDidySigner = SiDidySigner;
  window.__konomiCanonicalise = canonicalise;
}
export { SiDidySigner, canonicalise, toB64u, fromB64u };
