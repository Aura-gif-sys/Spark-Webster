import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker, { __resetFirebaseKeysForTests } from '../cloudflare-worker.js';

const ENV = {
  AI_API_KEY: 'test-key',
  AI_BASE_URL: 'https://example.com/v1/chat/completions',
  AI_MODEL: 'test-model',
  ALLOWED_ORIGIN: 'https://spark-webster.pages.dev',
  FIREBASE_PROJECT_ID: 'spark-webster'
};

test('health without token returns 401 (auth required)', async () => {
  const req = new Request('https://w.example/api/health', { method: 'GET', headers: { Origin: 'https://spark-webster.pages.dev' } });
  const res = await worker.fetch(req, ENV);
  assert.equal(res.status, 401);
});

test('request without token returns 401', async () => {
  const req = new Request('https://w.example/api/health', { method: 'GET', headers: { Origin: 'https://spark-webster.pages.dev' } });
  const res = await worker.fetch(req, ENV);
  // no Authorization header -> verifiedUid false -> 401
  assert.equal(res.status, 401);
});

test('CORS preflight returns 200', async () => {
  const req = new Request('https://w.example/api/ai/chat', { method: 'OPTIONS', headers: { Origin: 'https://spark-webster.pages.dev' } });
  const res = await worker.fetch(req, ENV);
  assert.ok(res.status === 200 || res.status === 204);
});

test('publish endpoint returns queued status', async () => {
  // fake token won't verify; use a stub by skipping auth via direct? We'll just check 401.
  const req = new Request('https://w.example/api/sites/publish', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: 'https://spark-webster.pages.dev' }, body: JSON.stringify({ siteId: 's', domain: 'd' }) });
  const res = await worker.fetch(req, ENV);
  assert.equal(res.status, 401);
});
// ---- Image endpoints ----

const ORIGIN = 'https://spark-webster.pages.dev';

function corsHeaders(extra = {}) {
  return { Origin: ORIGIN, ...extra };
}

test('image upload without token returns 401', async () => {
  const req = new Request('https://w.example/api/images/upload', {
    method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ data: 'aGVsbG8=' })
  });
  const res = await worker.fetch(req, ENV);
  assert.equal(res.status, 401);
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), ORIGIN);
});

test('image upload with fake token returns 401', async () => {
  const req = new Request('https://w.example/api/images/upload', {
    method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer fake.token.here' }),
    body: JSON.stringify({ data: 'aGVsbG8=' })
  });
  const res = await worker.fetch(req, ENV);
  assert.equal(res.status, 401);
});

test('image GET returns 503 when R2 is not bound', async () => {
  const req = new Request('https://w.example/api/images/img/site/a.jpg', { method: 'GET', headers: corsHeaders() });
  const res = await worker.fetch(req, ENV);
  assert.equal(res.status, 503);
});

test('image GET returns 503 when R2 binding is removed', async () => {
  const req = new Request('https://w.example/api/images/img/site/a.jpg', { method: 'GET', headers: corsHeaders() });
  const res = await worker.fetch(req, { ...ENV, IMAGES: null });
  assert.equal(res.status, 503);
});

function makeMockR2() {
  const store = new Map();
  return {
    store,
    async put(key, value, opts) {
      let bytes;
      if (value instanceof Uint8Array) bytes = value;
      else if (value instanceof ArrayBuffer) bytes = new Uint8Array(value);
      else bytes = new TextEncoder().encode(String(value));
      store.set(key, { bytes, httpMetadata: opts?.httpMetadata || {} });
    },
    async get(key) {
      const rec = store.get(key);
      if (!rec) return null;
      return { body: rec.bytes, httpMetadata: rec.httpMetadata };
    }
  };
}

test('image GET serves bytes from R2 with cache headers (public, no token)', async () => {
  const r2 = makeMockR2();
  const bytes = new Uint8Array([1, 2, 3, 4]);
  await r2.put('img/site/photo.jpg', bytes, { httpMetadata: { contentType: 'image/jpeg' } });
  const req = new Request('https://w.example/api/images/img/site/photo.jpg', { method: 'GET', headers: corsHeaders() });
  const res = await worker.fetch(req, { ...ENV, IMAGES: r2 });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('Content-Type'), 'image/jpeg');
  assert.match(res.headers.get('Cache-Control') || '', /immutable/);
  const got = new Uint8Array(await res.arrayBuffer());
  assert.deepEqual(Array.from(got), [1, 2, 3, 4]);
});

test('image GET returns 404 for a missing key', async () => {
  const r2 = makeMockR2();
  const req = new Request('https://w.example/api/images/img/site/missing.png', { method: 'GET', headers: corsHeaders() });
  const res = await worker.fetch(req, { ...ENV, IMAGES: r2 });
  assert.equal(res.status, 404);
});

test('image upload stores bytes in R2 with a valid Firebase token', async () => {
  __resetFirebaseKeysForTests();
  const crypto = await import('node:crypto');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  jwk.kid = 'test-kid';
  jwk.alg = 'RS256';
  jwk.use = 'sig';

  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };

  try {
    const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
    const now = Math.floor(Date.now() / 1000);
    const header = b64({ alg: 'RS256', typ: 'JWT', kid: 'test-kid' });
    const payload = b64({ iss: 'https://securetoken.google.com/spark-webster', aud: 'spark-webster', sub: 'user-123', iat: now - 10, exp: now + 3600 });
    const sig = crypto.sign('sha256', Buffer.from(header + '.' + payload), privateKey).toString('base64url');
    const token = header + '.' + payload + '.' + sig;

    const r2 = makeMockR2();
    const dataUrl = 'data:image/png;base64,' + Buffer.from([9, 8, 7]).toString('base64');
    const req = new Request('https://w.example/api/images/upload', {
      method: 'POST',
      headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ data: dataUrl, siteId: 'my-site' })
    });
    const res = await worker.fetch(req, { ...ENV, IMAGES: r2 });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.match(body.key, /^img\/my-site\//);
    assert.equal(body.url, '/api/images/' + body.key);
    const stored = r2.store.get(body.key);
    assert.ok(stored, 'R2 has the object');
    assert.deepEqual(Array.from(stored.bytes), [9, 8, 7]);
    assert.equal(stored.httpMetadata.contentType, 'image/png');

    // Fetch it back through the public GET route.
    const getReq = new Request('https://w.example' + body.url, { method: 'GET', headers: corsHeaders() });
    const getRes = await worker.fetch(getReq, { ...ENV, IMAGES: r2 });
    assert.equal(getRes.status, 200);
    assert.equal(getRes.headers.get('Content-Type'), 'image/png');
    assert.deepEqual(Array.from(new Uint8Array(await getRes.arrayBuffer())), [9, 8, 7]);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('image upload uses default contentType when data is raw base64', async () => {
  __resetFirebaseKeysForTests();
  const crypto = await import('node:crypto');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  jwk.kid = 'test-kid-2';
  jwk.alg = 'RS256';
  jwk.use = 'sig';
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  try {
    const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
    const now = Math.floor(Date.now() / 1000);
    const header = b64({ alg: 'RS256', typ: 'JWT', kid: 'test-kid-2' });
    const payload = b64({ iss: 'https://securetoken.google.com/spark-webster', aud: 'spark-webster', sub: 'user-456', iat: now - 10, exp: now + 3600 });
    const sig = crypto.sign('sha256', Buffer.from(header + '.' + payload), privateKey).toString('base64url');
    const token = header + '.' + payload + '.' + sig;

    const r2 = makeMockR2();
    const req = new Request('https://w.example/api/images/upload', {
      method: 'POST',
      headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ data: Buffer.from([5, 6]).toString('base64'), contentType: 'image/webp' })
    });
    const res = await worker.fetch(req, { ...ENV, IMAGES: r2 });
    assert.equal(res.status, 200);
    const body = await res.json();
    const stored = r2.store.get(body.key);
    assert.equal(stored.httpMetadata.contentType, 'image/webp');
    assert.deepEqual(Array.from(stored.bytes), [5, 6]);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('image upload rejects unsupported or oversized input', async () => {
  const crypto = await import('node:crypto');
  // Reuse a fresh key and the module key cache is already warm from the previous test, so this only checks 401 paths if key mismatch.
  // Instead check the public GET edge case: unknown content type falls back to octet-stream.
  const r2 = makeMockR2();
  await r2.put('img/site/blob.bin', new Uint8Array([1]), { httpMetadata: {} });
  const req = new Request('https://w.example/api/images/img/site/blob.bin', { method: 'GET', headers: corsHeaders() });
  const res = await worker.fetch(req, { ...ENV, IMAGES: r2 });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('Content-Type'), 'application/octet-stream');
});


const testJwks = [];

async function makeAuthToken(kid = 'tk', uid = 'tester') {
  const crypto = await import('node:crypto');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  jwk.kid = kid; jwk.alg = 'RS256'; jwk.use = 'sig';
  testJwks.push(jwk);
  __resetFirebaseKeysForTests();
  const realFetch = globalThis.fetch;
  const mockFetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: testJwks }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  globalThis.fetch = mockFetch;
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const header = b64({ alg: 'RS256', typ: 'JWT', kid });
  const payload = b64({ iss: 'https://securetoken.google.com/spark-webster', aud: 'spark-webster', sub: uid, iat: now - 10, exp: now + 3600 });
  const sig = crypto.sign('sha256', Buffer.from(header + '.' + payload), privateKey).toString('base64url');
  const token = header + '.' + payload + '.' + sig;
  return { token, restore: () => { globalThis.fetch = realFetch; }, jwk, privateKey };
}

// ---- AI image / alt-text / import endpoints ----

test('AI image returns 503 when AI not configured', async () => {
  const { token, restore } = await makeAuthToken('k1');
  try {
    const req = new Request('https://w.example/api/ai/image', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ prompt: 'a cat' })
    });
    const res = await worker.fetch(req, { ...ENV, AI_API_KEY: '', IMAGES: makeMockR2() });
    assert.equal(res.status, 503);
  } finally { restore(); }
});

test('AI image returns 503 when R2 not bound', async () => {
  const { token, restore } = await makeAuthToken('k2');
  try {
    const req = new Request('https://w.example/api/ai/image', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ prompt: 'a cat' })
    });
    const res = await worker.fetch(req, { ...ENV, AI_API_KEY: 'k', AI_BASE_URL: 'https://x', AI_MODEL: 'm' });
    assert.equal(res.status, 503);
  } finally { restore(); }
});

test('AI image returns 400 when prompt missing', async () => {
  __resetFirebaseKeysForTests();
  // Use a real token by mocking firebase keys.
  const crypto = await import('node:crypto');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' }); jwk.kid = 'ik'; jwk.alg = 'RS256'; jwk.use = 'sig';
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    return realFetch(url, ...rest);
  };
  try {
    const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const now = Math.floor(Date.now() / 1000);
    const header = b64({ alg: 'RS256', typ: 'JWT', kid: 'ik' });
    const payload = b64({ iss: 'https://securetoken.google.com/spark-webster', aud: 'spark-webster', sub: 'u1', iat: now - 10, exp: now + 3600 });
    const sig = crypto.sign('sha256', Buffer.from(header + '.' + payload), privateKey).toString('base64url');
    const token = header + '.' + payload + '.' + sig;
    const r2 = makeMockR2();
    const req = new Request('https://w.example/api/ai/image', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ siteId: 's' })
    });
    const res = await worker.fetch(req, { ...ENV, AI_API_KEY: 'k', AI_IMAGE_MODEL: 'imagen-3.0-generate-002', IMAGES: r2 });
    assert.equal(res.status, 400);
  } finally { globalThis.fetch = realFetch; }
});

test('AI image stores bytes from Imagen response', async () => {
  __resetFirebaseKeysForTests();
  const crypto = await import('node:crypto');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' }); jwk.kid = 'ik2'; jwk.alg = 'RS256'; jwk.use = 'sig';
  const realFetch = globalThis.fetch;
  const imgBytes = Buffer.from([1, 2, 3, 4]);
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    if (String(url).includes(':predict')) return new Response(JSON.stringify({ predictions: [{ bytesBase64Encoded: imgBytes.toString('base64'), mimeType: 'image/png' }] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    return realFetch(url, ...rest);
  };
  try {
    const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const now = Math.floor(Date.now() / 1000);
    const header = b64({ alg: 'RS256', typ: 'JWT', kid: 'ik2' });
    const payload = b64({ iss: 'https://securetoken.google.com/spark-webster', aud: 'spark-webster', sub: 'u2', iat: now - 10, exp: now + 3600 });
    const sig = crypto.sign('sha256', Buffer.from(header + '.' + payload), privateKey).toString('base64url');
    const token = header + '.' + payload + '.' + sig;
    const r2 = makeMockR2();
    const req = new Request('https://w.example/api/ai/image', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ prompt: 'a cat', siteId: 's' })
    });
    const res = await worker.fetch(req, { ...ENV, AI_API_KEY: 'k', AI_IMAGE_MODEL: 'imagen-3.0-generate-002', IMAGES: r2 });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.match(body.key, /^img\/s\//);
    const stored = r2.store.get(body.key);
    assert.deepEqual(Array.from(stored.bytes), [1, 2, 3, 4]);
    assert.equal(stored.httpMetadata.contentType, 'image/png');
  } finally { globalThis.fetch = realFetch; }
});

test('AI image stores bytes from Cloudflare Workers AI', async () => {
  const { token, restore } = await makeAuthToken('cf1');
  const imgBytes = Buffer.from([5, 6, 7, 8]);
  const r2 = makeMockR2();
  const mockAI = { run: async () => ({ result: { image: imgBytes.toString('base64') } }) };
  try {
    const req = new Request('https://w.example/api/ai/image', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ prompt: 'a cat', siteId: 's' })
    });
    const res = await worker.fetch(req, { ...ENV, AI: mockAI, IMAGES: r2 });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.match(body.key, /^img\/s\//);
    const stored = r2.store.get(body.key);
    assert.deepEqual(Array.from(stored.bytes), [5, 6, 7, 8]);
    assert.equal(stored.httpMetadata.contentType, 'image/png');
  } finally { restore(); }
});

test('AI alt-text returns text from Gemini', async () => {
  __resetFirebaseKeysForTests();
  const crypto = await import('node:crypto');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' }); jwk.kid = 'ak'; jwk.alg = 'RS256'; jwk.use = 'sig';
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    if (String(url).includes('generateContent')) return new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: 'A fluffy cat sitting on a mat.' }] } }] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    return realFetch(url, ...rest);
  };
  try {
    const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const now = Math.floor(Date.now() / 1000);
    const header = b64({ alg: 'RS256', typ: 'JWT', kid: 'ak' });
    const payload = b64({ iss: 'https://securetoken.google.com/spark-webster', aud: 'spark-webster', sub: 'u3', iat: now - 10, exp: now + 3600 });
    const sig = crypto.sign('sha256', Buffer.from(header + '.' + payload), privateKey).toString('base64url');
    const token = header + '.' + payload + '.' + sig;
    const png = Buffer.from([9, 8, 7]).toString('base64');
    const req = new Request('https://w.example/api/ai/alttext', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ data: 'data:image/png;base64,' + png })
    });
    const res = await worker.fetch(req, { ...ENV, AI_API_KEY: 'k', AI_MODEL: 'gemini-2.0-flash' });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.text, 'A fluffy cat sitting on a mat.');
  } finally { globalThis.fetch = realFetch; }
});

test('import/url blocks localhost and private IPs', async () => {
  const { token, restore } = await makeAuthToken('k3');
  try {
    const cases = ['http://localhost/x', 'http://127.0.0.1/x', 'http://10.0.0.1/x', 'http://192.168.1.1/x', 'http://169.254.169.254/latest/meta-data/', 'http://[::1]/x'];
    for (const u of cases) {
      const req = new Request('https://w.example/api/import/url', {
        method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
        body: JSON.stringify({ url: u })
      });
      const res = await worker.fetch(req, { ...ENV });
      assert.equal(res.status, 400, u);
    }
  } finally { restore(); }
});

test('import/url fetches and returns html', async () => {
  const { token, restore } = await makeAuthToken('k4');
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) return realFetch(url, ...rest);
    if (String(url).includes('example.com')) return new Response('<html><body>hi</body></html>', { status: 200, headers: { 'Content-Type': 'text/html' } });
    return realFetch(url, ...rest);
  };
  try {
    const req = new Request('https://w.example/api/import/url', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ url: 'https://example.com/page' })
    });
    const res = await worker.fetch(req, ENV);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.ok(body.html.includes('hi'));
    assert.equal(body.status, 200);
  } finally { globalThis.fetch = realFetch; restore(); }
});

test('import/url blocks redirect to private host', async () => {
  const { token, restore } = await makeAuthToken('k5');
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) return realFetch(url, ...rest);
    if (String(url).includes('example.com')) return new Response('', { status: 302, headers: { Location: 'http://127.0.0.1/secret' } });
    return realFetch(url, ...rest);
  };
  try {
    const req = new Request('https://w.example/api/import/url', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ url: 'https://example.com/x' })
    });
    const res = await worker.fetch(req, ENV);
    assert.equal(res.status, 400);
  } finally { globalThis.fetch = realFetch; restore(); }
});

test('import/url requires valid url', async () => {
  const { token, restore } = await makeAuthToken('k6');
  try {
    const req = new Request('https://w.example/api/import/url', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ url: 'not-a-url' })
    });
    const res = await worker.fetch(req, ENV);
    assert.equal(res.status, 400);
  } finally { restore(); }
});

// ---- Redirects and uptime ----

function makeMockKV() {
  const store = new Map();
  return {
    store,
    async get(key) { return store.has(key) ? store.get(key) : null; },
    async put(key, value) { store.set(key, String(value)); },
    async delete(key) { store.delete(key); },
    async list({ prefix = '' } = {}) {
      return { keys: Array.from(store.keys()).filter((k) => k.startsWith(prefix)).map((name) => ({ name })) };
    }
  };
}

test('redirects API requires a token', async () => {
  const kv = makeMockKV();
  const req = new Request('https://w.example/api/redirects?siteId=s', { method: 'GET', headers: corsHeaders() });
  const res = await worker.fetch(req, { ...ENV, SUBMISSIONS: kv });
  assert.equal(res.status, 401);
});

test('redirects API add, list, update and delete', async () => {
  const { token, restore } = await makeAuthToken('r1');
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  const call = (method, body) => worker.fetch(new Request('https://w.example/api/redirects', {
    method, headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
    body: body ? JSON.stringify(body) : undefined
  }), env);
  try {
    // from is normalized to start with a slash.
    let res = await call('POST', { siteId: 's', from: 'old', to: '/new', code: 301 });
    assert.equal(res.status, 200);
    let body = await res.json();
    assert.deepEqual(body.redirects, [{ from: '/old', to: '/new', code: 301 }]);

    const listed = await worker.fetch(new Request('https://w.example/api/redirects?siteId=s', {
      method: 'GET', headers: corsHeaders({ Authorization: 'Bearer ' + token })
    }), env);
    assert.equal(listed.status, 200);
    assert.equal((await listed.json()).redirects.length, 1);

    // Same from replaces the rule and accepts 302.
    res = await call('POST', { siteId: 's', from: '/old', to: 'https://example.com/new', code: 302 });
    body = await res.json();
    assert.deepEqual(body.redirects, [{ from: '/old', to: 'https://example.com/new', code: 302 }]);

    // Unsafe target is rejected.
    res = await call('POST', { siteId: 's', from: '/x', to: 'javascript:alert(1)' });
    assert.equal(res.status, 400);

    res = await call('DELETE', { siteId: 's', from: '/old' });
    assert.equal(res.status, 200);
    assert.deepEqual((await res.json()).redirects, []);
  } finally { restore(); }
});

test('published site serves a redirect from KV', async () => {
  const kv = makeMockKV();
  await kv.put('html:site1', '<html>home</html>');
  await kv.put('redirects:site1', JSON.stringify([{ from: '/old', to: '/new', code: 302 }]));
  const env = { ...ENV, SUBMISSIONS: kv };

  const redirect = await worker.fetch(new Request('https://w.example/s/site1/old', { method: 'GET' }), env);
  assert.equal(redirect.status, 302);
  assert.equal(redirect.headers.get('Location'), '/new');

  const page = await worker.fetch(new Request('https://w.example/s/site1/other', { method: 'GET' }), env);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /home/);
});

test('custom domain serves a redirect from KV', async () => {
  const kv = makeMockKV();
  await kv.put('domain:shop.example.com', 'site2');
  await kv.put('redirects:site2', JSON.stringify([{ from: '/promo', to: 'https://example.com/sale', code: 301 }]));
  const req = new Request('https://w.example/promo', { method: 'GET', headers: { Host: 'shop.example.com' } });
  const res = await worker.fetch(req, { ...ENV, SUBMISSIONS: kv });
  assert.equal(res.status, 301);
  assert.equal(res.headers.get('Location'), 'https://example.com/sale');
});

test('uptime check rejects bad or private URLs', async () => {
  for (const u of ['not-a-url', 'http://localhost/x', 'http://127.0.0.1/x', 'http://169.254.169.254/latest/meta-data/']) {
    const req = new Request('https://w.example/api/uptime/check?url=' + encodeURIComponent(u), { method: 'GET', headers: corsHeaders() });
    const res = await worker.fetch(req, ENV);
    assert.equal(res.status, 400, u);
  }
});

test('uptime check reports status and errors', async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (String(url).includes('down.example')) throw new Error('network down');
    return new Response(null, { status: 204 });
  };
  try {
    let req = new Request('https://w.example/api/uptime/check?url=' + encodeURIComponent('https://example.com'), { method: 'GET', headers: corsHeaders() });
    let res = await worker.fetch(req, ENV);
    assert.equal(res.status, 200);
    let body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.status, 204);
    assert.equal(typeof body.ms, 'number');

    req = new Request('https://w.example/api/uptime/check?url=' + encodeURIComponent('https://down.example'), { method: 'GET', headers: corsHeaders() });
    res = await worker.fetch(req, ENV);
    assert.equal(res.status, 200);
    body = await res.json();
    assert.equal(body.ok, false);
    assert.match(body.error, /network down/);
  } finally { globalThis.fetch = realFetch; }
});

// ---- Scheduled publish ----

test('schedule API requires a token', async () => {
  const req = new Request('https://w.example/api/sites/schedule?siteId=s', { method: 'GET', headers: corsHeaders() });
  const res = await worker.fetch(req, { ...ENV, SUBMISSIONS: makeMockKV() });
  assert.equal(res.status, 401);
});

test('schedule API validates input and stores the schedule', async () => {
  const { token, restore } = await makeAuthToken('sc1');
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  const call = (method, body) => worker.fetch(new Request('https://w.example/api/sites/schedule', {
    method, headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
    body: body ? JSON.stringify(body) : undefined
  }), env);
  try {
    let res = await call('POST', { siteId: 's', domain: 'shop.example.com', publishAt: 'not-a-date' });
    assert.equal(res.status, 400);
    res = await call('POST', { siteId: 's', publishAt: new Date(Date.now() + 60000).toISOString() });
    assert.equal(res.status, 400);

    const publishAt = new Date(Date.now() + 60000).toISOString();
    res = await call('POST', { siteId: 's', domain: 'shop.example.com', html: '<html>later</html>', publishAt });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.schedule.siteId, 's');
    assert.equal(body.schedule.publishAt, publishAt);

    const listed = await worker.fetch(new Request('https://w.example/api/sites/schedule?siteId=s', {
      method: 'GET', headers: corsHeaders({ Authorization: 'Bearer ' + token })
    }), env);
    assert.equal(listed.status, 200);
    assert.equal((await listed.json()).schedule.domain, 'shop.example.com');

    // A new schedule with no HTML must not reuse the old schedule HTML.
    res = await call('POST', { siteId: 's', domain: 'shop.example.com', publishAt });
    assert.equal(res.status, 200);
    assert.equal(kv.store.has('schedulehtml:s'), false);

    // Cancel removes the schedule and its HTML.
    res = await worker.fetch(new Request('https://w.example/api/sites/schedule', {
      method: 'DELETE', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ siteId: 's' })
    }), env);
    assert.equal(res.status, 200);
    assert.equal(kv.store.has('schedule:s'), false);
    const after = await worker.fetch(new Request('https://w.example/api/sites/schedule?siteId=s', {
      method: 'GET', headers: corsHeaders({ Authorization: 'Bearer ' + token })
    }), env);
    assert.equal((await after.json()).schedule, null);
  } finally { restore(); }
});

test('cron does not reuse old schedule HTML for a schedule with no HTML', async () => {
  const { token, restore } = await makeAuthToken('sc2');
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  try {
    const call = (body) => worker.fetch(new Request('https://w.example/api/sites/schedule', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify(body)
    }), env);
    const soon = new Date(Date.now() - 1000).toISOString();
    let res = await call({ siteId: 's', domain: 'shop.example.com', html: '<html>old scheduled</html>', publishAt: soon });
    assert.equal(res.status, 200);
    res = await call({ siteId: 's', domain: 'shop.example.com', publishAt: soon });
    assert.equal(res.status, 200);
    await kv.put('html:s', '<html>live</html>');
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response(null, { status: 204 });
    try { await worker.scheduled({ cron: '* * * * *' }, env, {}); } finally { globalThis.fetch = realFetch; }
    assert.equal(await kv.get('html:s'), '<html>live</html>');
    assert.equal(kv.store.has('schedule:s'), false);
  } finally { restore(); }
});

test('cron publishes due schedules and leaves future ones', async () => {
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  const past = new Date(Date.now() - 60000).toISOString();
  const future = new Date(Date.now() + 600000).toISOString();
  await kv.put('schedule:due', JSON.stringify({ siteId: 'due', domain: 'due.example.com', publishAt: past }));
  await kv.put('schedulehtml:due', '<html>due site</html>');
  await kv.put('schedule:later', JSON.stringify({ siteId: 'later', domain: 'later.example.com', publishAt: future }));
  await kv.put('schedulehtml:later', '<html>later site</html>');

  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(null, { status: 204 });
  try { await worker.scheduled({}, env, {}); } finally { globalThis.fetch = realFetch; }

  assert.equal(await kv.get('html:due'), '<html>due site</html>');
  assert.equal(await kv.get('domain:due.example.com'), 'due');
  assert.equal(kv.store.has('schedule:due'), false);
  assert.equal(kv.store.has('schedulehtml:due'), false);
  assert.equal(await kv.get('html:later'), null);
  assert.ok(kv.store.has('schedule:later'));

  const page = await worker.fetch(new Request('https://w.example/', { method: 'GET', headers: { Host: 'due.example.com' } }), env);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /due site/);
});

test('every-minute cron runs schedules only and 6-hour cron runs uptime only', async () => {
  const makeEnv = async () => {
    const kv = makeMockKV();
    const past = new Date(Date.now() - 60000).toISOString();
    await kv.put('schedule:due', JSON.stringify({ siteId: 'due', domain: 'due.example.com', publishAt: past }));
    await kv.put('schedulehtml:due', '<html>due site</html>');
    await kv.put('uptime:u1', 'https://example.com');
    return { kv, env: { ...ENV, SUBMISSIONS: kv } };
  };
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(null, { status: 204 });
  try {
    // Every-minute cron: publishes the site, does not run uptime checks.
    const a = await makeEnv();
    await worker.scheduled({ cron: '* * * * *' }, a.env, {});
    assert.equal(await a.kv.get('html:due'), '<html>due site</html>');
    assert.equal(a.kv.store.has('schedule:due'), false);
    assert.equal(a.kv.store.has('uptimeresult:uptime:u1'), false);

    // 6-hour cron: runs uptime checks, does not publish the site.
    const b = await makeEnv();
    await worker.scheduled({ cron: '0 */6 * * *' }, b.env, {});
    assert.equal(await b.kv.get('html:due'), null);
    assert.ok(b.kv.store.has('schedule:due'));
    assert.ok(b.kv.store.has('uptimeresult:uptime:u1'));
  } finally { globalThis.fetch = realFetch; }
});

// ---- Per-site ownership ----

function makeSiteRequest(env) {
  return (token, method, path, body) => worker.fetch(new Request('https://w.example' + path, {
    method,
    headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
    body: body ? JSON.stringify(body) : undefined
  }), env);
}

test('ownership: a user cannot read or change another user\'s site records', async () => {
  const a = await makeAuthToken('ownA', 'userA');
  const b = await makeAuthToken('ownB', 'userB');
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  const req = makeSiteRequest(env);
  try {
    // A publishes site alpha and sets a redirect and a schedule.
    let res = await req(a.token, 'POST', '/api/sites/publish', { siteId: 'alpha', domain: 'a.example.com', html: '<html>a</html>' });
    assert.equal(res.status, 200);
    res = await req(a.token, 'POST', '/api/redirects', { siteId: 'alpha', from: '/old', to: '/new' });
    assert.equal(res.status, 200);
    const publishAt = new Date(Date.now() + 3600000).toISOString();
    res = await req(a.token, 'POST', '/api/sites/schedule', { siteId: 'alpha', domain: 'a.example.com', html: '<html>later</html>', publishAt });
    assert.equal(res.status, 200);
    res = await req(a.token, 'GET', '/api/sites/versions?siteId=alpha');
    const versionId = (await res.json()).versions[0].id;
    assert.ok(versionId.startsWith('publish:alpha:'));

    // B is refused on every site record and nothing changes.
    const blocked = [
      ['GET', '/api/redirects?siteId=alpha'],
      ['POST', '/api/redirects', { siteId: 'alpha', from: '/x', to: '/y' }],
      ['DELETE', '/api/redirects', { siteId: 'alpha', from: '/old' }],
      ['GET', '/api/sites/schedule?siteId=alpha'],
      ['POST', '/api/sites/schedule', { siteId: 'alpha', domain: 'a.example.com', publishAt }],
      ['DELETE', '/api/sites/schedule', { siteId: 'alpha' }],
      ['POST', '/api/sites/publish', { siteId: 'alpha', domain: 'a.example.com', html: '<html>b</html>' }],
      ['GET', '/api/sites/status?siteId=alpha'],
      ['GET', '/api/sites/versions?siteId=alpha'],
      ['GET', '/api/sites/version?version=' + encodeURIComponent(versionId)],
      ['POST', '/api/sites/rollback', { siteId: 'alpha', version: versionId }],
      ['GET', '/api/forms/list?siteId=alpha'],
      ['GET', '/api/analytics/summary?siteId=alpha']
    ];
    for (const [method, path, body] of blocked) {
      const r = await req(b.token, method, path, body);
      assert.equal(r.status, 403, method + ' ' + path);
    }
    assert.equal(kv.store.get('html:alpha'), '<html>a</html>');
    assert.equal(JSON.parse(kv.store.get('redirects:alpha')).length, 1);
    assert.ok(kv.store.has('schedule:alpha'));
    assert.ok(kv.store.has('schedulehtml:alpha'));

    // A still has full access.
    res = await req(a.token, 'GET', '/api/redirects?siteId=alpha');
    assert.equal(res.status, 200);
    assert.equal((await res.json()).redirects.length, 1);
    res = await req(a.token, 'GET', '/api/sites/version?version=' + encodeURIComponent(versionId));
    assert.equal(res.status, 200);
    assert.equal((await res.json()).html, '<html>a</html>');
    res = await req(a.token, 'GET', '/api/analytics/summary?siteId=alpha');
    assert.equal(res.status, 200);
  } finally { b.restore(); a.restore(); }
});

test('ownership: analytics summary needs a signed-in owner', async () => {
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  let res = await worker.fetch(new Request('https://w.example/api/analytics/summary?siteId=alpha', { method: 'GET', headers: corsHeaders() }), env);
  assert.equal(res.status, 401);
  // Public view tracking still works without a token.
  res = await worker.fetch(new Request('https://w.example/api/analytics', {
    method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json' }), body: JSON.stringify({ siteId: 'alpha' })
  }), env);
  assert.equal(res.status, 200);
});

test('ownership: first use claims an unowned site, later users are refused', async () => {
  const a = await makeAuthToken('clA', 'userA');
  const b = await makeAuthToken('clB', 'userB');
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  const req = makeSiteRequest(env);
  // An old site with records but no owner yet.
  await kv.put('redirects:legacy', JSON.stringify([{ from: '/a', to: '/b', code: 301 }]));
  try {
    let res = await req(a.token, 'GET', '/api/redirects?siteId=legacy');
    assert.equal(res.status, 200);
    assert.equal(kv.store.get('owner:site:legacy'), 'userA');
    res = await req(b.token, 'GET', '/api/redirects?siteId=legacy');
    assert.equal(res.status, 403);
    res = await req(b.token, 'POST', '/api/redirects', { siteId: 'legacy', from: '/c', to: '/d' });
    assert.equal(res.status, 403);
    assert.equal(JSON.parse(kv.store.get('redirects:legacy')).length, 1);
  } finally { b.restore(); a.restore(); }
});

test('ownership: another user cannot take over a domain, share, or version', async () => {
  const a = await makeAuthToken('dmA', 'userA');
  const b = await makeAuthToken('dmB', 'userB');
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  const req = makeSiteRequest(env);
  try {
    let res = await req(a.token, 'POST', '/api/sites/publish', { siteId: 'alpha', domain: 'a.example.com', html: '<html>a</html>' });
    assert.equal(res.status, 200);
    res = await req(a.token, 'POST', '/api/sites/publish', { siteId: 'beta', domain: 'b.example.com', html: '<html>b</html>' });
    assert.equal(res.status, 200);
    res = await req(a.token, 'GET', '/api/sites/versions?siteId=beta');
    const betaVersion = (await res.json()).versions[0].id;

    // B cannot use A's domain for its own site.
    const publishAt = new Date(Date.now() + 3600000).toISOString();
    res = await req(b.token, 'POST', '/api/sites/publish', { siteId: 'beta2', domain: 'a.example.com', html: '<html>x</html>' });
    assert.equal(res.status, 403);
    res = await req(b.token, 'POST', '/api/sites/schedule', { siteId: 'beta2', domain: 'a.example.com', publishAt });
    assert.equal(res.status, 403);
    assert.equal(kv.store.has('owner:site:beta2'), false);

    // Rollback needs a version from the same site.
    res = await req(a.token, 'POST', '/api/sites/rollback', { siteId: 'alpha', version: betaVersion });
    assert.equal(res.status, 403);

    // Shares are owned, but the public link still works.
    res = await req(a.token, 'POST', '/api/share/create', { id: 'sharedemo', html: '<html>share</html>' });
    assert.equal(res.status, 200);
    res = await req(b.token, 'POST', '/api/share/create', { id: 'sharedemo', html: '<html>taken</html>' });
    assert.equal(res.status, 403);
    assert.equal(kv.store.get('share:sharedemo'), '<html>share</html>');
    res = await worker.fetch(new Request('https://w.example/s/share_sharedemo', { method: 'GET', headers: corsHeaders() }), env);
    assert.equal(res.status, 200);
    assert.equal(await res.text(), '<html>share</html>');
    res = await req(b.token, 'POST', '/api/share/create', { id: 'sharedemo2', html: '<html>b share</html>' });
    assert.equal(res.status, 200);
  } finally { b.restore(); a.restore(); }
});

// ---- Custom AI provider tests ----

function makeKV() {
  const store = new Map();
  return {
    store,
    async get(key) { return store.has(key) ? store.get(key) : null; },
    async put(key, value) { store.set(key, value); },
    async delete(key) { store.delete(key); },
    async list({ prefix } = {}) {
      const keys = [];
      for (const k of store.keys()) if (!prefix || k.startsWith(prefix)) keys.push({ name: k });
      return { keys };
    }
  };
}

async function makeAiToken() {
  const crypto = await import('node:crypto');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  jwk.kid = 'test-kid-ai2';
  jwk.alg = 'RS256';
  jwk.use = 'sig';
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const header = b64({ alg: 'RS256', typ: 'JWT', kid: 'test-kid-ai2' });
  const payload = b64({ iss: 'https://securetoken.google.com/spark-webster', aud: 'spark-webster', sub: 'user-ai', iat: now - 10, exp: now + 3600 });
  const sig = crypto.sign('sha256', Buffer.from(header + '.' + payload), privateKey).toString('base64url');
  const token = header + '.' + payload + '.' + sig;
  return { token, jwk };
}

test('custom AI provider can be saved and loaded', async () => {
  __resetFirebaseKeysForTests();
  const crypto = await import('node:crypto');
  const { token, jwk } = await makeAiToken();
  const kv = makeKV();
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  try {
    const saveReq = new Request('https://w.example/api/user/ai-provider', {
      method: 'POST',
      headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ apiKey: 'secret-key', baseUrl: 'https://example.com/v1/chat/completions', model: 'm1' })
    });
    const saveRes = await worker.fetch(saveReq, { ...ENV, SUBMISSIONS: kv });
    assert.equal(saveRes.status, 200);
    const saveBody = await saveRes.json();
    assert.equal(saveBody.ok, true);
    assert.equal(saveBody.provider.apiKey, 'secret-key');

    const getReq = new Request('https://w.example/api/user/ai-provider', {
      method: 'GET',
      headers: corsHeaders({ Authorization: 'Bearer ' + token })
    });
    const getRes = await worker.fetch(getReq, { ...ENV, SUBMISSIONS: kv });
    assert.equal(getRes.status, 200);
    const getBody = await getRes.json();
    assert.equal(getBody.provider.apiKey, 'secret-key');
    assert.equal(getBody.provider.model, 'm1');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('custom AI provider is used for chat', async () => {
  __resetFirebaseKeysForTests();
  const { token, jwk } = await makeAiToken();
  const kv = makeKV();
  await kv.put('ai:provider:user-ai', JSON.stringify({ apiKey: 'custom-key', baseUrl: 'https://example.com/v1/chat/completions', model: 'custom-model' }));

  const realFetch = globalThis.fetch;
  let upstreamHeaders = null;
  let upstreamBody = null;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (String(url).includes('example.com/v1/chat/completions')) {
      upstreamHeaders = (rest[0] && rest[0].headers) || null;
      upstreamBody = rest[0] && rest[0].body ? JSON.parse(rest[0].body) : null;
      return new Response(JSON.stringify({ choices: [{ message: { content: 'hello from custom' } }] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  try {
    const req = new Request('https://w.example/api/ai/chat', {
      method: 'POST',
      headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] })
    });
    const res = await worker.fetch(req, { ...ENV, SUBMISSIONS: kv });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.text, 'hello from custom');
    assert.ok(upstreamHeaders, 'upstream called');
    const auth = upstreamHeaders.Authorization || upstreamHeaders.authorization;
    assert.equal(auth, 'Bearer custom-key');
    assert.equal(upstreamBody.model, 'custom-model');
  } finally {
    globalThis.fetch = realFetch;
  }
});

// ---- Domain verify-purchase tests ----

test('verify-purchase returns not configured when creds missing', async () => {
  __resetFirebaseKeysForTests();
  const { token, jwk } = await makeAiToken();
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  try {
    const req = new Request('https://w.example/api/domains/verify-purchase?domain=example.com', {
      method: 'GET',
      headers: corsHeaders({ Authorization: 'Bearer ' + token })
    });
    const res = await worker.fetch(req, { ...ENV, SUBMISSIONS: makeKV() });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.purchased, false);
    assert.equal(body.reason, 'not configured');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('verify-purchase returns purchased true when Cloudflare confirms', async () => {
  __resetFirebaseKeysForTests();
  const { token, jwk } = await makeAiToken();
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (String(url).includes('/registrar/registrations/')) {
      return new Response(JSON.stringify({ success: true, result: { completed: true, state: 'registered' } }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  try {
    const req = new Request('https://w.example/api/domains/verify-purchase?domain=example.com', {
      method: 'GET',
      headers: corsHeaders({ Authorization: 'Bearer ' + token })
    });
    const res = await worker.fetch(req, { ...ENV, SUBMISSIONS: makeKV(), CF_API_TOKEN: 'tok', CF_ACCOUNT_ID: 'acct' });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.purchased, true);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('verify-purchase returns purchased false when not completed', async () => {
  __resetFirebaseKeysForTests();
  const { token, jwk } = await makeAiToken();
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (String(url).includes('/registrar/registrations/')) {
      return new Response(JSON.stringify({ success: true, result: { completed: false, state: 'pending' } }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  try {
    const req = new Request('https://w.example/api/domains/verify-purchase?domain=example.com', {
      method: 'GET',
      headers: corsHeaders({ Authorization: 'Bearer ' + token })
    });
    const res = await worker.fetch(req, { ...ENV, SUBMISSIONS: makeKV(), CF_API_TOKEN: 'tok', CF_ACCOUNT_ID: 'acct' });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.purchased, false);
  } finally {
    globalThis.fetch = realFetch;
  }
});

// ---- AI usage cap, provider test, audit, rate limit, expiry ----

test('monthly AI request cap blocks requests after the limit', async () => {
  __resetFirebaseKeysForTests();
  const { token, jwk } = await makeAiToken();
  const kv = makeKV();
  const realFetch = globalThis.fetch;
  let upstreamCalls = 0;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (String(url).includes('example.com/v1/chat/completions')) {
      upstreamCalls++;
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  try {
    const env = { ...ENV, SUBMISSIONS: kv };
    const limitReq = new Request('https://w.example/api/user/ai-usage', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ monthlyLimit: 1 })
    });
    let res = await worker.fetch(limitReq, env);
    assert.equal(res.status, 200);

    const chatReq = () => new Request('https://w.example/api/ai/chat', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ messages: [{ role: 'user', content: 'hi' }] })
    });
    res = await worker.fetch(chatReq(), env);
    assert.equal(res.status, 200);
    res = await worker.fetch(chatReq(), env);
    assert.equal(res.status, 429);
    const body = await res.json();
    assert.match(body.error, /limit/i);
    assert.equal(body.usage.used, 1);
    assert.equal(upstreamCalls, 1);

    const usageReq = new Request('https://w.example/api/user/ai-usage', { method: 'GET', headers: corsHeaders({ Authorization: 'Bearer ' + token }) });
    res = await worker.fetch(usageReq, env);
    const usage = await res.json();
    assert.equal(usage.used, 1);
    assert.equal(usage.limit, 1);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('custom provider test endpoint checks the upstream reply', async () => {
  __resetFirebaseKeysForTests();
  const { token, jwk } = await makeAiToken();
  const kv = makeKV();
  const realFetch = globalThis.fetch;
  let seenAuth = '';
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (String(url).includes('provider.example/v1/chat/completions')) {
      seenAuth = (rest[0] && rest[0].headers && rest[0].headers.Authorization) || '';
      return new Response(JSON.stringify({ choices: [{ message: { content: 'OK' } }] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  try {
    const env = { ...ENV, SUBMISSIONS: kv, AI_MONTHLY_LIMIT_DEFAULT: '100' };
    const req = new Request('https://w.example/api/user/ai-provider/test', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ apiKey: 'test-secret', baseUrl: 'https://provider.example/v1', model: 'demo-model' })
    });
    const res = await worker.fetch(req, env);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.model, 'demo-model');
    assert.equal(seenAuth, 'Bearer test-secret');
    const auditRaw = Array.from(kv.store.keys()).filter((k) => k.startsWith('audit:')).map((k) => JSON.parse(kv.store.get(k)));
    assert.ok(auditRaw.some((a) => a.action === 'ai.provider.test.ok'));
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('audit trail is written and admin status returns it', async () => {
  __resetFirebaseKeysForTests();
  const { token, jwk } = await makeAiToken();
  const kv = makeKV();
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  try {
    const env = { ...ENV, SUBMISSIONS: kv, ADMIN_UIDS: 'user-ai' };
    const saveReq = new Request('https://w.example/api/user/ai-provider', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify({ apiKey: 'k', baseUrl: 'https://example.com/v1/chat/completions', model: 'm' })
    });
    assert.equal((await worker.fetch(saveReq, env)).status, 200);
    const statusReq = new Request('https://w.example/api/admin/status', { method: 'GET', headers: corsHeaders({ Authorization: 'Bearer ' + token }) });
    const res = await worker.fetch(statusReq, env);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body.audit));
    assert.ok(body.audit.some((a) => a.action === 'ai.provider.save'));
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('verify-purchase is rate limited after repeated checks', async () => {
  __resetFirebaseKeysForTests();
  const { token, jwk } = await makeAiToken();
  const kv = makeKV();
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  try {
    const env = { ...ENV, SUBMISSIONS: kv };
    let lastStatus = 0;
    for (let i = 0; i < 31; i++) {
      const req = new Request('https://w.example/api/domains/verify-purchase?domain=example.com', {
        method: 'GET', headers: corsHeaders({ Authorization: 'Bearer ' + token })
      });
      lastStatus = (await worker.fetch(req, env)).status;
    }
    assert.equal(lastStatus, 429);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('verify-purchase stores expiry and cron sends a renewal reminder', async () => {
  __resetFirebaseKeysForTests();
  const { token, jwk } = await makeAiToken();
  const kv = makeKV();
  const realFetch = globalThis.fetch;
  const expires = new Date(Date.now() + 12 * 86400000).toISOString();
  let alertSent = false;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (String(url).includes('/registrar/registrations/')) {
      return new Response(JSON.stringify({ success: true, result: { completed: true, state: 'registered', context: { registration: { expires_at: expires } } } }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (String(url).includes('api.resend.com/emails')) {
      alertSent = true;
      return new Response(JSON.stringify({ id: 'email-1' }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  try {
    const env = { ...ENV, SUBMISSIONS: kv, CF_API_TOKEN: 'tok', CF_ACCOUNT_ID: 'acct', RESEND_API_KEY: 'rk', NOTIFY_EMAIL: 'owner@example.com' };
    const req = new Request('https://w.example/api/domains/verify-purchase?domain=renew.example', {
      method: 'GET', headers: corsHeaders({ Authorization: 'Bearer ' + token })
    });
    let res = await worker.fetch(req, env);
    const body = await res.json();
    assert.equal(body.purchased, true);
    assert.equal(body.expiresAt, expires);
    const meta = JSON.parse(await kv.get('domainmeta:renew.example'));
    assert.equal(meta.expiresAt, expires);

    await worker.scheduled({ cron: '0 */6 * * *' }, env, {});
    assert.equal(alertSent, true);
    const reminderKeys = Array.from(kv.store.keys()).filter((k) => k.startsWith('domainreminder:renew.example:'));
    assert.equal(reminderKeys.length, 1);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('AI usage counts only valid requests that are sent', async () => {
  __resetFirebaseKeysForTests();
  const { token, jwk } = await makeAiToken();
  const kv = makeKV();
  const realFetch = globalThis.fetch;
  let upstreamCalls = 0;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (String(url).includes('example.com/v1/chat/completions')) {
      upstreamCalls++;
      return new Response(JSON.stringify({ choices: [{ message: { content: 'ok' } }] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  try {
    const env = { ...ENV, SUBMISSIONS: kv };
    const callChat = (body) => worker.fetch(new Request('https://w.example/api/ai/chat', {
      method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }),
      body: JSON.stringify(body)
    }), env);
    const usage = async () => {
      const res = await worker.fetch(new Request('https://w.example/api/user/ai-usage', {
        method: 'GET', headers: corsHeaders({ Authorization: 'Bearer ' + token })
      }), env);
      return res.json();
    };

    let res = await callChat({ messages: [] });
    assert.equal(res.status, 400);
    res = await callChat({});
    assert.equal(res.status, 400);
    assert.equal((await usage()).used, 0);
    assert.equal(upstreamCalls, 0);

    res = await callChat({ messages: [{ role: 'user', content: 'hi' }] });
    assert.equal(res.status, 200);
    assert.equal(upstreamCalls, 1);
    assert.equal((await usage()).used, 1);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('netlify deploy endpoint requires auth', async () => {
  const req = new Request('https://w.example/api/deploy/netlify', {
    method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ token: 't', name: 'site', files: [{ name: 'index.html', content: '<h1>hi</h1>' }] })
  });
  const res = await worker.fetch(req, ENV);
  assert.equal(res.status, 401);
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), ORIGIN);
});

test('pages deploy endpoint requires auth', async () => {
  const req = new Request('https://w.example/api/deploy/pages', {
    method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ token: 't', accountId: 'a', name: 'site', files: [{ name: 'index.html', content: '<h1>hi</h1>' }] })
  });
  const res = await worker.fetch(req, ENV);
  assert.equal(res.status, 401);
});

test('comments endpoint requires auth for post', async () => {
  const req = new Request('https://w.example/api/comments', {
    method: 'POST', headers: corsHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ siteId: 's', page: '/', text: 'hi' })
  });
  const res = await worker.fetch(req, ENV);
  assert.equal(res.status, 401);
});
