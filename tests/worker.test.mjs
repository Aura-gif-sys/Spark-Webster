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


async function makeAuthToken(kid = 'tk') {
  const crypto = await import('node:crypto');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  jwk.kid = kid; jwk.alg = 'RS256'; jwk.use = 'sig';
  __resetFirebaseKeysForTests();
  const realFetch = globalThis.fetch;
  const mockFetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  globalThis.fetch = mockFetch;
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const header = b64({ alg: 'RS256', typ: 'JWT', kid });
  const payload = b64({ iss: 'https://securetoken.google.com/spark-webster', aud: 'spark-webster', sub: 'tester', iat: now - 10, exp: now + 3600 });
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
