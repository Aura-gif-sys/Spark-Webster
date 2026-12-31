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
const ORIGIN = 'https://spark-webster.pages.dev';

const testJwks = [];
async function makeAuthToken(kid, uid, email) {
  const crypto = await import('node:crypto');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  jwk.kid = kid; jwk.alg = 'RS256'; jwk.use = 'sig';
  testJwks.push(jwk);
  __resetFirebaseKeysForTests();
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes('securetoken@system.gserviceaccount.com')) {
      return new Response(JSON.stringify({ keys: testJwks }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return realFetch(url, ...rest);
  };
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const header = b64({ alg: 'RS256', typ: 'JWT', kid });
  const payloadObj = { iss: 'https://securetoken.google.com/spark-webster', aud: 'spark-webster', sub: uid, iat: now - 10, exp: now + 3600 };
  if (email) payloadObj.email = email;
  const payload = b64(payloadObj);
  const sig = crypto.sign('sha256', Buffer.from(header + '.' + payload), privateKey).toString('base64url');
  return { token: header + '.' + payload + '.' + sig, restore: () => { globalThis.fetch = realFetch; } };
}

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

function req(env) {
  return (token, method, path, body, extraHeaders = {}) => worker.fetch(new Request('https://w.example' + path, {
    method,
    headers: { Origin: ORIGIN, 'Content-Type': 'application/json', Authorization: 'Bearer ' + token, ...extraHeaders },
    body: body ? JSON.stringify(body) : undefined
  }), env);
}

function installMockCaches() {
  const store = new Map();
  const prev = globalThis.caches;
  globalThis.caches = {
    default: {
      async match(r) { const k = typeof r === 'string' ? r : r.url; const v = store.get(k); return v ? v.clone() : undefined; },
      async put(r, res) { store.set(typeof r === 'string' ? r : r.url, res.clone()); },
      async delete(r) { return store.delete(typeof r === 'string' ? r : r.url); }
    }
  };
  return { store, restore() { if (prev === undefined) delete globalThis.caches; else globalThis.caches = prev; } };
}

// ---- Stable ids, rename, draft autosave ----

test('stable ids: rename keeps the site id, draft saves and restores', async () => {
  const a = await makeAuthToken('sidA', 'userA', 'a@example.com');
  const b = await makeAuthToken('sidB', 'userB', 'b@example.com');
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  const call = req(env);
  try {
    let res = await call(a.token, 'POST', '/api/sites/publish', { siteId: 'emerald-roast', name: 'Emerald Roast', domain: 'a.example.com', html: '<html>a</html>' });
    assert.equal(res.status, 200);
    res = await call(a.token, 'POST', '/api/sites/rename', { siteId: 'emerald-roast', name: 'New Name' });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).site.name, 'New Name');
    assert.equal(await kv.get('html:emerald-roast'), '<html>a</html>', 'rename does not touch the live HTML');

    res = await call(a.token, 'GET', '/api/sites/list');
    const listA = (await res.json()).sites;
    assert.equal(listA.length, 1);
    assert.equal(listA[0].siteId, 'emerald-roast');
    assert.equal(listA[0].name, 'New Name');
    res = await call(b.token, 'GET', '/api/sites/list');
    assert.equal((await res.json()).sites.length, 0);

    res = await call(a.token, 'POST', '/api/sites/draft', { siteId: 'emerald-roast', state: JSON.stringify({ brandName: 'New Name', sections: [] }) });
    assert.equal(res.status, 200);
    res = await call(a.token, 'GET', '/api/sites/draft?siteId=emerald-roast');
    assert.equal(res.status, 200);
    assert.match((await res.json()).draft.state, /New Name/);
    res = await call(b.token, 'GET', '/api/sites/draft?siteId=emerald-roast');
    assert.equal(res.status, 403);
    res = await call(b.token, 'POST', '/api/sites/draft', { siteId: 'emerald-roast', state: '{}' });
    assert.equal(res.status, 403);
    res = await call(a.token, 'DELETE', '/api/sites/draft', { siteId: 'emerald-roast' });
    assert.equal(res.status, 200);
    res = await call(a.token, 'GET', '/api/sites/draft?siteId=emerald-roast');
    assert.equal((await res.json()).draft, null);
  } finally { b.restore(); a.restore(); }
});

// ---- Multi-page sites ----

test('pages: add, list, serve at a path, protect, delete', async () => {
  const a = await makeAuthToken('pgA', 'userA', 'a@example.com');
  const b = await makeAuthToken('pgB', 'userB', 'b@example.com');
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  const call = req(env);
  try {
    await call(a.token, 'POST', '/api/sites/publish', { siteId: 'shop', domain: 'shop.example.com', html: '<html>home</html>' });
    let res = await call(a.token, 'POST', '/api/pages', { siteId: 'shop', path: 'about', title: 'About us', html: '<html>about page</html>' });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).page.path, '/about');
    res = await call(a.token, 'POST', '/api/pages', { siteId: 'shop', path: '/../etc', html: '<html>x</html>' });
    assert.equal(res.status, 400);

    res = await call(a.token, 'GET', '/api/pages?siteId=shop');
    assert.equal(res.status, 200);
    assert.deepEqual((await res.json()).pages.map((p) => p.path), ['/about']);
    res = await call(a.token, 'GET', '/api/page?siteId=shop&path=' + encodeURIComponent('/about'));
    assert.equal((await res.json()).page.html, '<html>about page</html>');
    res = await call(b.token, 'GET', '/api/pages?siteId=shop');
    assert.equal(res.status, 403);
    res = await call(b.token, 'POST', '/api/pages', { siteId: 'shop', path: '/x', html: '<html>x</html>' });
    assert.equal(res.status, 403);

    let page = await worker.fetch(new Request('https://w.example/s/shop/about', { method: 'GET' }), env);
    assert.equal(page.status, 200);
    assert.equal(await page.text(), '<html>about page</html>');
    page = await worker.fetch(new Request('https://w.example/s/shop/other', { method: 'GET' }), env);
    assert.equal(await page.text(), '<html>home</html>');
    page = await worker.fetch(new Request('https://w.example/about', { method: 'GET', headers: { Host: 'shop.example.com' } }), env);
    assert.equal(await page.text(), '<html>about page</html>');

    res = await call(a.token, 'DELETE', '/api/pages', { siteId: 'shop', path: '/about' });
    assert.equal(res.status, 200);
    page = await worker.fetch(new Request('https://w.example/s/shop/about', { method: 'GET' }), env);
    assert.equal(await page.text(), '<html>home</html>');
  } finally { b.restore(); a.restore(); }
});

// ---- Real A/B tests ----

test('A/B tests: worker serves variants by cookie and counts views and sends', async () => {
  const a = await makeAuthToken('abA', 'userA', 'a@example.com');
  const b = await makeAuthToken('abB', 'userB', 'b@example.com');
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  const call = req(env);
  try {
    await call(a.token, 'POST', '/api/sites/publish', { siteId: 'ab', domain: 'ab.example.com', html: '<html>home</html>' });
    let res = await call(a.token, 'POST', '/api/sites/ab', { siteId: 'ab', variants: { A: '<html>A</html>', B: '<html>B</html>' } });
    assert.equal(res.status, 200);
    res = await call(a.token, 'POST', '/api/sites/ab', { siteId: 'ab', variants: { A: '<html>only</html>' } });
    assert.equal(res.status, 400);
    res = await call(b.token, 'POST', '/api/sites/ab', { siteId: 'ab', variants: { A: '<html>A</html>', B: '<html>B</html>' } });
    assert.equal(res.status, 403);

    let page = await worker.fetch(new Request('https://w.example/s/ab', { method: 'GET', headers: { Cookie: 'wb_ab_ab=A' } }), env);
    assert.equal(await page.text(), '<html>A</html>');
    assert.match(page.headers.get('Set-Cookie') || '', /wb_ab_ab=A/);
    page = await worker.fetch(new Request('https://w.example/s/ab', { method: 'GET', headers: { Cookie: 'wb_ab_ab=B' } }), env);
    assert.equal(await page.text(), '<html>B</html>');
    // Unknown cookie value falls back to a real variant.
    page = await worker.fetch(new Request('https://w.example/s/ab', { method: 'GET', headers: { Cookie: 'wb_ab_ab=Z' } }), env);
    assert.match(await page.text(), /^<html>(A|B)<\/html>$/);

    // A form send with the variant cookie value counts as a conversion.
    res = await worker.fetch(new Request('https://w.example/api/forms/submit', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ siteId: 'ab', email: 'v@example.com', message: 'hello there', ab: 'A' })
    }), env);
    assert.equal(res.status, 200);

    res = await call(a.token, 'GET', '/api/sites/ab?siteId=ab');
    const data = await res.json();
    assert.equal(data.running, true);
    assert.equal(data.results.A.sends, 1);
    assert.equal(data.results.B.sends, 0);
    assert.ok(data.results.A.views >= 1);
    assert.equal(data.results.A.views + data.results.B.views, 3, 'every view is counted for one variant');

    res = await call(a.token, 'DELETE', '/api/sites/ab', { siteId: 'ab' });
    assert.equal(res.status, 200);
    page = await worker.fetch(new Request('https://w.example/s/ab', { method: 'GET' }), env);
    assert.equal(await page.text(), '<html>home</html>');
  } finally { b.restore(); a.restore(); }
});

// ---- Team invites with roles ----

test('team: owner invites by email, editor writes, viewer reads only, removal revokes', async () => {
  const owner = await makeAuthToken('tmO', 'owner1', 'owner@example.com');
  const editor = await makeAuthToken('tmE', 'editor1', 'editor@example.com');
  const viewer = await makeAuthToken('tmV', 'viewer1', 'viewer@example.com');
  const other = await makeAuthToken('tmX', 'other1', 'other@example.com');
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  const call = req(env);
  try {
    await call(owner.token, 'POST', '/api/sites/publish', { siteId: 'co', domain: 'co.example.com', html: '<html>co</html>' });

    // Invite editor.
    let res = await call(owner.token, 'POST', '/api/team/invite', { siteId: 'co', email: 'Editor@Example.com', role: 'editor' });
    assert.equal(res.status, 200);
    let body = await res.json();
    assert.equal(body.emailSent, false);
    assert.match(body.inviteUrl, /\?invite=/);
    const editorToken = body.inviteUrl.split('?invite=')[1];
    // Wrong email cannot accept.
    res = await call(other.token, 'POST', '/api/team/accept', { token: editorToken });
    assert.equal(res.status, 403);
    // Editor accepts.
    res = await call(editor.token, 'POST', '/api/team/accept', { token: editorToken });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).role, 'editor');
    // Token is single use.
    res = await call(editor.token, 'POST', '/api/team/accept', { token: editorToken });
    assert.equal(res.status, 404);

    // Editor can write.
    res = await call(editor.token, 'POST', '/api/sites/draft', { siteId: 'co', state: '{"a":1}' });
    assert.equal(res.status, 200);
    res = await call(editor.token, 'POST', '/api/redirects', { siteId: 'co', from: '/old', to: '/new' });
    assert.equal(res.status, 200);

    // Invite viewer.
    res = await call(owner.token, 'POST', '/api/team/invite', { siteId: 'co', email: 'viewer@example.com', role: 'viewer' });
    const viewerToken = (await res.json()).inviteUrl.split('?invite=')[1];
    res = await call(viewer.token, 'POST', '/api/team/accept', { token: viewerToken });
    assert.equal(res.status, 200);
    res = await call(viewer.token, 'GET', '/api/redirects?siteId=co');
    assert.equal(res.status, 200);
    res = await call(viewer.token, 'POST', '/api/redirects', { siteId: 'co', from: '/x', to: '/y' });
    assert.equal(res.status, 403);
    res = await call(viewer.token, 'POST', '/api/team/invite', { siteId: 'co', email: 'n@example.com', role: 'editor' });
    assert.equal(res.status, 403);

    res = await call(owner.token, 'GET', '/api/team?siteId=co');
    const members = (await res.json()).members;
    assert.equal(members.length, 2);
    assert.ok(members.every((m) => m.status === 'active'));
    res = await call(other.token, 'GET', '/api/team?siteId=co');
    assert.equal(res.status, 403);

    // Owner removes the editor; access stops at once.
    res = await call(owner.token, 'DELETE', '/api/team', { siteId: 'co', email: 'editor@example.com' });
    assert.equal(res.status, 200);
    res = await call(editor.token, 'POST', '/api/sites/draft', { siteId: 'co', state: '{"a":2}' });
    assert.equal(res.status, 403);
    res = await call(editor.token, 'GET', '/api/sites/draft?siteId=co');
    assert.equal(res.status, 403);
  } finally { other.restore(); viewer.restore(); editor.restore(); owner.restore(); }
});

test('team: invite sends an email when Resend is set up', async () => {
  const owner = await makeAuthToken('tmM', 'owner2', 'owner2@example.com');
  const kv = makeMockKV();
  const mails = [];
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    const s = String(url);
    if (s.includes('securetoken')) return prevFetch(url, opts);
    if (s.includes('api.resend.com')) { mails.push(JSON.parse(opts.body)); return new Response('{"id":"m1"}', { status: 200, headers: { 'Content-Type': 'application/json' } }); }
    throw new Error('unexpected fetch ' + s);
  };
  try {
    const res = await req({ ...ENV, SUBMISSIONS: kv, RESEND_API_KEY: 'rk' })(owner.token, 'POST', '/api/team/invite', { siteId: 'mailco', email: 'new@example.com', role: 'editor' });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.emailSent, true);
    assert.equal(mails.length, 1);
    assert.deepEqual(mails[0].to, ['new@example.com']);
    assert.match(mails[0].text, /\?invite=/);
  } finally { globalThis.fetch = prevFetch; owner.restore(); }
});

// ---- Forms inbox with delivery status ----

test('forms: delivery status, resend, spam folder, delete', async () => {
  const a = await makeAuthToken('fmA', 'userA', 'a@example.com');
  const b = await makeAuthToken('fmB', 'userB', 'b@example.com');
  const kv = makeMockKV();
  let hookOk = false, mailOk = false;
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    const s = String(url);
    if (s.includes('securetoken')) return prevFetch(url, opts);
    if (s.includes('hook.example')) return new Response('', { status: hookOk ? 200 : 500 });
    if (s.includes('api.resend.com')) return new Response('{}', { status: mailOk ? 200 : 500, headers: { 'Content-Type': 'application/json' } });
    throw new Error('unexpected fetch ' + s);
  };
  const env = { ...ENV, SUBMISSIONS: kv, WEBHOOK_URL: 'https://hook.example/submit', RESEND_API_KEY: 'rk', NOTIFY_EMAIL: 'owner@example.com' };
  const call = req(env);
  try {
    await call(a.token, 'POST', '/api/sites/publish', { siteId: 'form', domain: 'form.example.com', html: '<html>f</html>' });
    const submit = (body) => worker.fetch(new Request('https://w.example/api/forms/submit', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Origin: ORIGIN }, body: JSON.stringify(body)
    }), env);
    let res = await submit({ siteId: 'form', email: 'x@example.com', message: 'Hello there' });
    assert.equal(res.status, 200);

    res = await call(a.token, 'GET', '/api/forms/list?siteId=form');
    let list = (await res.json()).submissions;
    assert.equal(list.length, 1);
    assert.equal(list[0].delivery, 'failed');
    assert.ok(list[0].key.startsWith('subm:form:'));
    const key = list[0].key;

    // Honeypot goes to spam and never reaches the inbox.
    res = await submit({ siteId: 'form', email: 'bot@example.com', message: 'buy now', website: 'http://spam.example' });
    assert.equal(res.status, 200);
    list = (await call(a.token, 'GET', '/api/forms/list?siteId=form')).submissions ? (await (await call(a.token, 'GET', '/api/forms/list?siteId=form')).json()).submissions : [];
    // (re-fetch cleanly below)
    let inbox = (await (await call(a.token, 'GET', '/api/forms/list?siteId=form')).json()).submissions;
    assert.equal(inbox.length, 1);
    let spam = (await (await call(a.token, 'GET', '/api/forms/list?siteId=form&folder=spam')).json()).submissions;
    assert.equal(spam.length, 1);
    assert.equal(spam[0].delivery, 'none');
    assert.equal(spam[0].spam, true);

    // Resend after the services recover marks the message sent.
    hookOk = true; mailOk = true;
    res = await call(a.token, 'POST', '/api/forms/resend', { siteId: 'form', key });
    assert.equal(res.status, 200);
    const resent = await res.json();
    assert.equal(resent.delivery, 'sent');
    assert.equal(resent.emailSent, true);
    assert.equal(resent.webhookSent, true);
    assert.equal(JSON.parse(await kv.get(key)).delivery, 'sent');

    // Another user cannot touch the submission.
    res = await call(b.token, 'POST', '/api/forms/resend', { siteId: 'form', key });
    assert.equal(res.status, 403);
    res = await call(b.token, 'POST', '/api/forms/spam', { siteId: 'form', key, spam: true });
    assert.equal(res.status, 403);
    res = await call(b.token, 'DELETE', '/api/forms', { siteId: 'form', key });
    assert.equal(res.status, 403);

    // Move to spam, then back.
    res = await call(a.token, 'POST', '/api/forms/spam', { siteId: 'form', key, spam: true });
    assert.equal(res.status, 200);
    inbox = (await (await call(a.token, 'GET', '/api/forms/list?siteId=form')).json()).submissions;
    assert.equal(inbox.length, 0);
    spam = (await (await call(a.token, 'GET', '/api/forms/list?siteId=form&folder=spam')).json()).submissions;
    assert.equal(spam.length, 2);
    res = await call(a.token, 'POST', '/api/forms/spam', { siteId: 'form', key, spam: false });
    assert.equal(res.status, 200);
    inbox = (await (await call(a.token, 'GET', '/api/forms/list?siteId=form')).json()).submissions;
    assert.equal(inbox.length, 1);

    res = await call(a.token, 'DELETE', '/api/forms', { siteId: 'form', key });
    assert.equal(res.status, 200);
    inbox = (await (await call(a.token, 'GET', '/api/forms/list?siteId=form')).json()).submissions;
    assert.equal(inbox.length, 0);
  } finally { globalThis.fetch = prevFetch; b.restore(); a.restore(); }
});

// ---- Site backup and restore ----

test('backup and restore: full site moves to another account, wrong owner is refused', async () => {
  const a = await makeAuthToken('bkA', 'userA', 'a@example.com');
  const b = await makeAuthToken('bkB', 'userB', 'b@example.com');
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  const call = req(env);
  try {
    await call(a.token, 'POST', '/api/sites/publish', { siteId: 'orig', name: 'Original', domain: 'orig.example.com', html: '<html>orig home</html>' });
    await call(a.token, 'POST', '/api/redirects', { siteId: 'orig', from: '/old', to: '/new' });
    await call(a.token, 'POST', '/api/pages', { siteId: 'orig', path: '/about', title: 'About', html: '<html>orig about</html>' });
    await call(a.token, 'POST', '/api/sites/draft', { siteId: 'orig', state: JSON.stringify({ brandName: 'Original' }) });
    const publishAt = new Date(Date.now() + 3600000).toISOString();
    await call(a.token, 'POST', '/api/sites/schedule', { siteId: 'orig', domain: 'orig.example.com', html: '<html>later</html>', publishAt });

    let res = await call(a.token, 'GET', '/api/sites/backup?siteId=orig');
    assert.equal(res.status, 200);
    const bundle = await res.json();
    assert.equal(bundle.format, 'webster-backup-v1');
    assert.equal(bundle.html, '<html>orig home</html>');
    assert.equal(bundle.redirects.length, 1);
    assert.equal(bundle.pages.length, 1);
    assert.match(bundle.draft, /Original/);
    assert.ok(bundle.schedule && bundle.schedule.publishAt);
    assert.equal(bundle.scheduleHtml, '<html>later</html>');

    // B cannot read A's backup or restore into A's site.
    res = await call(b.token, 'GET', '/api/sites/backup?siteId=orig');
    assert.equal(res.status, 403);
    res = await call(b.token, 'POST', '/api/sites/restore', { bundle, targetSiteId: 'orig', domain: 'copy.example.com' });
    assert.equal(res.status, 403);
    assert.equal(kv.store.get('owner:site:orig'), 'userA');

    // B restores into a new site with its own domain.
    res = await call(b.token, 'POST', '/api/sites/restore', { bundle, targetSiteId: 'copy', domain: 'copy.example.com' });
    assert.equal(res.status, 200);
    const restored = await res.json();
    assert.equal(restored.siteId, 'copy');
    assert.equal(restored.restored.pages, 1);
    assert.equal(restored.restored.redirects, 1);
    assert.equal(kv.store.get('owner:site:copy'), 'userB');
    assert.equal(await kv.get('html:copy'), '<html>orig home</html>');
    assert.equal(await kv.get('domain:copy.example.com'), 'copy');

    res = await call(b.token, 'GET', '/api/sites/draft?siteId=copy');
    assert.match((await res.json()).draft.state, /Original/);

    // The restored site serves its home, page and redirect.
    let page = await worker.fetch(new Request('https://w.example/s/copy', { method: 'GET' }), env);
    assert.equal(await page.text(), '<html>orig home</html>');
    page = await worker.fetch(new Request('https://w.example/s/copy/about', { method: 'GET' }), env);
    assert.equal(await page.text(), '<html>orig about</html>');
    page = await worker.fetch(new Request('https://w.example/s/copy/old', { method: 'GET' }), env);
    assert.equal(page.status, 301);
    assert.equal(page.headers.get('Location'), '/new');

    // B still cannot take A's domain or site.
    res = await call(b.token, 'POST', '/api/sites/publish', { siteId: 'copy', domain: 'orig.example.com', html: '<html>x</html>' });
    assert.equal(res.status, 403);
    res = await call(a.token, 'GET', '/api/sites/backup?siteId=copy');
    assert.equal(res.status, 403);
  } finally { b.restore(); a.restore(); }
});

// ---- Edge cache ----

test('edge cache: pages are cached and a publish or redirect change clears them', async () => {
  const a = await makeAuthToken('ecA', 'userA', 'a@example.com');
  const kv = makeMockKV();
  const env = { ...ENV, SUBMISSIONS: kv };
  const call = req(env);
  const mock = installMockCaches();
  try {
    await kv.put('html:csite', '<html>one</html>');
    let res = await worker.fetch(new Request('https://w.example/s/csite', { method: 'GET' }), env);
    assert.equal(await res.text(), '<html>one</html>');
    assert.ok(mock.store.size > 0, 'the first response is cached');

    // KV changes without a purge: the edge cache still serves the old HTML.
    await kv.put('html:csite', '<html>two</html>');
    res = await worker.fetch(new Request('https://w.example/s/csite', { method: 'GET' }), env);
    assert.equal(await res.text(), '<html>one</html>');

    // Publish clears the cache for the site.
    res = await call(a.token, 'POST', '/api/sites/publish', { siteId: 'csite', domain: 'c.example.com', html: '<html>two</html>' });
    assert.equal(res.status, 200);
    res = await worker.fetch(new Request('https://w.example/s/csite', { method: 'GET' }), env);
    assert.equal(await res.text(), '<html>two</html>');

    // Before a redirect exists, /go falls back to the home page (and is cached).
    res = await worker.fetch(new Request('https://w.example/s/csite/go', { method: 'GET' }), env);
    assert.equal(await res.text(), '<html>two</html>');
    // Adding the redirect clears the cache, so /go redirects at once.
    res = await call(a.token, 'POST', '/api/redirects', { siteId: 'csite', from: '/go', to: 'https://example.com/', code: 301 });
    assert.equal(res.status, 200);
    const redir = await worker.fetch(new Request('https://w.example/s/csite/go', { method: 'GET' }), env);
    assert.equal(redir.status, 301);
    assert.equal(redir.headers.get('Location'), 'https://example.com/');
    // Custom domain uses the same cached site HTML.
    res = await worker.fetch(new Request('https://w.example/', { method: 'GET', headers: { Host: 'c.example.com' } }), env);
    assert.equal(await res.text(), '<html>two</html>');
  } finally { mock.restore(); a.restore(); }
});

// ---- Custom domain connect and real domain purchase ----

test('domains: connect reports real status, buy uses the registrar and stores the order', async () => {
  const a = await makeAuthToken('dnA', 'buyer', 'buyer@example.com');
  const b = await makeAuthToken('dnB', 'other', 'other@example.com');
  const kv = makeMockKV();
  const base = { ...ENV, SUBMISSIONS: kv };
  const callBase = req(base);
  let routeOk = false;
  const cfCalls = [];
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    const s = String(url);
    if (s.includes('securetoken')) return prevFetch(url, opts);
    cfCalls.push({ url: s, method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null });
    const jsonRes = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
    if (s.includes('/registrar/domain-check')) return jsonRes({ success: true, result: [{ domain: 'shop.test', registrable: true }] });
    if (s.includes('/registrar/registrations') && s.endsWith('/registration-status')) return jsonRes({ success: true, result: { state: 'in_progress', completed: false } });
    if (s.includes('/registrar/registrations')) return jsonRes({ success: true, result: { state: 'succeeded', completed: true, context: { registration: { status: 'active', expires_at: '2027-12-31T00:00:00Z' } } } }, 201);
    if (s.includes('/dns_records')) return jsonRes({ success: true, result: { id: 'rec1', type: 'CNAME', content: 'spark-webster.sparkx.workers.dev', proxied: true } });
    if (s.includes('/workers/routes')) return routeOk ? jsonRes({ success: true, result: { id: 'r1' } }) : jsonRes({ success: false, errors: [{ message: 'Route limit reached' }] }, 400);
    if (s.startsWith('https://shop.test')) return new Response(null, { status: 200 });
    throw new Error('unexpected fetch ' + s);
  };
  try {
    // Not configured: honest failure, no fake success.
    let res = await callBase(a.token, 'POST', '/api/domains/connect', { domain: 'shop.test', siteId: 'shop' });
    assert.equal(res.status, 503);
    let body = await res.json();
    assert.equal(body.ok, false);
    assert.equal(body.status, 'not_configured');
    assert.equal(kv.store.get('domain:shop.test'), 'shop', 'the mapping is still saved');

    const env = { ...base, CF_API_TOKEN: 'cf', CF_ACCOUNT_ID: 'acc1', CF_ZONE_ID: 'zone1' };
    const call = req(env);

    // Route fails: the Worker reports a partial connection, not "connected".
    res = await call(a.token, 'POST', '/api/domains/connect', { domain: 'shop.test', siteId: 'shop' });
    assert.equal(res.status, 502);
    body = await res.json();
    assert.equal(body.ok, false);
    assert.equal(body.status, 'route_failed');
    assert.equal(body.dns, true);
    const dnsCall = cfCalls.find((c) => c.url.includes('/dns_records'));
    assert.equal(dnsCall.body.content, 'spark-webster.sparkx.workers.dev', 'DNS points at the Worker, not Pages');

    // Route works: connected.
    routeOk = true;
    res = await call(a.token, 'POST', '/api/domains/connect', { domain: 'shop.test', siteId: 'shop' });
    assert.equal(res.status, 200);
    body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.status, 'connected');
    const routeCall = cfCalls.find((c) => c.url.includes('/workers/routes'));
    assert.equal(routeCall.body.pattern, 'shop.test/*');

    // Another user cannot connect or read status for A's mapped domain.
    res = await call(b.token, 'POST', '/api/domains/connect', { domain: 'shop.test', siteId: 'other-site' });
    assert.equal(res.status, 403);

    res = await call(a.token, 'GET', '/api/domains/status?domain=shop.test');
    assert.equal(res.status, 200);
    body = await res.json();
    assert.equal(body.mapped, true);
    assert.equal(body.mappedSiteId, 'shop');
    assert.equal(body.live, true);
    assert.equal(body.status, 'live');
    res = await call(b.token, 'GET', '/api/domains/status?domain=shop.test');
    assert.equal(res.status, 403);

    // Buy without configuration is refused.
    res = await callBase(a.token, 'POST', '/api/domains/buy', { domain: 'shop.test', confirm: 'shop.test' });
    assert.equal(res.status, 503);

    // Buy requires the exact domain as confirmation.
    res = await call(a.token, 'POST', '/api/domains/buy', { domain: 'shop.test', confirm: 'yes' });
    assert.equal(res.status, 400);

    // Real purchase flow against the Registrar API.
    cfCalls.length = 0;
    res = await call(a.token, 'POST', '/api/domains/buy', { domain: 'shop.test', confirm: 'shop.test', years: 2 });
    assert.equal(res.status, 200);
    body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.order.state, 'succeeded');
    assert.equal(body.order.registration.expires_at, '2027-12-31T00:00:00Z');
    const regCall = cfCalls.find((c) => c.url.endsWith('/registrar/registrations') && c.method === 'POST');
    assert.deepEqual(regCall.body, { domain_name: 'shop.test', years: 2, auto_renew: false });
    assert.ok(kv.store.has('order:shop.test'));

    res = await call(a.token, 'GET', '/api/domains/order?domain=shop.test');
    assert.equal(res.status, 200);
    assert.equal((await res.json()).order.domain, 'shop.test');
    res = await call(b.token, 'GET', '/api/domains/order?domain=shop.test');
    assert.equal(res.status, 403);
  } finally { globalThis.fetch = prevFetch; b.restore(); a.restore(); }
});

test('domains: buy refuses a taken domain with the registrar reason', async () => {
  const a = await makeAuthToken('dnC', 'buyer2', 'buyer2@example.com');
  const kv = makeMockKV();
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    const s = String(url);
    if (s.includes('securetoken')) return prevFetch(url, opts);
    if (s.includes('/registrar/domain-check')) return new Response(JSON.stringify({ success: true, result: [{ domain: 'taken.test', registrable: false, reason: 'domain_unavailable' }] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    throw new Error('unexpected fetch ' + s);
  };
  try {
    const env = { ...ENV, SUBMISSIONS: kv, CF_API_TOKEN: 'cf', CF_ACCOUNT_ID: 'acc1' };
    const res = await req(env)(a.token, 'POST', '/api/domains/buy', { domain: 'taken.test', confirm: 'taken.test' });
    assert.equal(res.status, 409);
    assert.match((await res.json()).error, /domain_unavailable/);
    assert.equal(kv.store.has('order:taken.test'), false);
  } finally { globalThis.fetch = prevFetch; a.restore(); }
});

// ---- Watch the live system ----

test('monitoring: a failed cron is logged, recorded and alerted, and only admins can read it', async () => {
  const admin = await makeAuthToken('adA', 'admin1', 'admin@example.com');
  const user = await makeAuthToken('adU', 'user1', 'user@example.com');
  const kv = makeMockKV();
  const origList = kv.list.bind(kv);
  kv.list = async (opts = {}) => {
    if (opts.prefix === 'schedule:') throw new Error('KV list down');
    return origList(opts);
  };
  const alerts = [];
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    const s = String(url);
    if (s.includes('securetoken')) return prevFetch(url, opts);
    if (s.includes('api.resend.com')) { alerts.push(JSON.parse(opts.body)); return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } }); }
    throw new Error('unexpected fetch ' + s);
  };
  const env = { ...ENV, SUBMISSIONS: kv, RESEND_API_KEY: 'rk', ALERT_EMAIL: 'ops@example.com', ADMIN_UIDS: 'admin1' };
  try {
    await worker.scheduled({ cron: '* * * * *' }, env, {});
    const cronRec = JSON.parse(await kv.get('cronlast:schedules'));
    assert.equal(cronRec.ok, false);
    assert.match(cronRec.detail, /KV list down/);
    assert.equal(alerts.length, 1);
    assert.match(alerts[0].subject, /cron failed/i);
    assert.deepEqual(alerts[0].to, ['ops@example.com']);
    const errKeys = (await origList({ prefix: 'errlog:' })).keys;
    assert.equal(errKeys.length, 1);
    const errRec = JSON.parse(await kv.get(errKeys[0].name));
    assert.equal(errRec.where, 'cron:schedules');

    // The uptime cron still runs and records success.
    await worker.scheduled({ cron: '0 */6 * * *' }, env, {});
    assert.equal(JSON.parse(await kv.get('cronlast:uptime')).ok, true);

    const call = req(env);
    let res = await call(user.token, 'GET', '/api/admin/status');
    assert.equal(res.status, 403);
    res = await call(admin.token, 'GET', '/api/admin/status');
    assert.equal(res.status, 200);
    const status = await res.json();
    assert.equal(status.cron.schedules.ok, false);
    assert.equal(status.cron.uptime.ok, true);
    assert.equal(status.cronFails, 1);
    assert.equal(status.errors.length, 1);
    assert.equal(status.errors[0].where, 'cron:schedules');
  } finally { globalThis.fetch = prevFetch; user.restore(); admin.restore(); }
});

// ---- Review fixes: A/B keeps subpages, duplicate invite, failing webhook, bad input ----

test('review fixes: A/B keeps subpages, duplicate invite, failing webhook, invalid input', async () => {
  const a = await makeAuthToken('rfA', 'userRA', 'ra@example.com');
  const kv = makeMockKV();
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    const s = String(url);
    if (s.includes('securetoken')) return prevFetch(url, opts);
    if (s.includes('hook.test')) return new Response('nope', { status: 500 });
    throw new Error('unexpected fetch ' + s);
  };
  const env = { ...ENV, SUBMISSIONS: kv, WEBHOOK_URL: 'https://hook.test/hook' };
  const call = req(env);
  try {
    await call(a.token, 'POST', '/api/sites/publish', { siteId: 'hb', domain: 'hb.example.com', html: '<html>home</html>' });
    let res = await call(a.token, 'POST', '/api/pages', { siteId: 'hb', path: '/about', title: 'About', html: '<html>about</html>' });
    assert.equal(res.status, 200);
    res = await call(a.token, 'POST', '/api/sites/ab', { siteId: 'hb', variants: { A: '<html>A</html>', B: '<html>B</html>' } });
    assert.equal(res.status, 200);
    // A subpage is still the subpage while an A/B test runs on the home page.
    let page = await worker.fetch(new Request('https://w.example/s/hb/about', { method: 'GET', headers: { Cookie: 'wb_ab_hb=A' } }), env);
    assert.equal(await page.text(), '<html>about</html>');
    page = await worker.fetch(new Request('https://w.example/s/hb', { method: 'GET', headers: { Cookie: 'wb_ab_hb=A' } }), env);
    assert.equal(await page.text(), '<html>A</html>');

    // A second invite for an active member is refused.
    res = await call(a.token, 'POST', '/api/team/invite', { siteId: 'hb', email: 'ed@example.com', role: 'editor' });
    const invToken = (await res.json()).inviteUrl.split('?invite=')[1];
    const ed = await makeAuthToken('rfE', 'userRE', 'ed@example.com');
    try {
      res = await call(ed.token, 'POST', '/api/team/accept', { token: invToken });
      assert.equal(res.status, 200);
      res = await call(a.token, 'POST', '/api/team/invite', { siteId: 'hb', email: 'ed@example.com', role: 'viewer' });
      assert.equal(res.status, 409);
    } finally { ed.restore(); }

    // An invalid domain is rejected before any DNS check.
    res = await call(a.token, 'GET', '/api/domains/status?domain=not%20a%20domain');
    assert.equal(res.status, 400);

    // A webhook that answers 500 is recorded as failed, not sent.
    res = await worker.fetch(new Request('https://w.example/api/forms/submit', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Origin: ORIGIN },
      body: JSON.stringify({ siteId: 'hb', email: 'v@example.com', message: 'hello there' })
    }), env);
    assert.equal(res.status, 200);
    const keys = (await kv.list({ prefix: 'subm:hb:' })).keys;
    assert.equal(keys.length, 1);
    const rec = JSON.parse(await kv.get(keys[0].name));
    assert.equal(rec.delivery, 'failed');
    assert.equal(rec.webhookSent, false);

    // Restore drops malformed A/B variants.
    const bundle = { format: 'webster-backup-v1', siteId: 'hb', html: '<html>r</html>', ab: { variants: { A: '<html>A</html>', B: 42 } } };
    res = await call(a.token, 'POST', '/api/sites/restore', { bundle, targetSiteId: 'hb2' });
    assert.equal(res.status, 200);
    assert.equal(await kv.get('ab:hb2'), null);
  } finally { globalThis.fetch = prevFetch; a.restore(); }
});
