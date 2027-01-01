// Webster backend: Cloudflare Worker.
// Secrets / variables (Worker -> Settings -> Variables):
//   AI_API_KEY, AI_BASE_URL, AI_MODEL  - AI provider (OpenAI-compatible)
//   ALLOWED_ORIGIN (optional) - your site origin, for CORS
//   FIREBASE_PROJECT_ID (optional) - defaults to spark-webster
//   SUBMISSIONS KV namespace bound via wrangler.toml.
// The AI key stays on the Worker and is never sent to the browser.
const FIREBASE_PROJECT_ID_DEFAULT = "spark-webster";
const RATE_LIMIT_WINDOW_MS = 60000;
const RATE_LIMIT_MAX = 20;
const rateBuckets = new Map();
let cachedKeys = null;
let cachedAt = 0;

function b64urlDecode(str) {
  str = String(str).replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  const bin = atob(str);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function getFirebaseKeys() {
  if (cachedKeys && Date.now() - cachedAt < 3600000) return cachedKeys;
  const res = await fetch("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com");
  const data = await res.json();
  cachedKeys = (data && Array.isArray(data.keys)) ? data.keys : [];
  cachedAt = Date.now();
  return cachedKeys;
}

async function verifyFirebaseToken(token, env) {
  const projectId = (env && env.FIREBASE_PROJECT_ID) || FIREBASE_PROJECT_ID_DEFAULT;
  const parts = String(token || "").split(".");
  if (parts.length !== 3) return false;
  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1])));
  } catch { return false; }
  if (!header || header.alg !== "RS256" || !header.kid) return false;
  const keys = await getFirebaseKeys();
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) return false;
  let key;
  try {
    key = await crypto.subtle.importKey("jwk", jwk, {name: "RSASSA-PKCS1-v1_5", hash: "SHA-256"}, false, ["verify"]);
  } catch { return false; }
  const data = new TextEncoder().encode(parts[0] + "." + parts[1]);
  let sig;
  try { sig = b64urlDecode(parts[2]); } catch { return false; }
  let ok;
  try { ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, data); } catch { return false; }
  if (!ok) return false;
  const now = Math.floor(Date.now() / 1000);
  if (payload.iss !== "https://securetoken.google.com/" + projectId) return false;
  if (payload.aud !== projectId) return false;
  if (typeof payload.exp !== "number" || payload.exp <= now) return false;
  if (typeof payload.iat !== "number" || payload.iat > now + 60) return false;
  if (typeof payload.sub !== "string" || !payload.sub) return false;
  return payload.sub;
}

function json(data, status, cors) {
  return new Response(JSON.stringify(data), {status, headers: {"Content-Type": "application/json", ...cors}});
}

function forbidden(cors) {
  return json({error: "Forbidden: this record belongs to another user."}, 403, cors);
}

// Ownership record: owner:<kind>:<id> holds the Firebase uid that owns the record.
// If no owner is stored yet, the current user claims it.
async function checkRecordOwner(env, record, uid) {
  if (!env || !env.SUBMISSIONS || !uid) return true;
  const key = "owner:" + record;
  const current = await env.SUBMISSIONS.get(key);
  if (!current) { await env.SUBMISSIONS.put(key, uid); return true; }
  return current === uid;
}

function nowIso() { return new Date().toISOString(); }

// Read the email from a verified Firebase token (already checked by verifyFirebaseToken).
function emailFromToken(token) {
  try {
    const part = String(token || "").split(".")[1];
    if (!part) return "";
    const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(part)));
    return String((payload && payload.email) || "").toLowerCase();
  } catch { return ""; }
}

// ---- Error log, cron state and alerts ----
async function logError(env, where, err, extra) {
  if (!env || !env.SUBMISSIONS) return;
  try {
    const key = "errlog:" + Date.now() + ":" + Math.random().toString(36).slice(2, 8);
    const rec = { where: String(where || ""), message: String((err && err.message) || err || "Unknown error").slice(0, 500), at: nowIso(), ...(extra || {}) };
    await env.SUBMISSIONS.put(key, JSON.stringify(rec), { expirationTtl: 604800 });
  } catch {}
}

async function sendAlert(env, subject, text) {
  const key = (env && env.RESEND_API_KEY) || "";
  const to = (env && (env.ALERT_EMAIL || env.NOTIFY_EMAIL || env.OWNER_EMAIL)) || "";
  if (!key || !to) return false;
  try {
    const from = (env && env.RESEND_FROM) || "Webster <onboarding@resend.dev>";
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { "Authorization": "Bearer " + key, "Content-Type": "application/json" },
      body: JSON.stringify({ from, to: [to], subject, text })
    });
    return !!(res && res.ok);
  } catch { return false; }
}

async function recordCron(env, job, ok, detail) {
  if (!env || !env.SUBMISSIONS) return;
  try {
    await env.SUBMISSIONS.put("cronlast:" + job, JSON.stringify({ job, ok, detail: String(detail || "").slice(0, 300), at: nowIso() }), { expirationTtl: 2592000 });
  } catch {}
}

function isAdmin(env, uid, email) {
  const uids = String((env && env.ADMIN_UIDS) || "").split(",").map((s) => s.trim()).filter(Boolean);
  const mails = String((env && env.ADMIN_EMAILS) || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  return uids.includes(uid) || !!(email && mails.includes(email));
}

// ---- Usage caps, rate limits, and audit trail ----
function monthKey() { return new Date().toISOString().slice(0, 7); }

async function audit(env, uid, action, extra) {
  if (!env || !env.SUBMISSIONS || !uid) return;
  try {
    const key = "audit:" + Date.now() + ":" + Math.random().toString(36).slice(2, 8);
    const rec = {uid, action: String(action || ""), at: nowIso(), ...(extra || {})};
    await env.SUBMISSIONS.put(key, JSON.stringify(rec), {expirationTtl: 2592000});
  } catch {}
}

// Per-user fixed-window limiter backed by KV keys, safe across isolates.
async function rateLimit(env, bucket, max, windowSec) {
  if (!env || !env.SUBMISSIONS) return {ok: true};
  const prefix = "rl:" + bucket + ":";
  try {
    const list = await env.SUBMISSIONS.list({prefix});
    if ((list.keys || []).length >= max) return {ok: false, retryAfter: windowSec};
    const key = prefix + Date.now() + ":" + Math.random().toString(36).slice(2, 8);
    await env.SUBMISSIONS.put(key, "1", {expirationTtl: windowSec});
  } catch {}
  return {ok: true};
}

async function aiLimitFor(env, uid) {
  let limit = parseInt((env && env.AI_MONTHLY_LIMIT_DEFAULT) || "200", 10);
  if (!Number.isFinite(limit) || limit < 0) limit = 200;
  if (env && env.SUBMISSIONS) {
    try {
      const raw = await env.SUBMISSIONS.get("ai:limit:" + uid);
      if (raw !== null && raw !== undefined && raw !== "") {
        const parsed = parseInt(raw, 10);
        if (Number.isFinite(parsed) && parsed >= 0) limit = Math.min(10000, parsed);
      }
    } catch {}
  }
  return limit;
}

function buildZipBytes(files) {
  const enc = new TextEncoder();
  const parts = []; const central = []; let offset = 0;
  const table = (function () { const t = new Uint32Array(256); for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1); t[i] = c >>> 0; } return t; })();
  const crc32 = (data) => { let c = 0xFFFFFFFF; for (let i = 0; i < data.length; i++) c = table[(c ^ data[i]) & 0xFF] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; };
  files.forEach((f) => {
    const data = enc.encode(String(f.content || ''));
    const nameBytes = enc.encode(String(f.name || ''));
    const crc = crc32(data);
    const local = new Uint8Array(30 + nameBytes.length);
    const dv = new DataView(local.buffer);
    dv.setUint32(0, 0x04034b50, true); dv.setUint16(4, 20, true); dv.setUint16(6, 0, true); dv.setUint16(8, 0, true);
    dv.setUint16(10, 0, true); dv.setUint16(12, 0, true); dv.setUint32(14, crc, true); dv.setUint32(18, data.length, true); dv.setUint32(22, data.length, true); dv.setUint16(26, nameBytes.length, true); dv.setUint16(28, 0, true);
    local.set(nameBytes, 30);
    parts.push(local, data);
    const cdir = new Uint8Array(46 + nameBytes.length);
    const cdv = new DataView(cdir.buffer);
    cdv.setUint32(0, 0x02014b50, true); cdv.setUint16(4, 20, true); cdv.setUint16(6, 20, true); cdv.setUint16(8, 0, true); cdv.setUint16(10, 0, true);
    cdv.setUint16(12, 0, true); cdv.setUint16(14, 0, true); cdv.setUint32(16, crc, true); cdv.setUint32(20, data.length, true); cdv.setUint32(24, data.length, true); cdv.setUint16(28, nameBytes.length, true); cdv.setUint16(30, 0, true); cdv.setUint16(32, 0, true); cdv.setUint16(34, 0, true); cdv.setUint16(36, 0, true); cdv.setUint32(38, 0, true); cdv.setUint32(42, offset, true);
    cdir.set(nameBytes, 46);
    central.push(cdir);
    offset += local.length + data.length;
  });
  const centralStart = offset;
  let centralSize = 0; central.forEach((c) => { centralSize += c.length; });
  const eocd = new Uint8Array(22);
  const edv = new DataView(eocd.buffer);
  edv.setUint32(0, 0x06054b50, true); edv.setUint16(4, 0, true); edv.setUint16(6, 0, true); edv.setUint16(8, files.length, true); edv.setUint16(10, files.length, true); edv.setUint32(12, centralSize, true); edv.setUint32(16, centralStart, true); edv.setUint16(20, 0, true);
  const all = parts.concat(central, [eocd]);
  const total = all.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total); let pos = 0;
  all.forEach((a) => { out.set(a, pos); pos += a.length; });
  return out;
}

async function aiUsageFor(env, uid) {
  const month = monthKey();
  let used = 0;
  if (env && env.SUBMISSIONS) {
    try {
      const raw = await env.SUBMISSIONS.get("ai:usage:" + uid + ":" + month);
      if (raw) { const parsed = JSON.parse(raw); used = parseInt(parsed.requests, 10) || 0; }
    } catch {}
  }
  return {month, used};
}

async function checkAiQuota(env, uid) {
  const limit = await aiLimitFor(env, uid);
  const usage = await aiUsageFor(env, uid);
  if (limit > 0 && usage.used >= limit) {
    await audit(env, uid, "ai.quota.exceeded", {month: usage.month, used: usage.used, limit});
    return {ok: false, month: usage.month, used: usage.used, limit};
  }
  return {ok: true, month: usage.month, used: usage.used, limit};
}

async function recordAiUsage(env, uid) {
  const usage = await aiUsageFor(env, uid);
  const next = usage.used + 1;
  if (env && env.SUBMISSIONS) {
    try { await env.SUBMISSIONS.put("ai:usage:" + uid + ":" + usage.month, JSON.stringify({month: usage.month, requests: next}), {expirationTtl: 3700 * 24 * 40}); } catch {}
  }
  return {month: usage.month, used: next};
}

function quotaResponse(q, cors) {
  return json({error: "Monthly AI request limit reached. Raise the limit in Settings or wait for next month.", usage: {month: q.month, used: q.used, limit: q.limit}}, 429, cors);
}

// ---- Team roles ----
// team:<siteId> is a JSON list of {email, role, uid, status}.
async function readTeam(env, siteId) {
  if (!env || !env.SUBMISSIONS) return [];
  try {
    const raw = await env.SUBMISSIONS.get("team:" + siteId);
    const list = raw ? JSON.parse(raw) : [];
    return Array.isArray(list) ? list : [];
  } catch { return []; }
}

async function writeTeam(env, siteId, list) {
  if (!env || !env.SUBMISSIONS) return;
  await env.SUBMISSIONS.put("team:" + siteId, JSON.stringify(list));
}

function teamRoleFor(list, uid, email) {
  const mail = String(email || "").toLowerCase();
  const hit = (list || []).find((m) => m && m.role && m.status === "active" && ((m.uid && m.uid === uid) || (mail && String(m.email || "").toLowerCase() === mail)));
  return hit ? hit.role : "";
}

// Owners can read and write. Editors can read and write. Viewers can read only.
// The first user to touch an unowned site claims it.
async function checkSiteAccess(env, siteId, uid, minRole = "write", email = "") {
  if (!env || !env.SUBMISSIONS || !uid) return true;
  const key = "owner:site:" + siteId;
  const owner = await env.SUBMISSIONS.get(key);
  if (!owner) { await env.SUBMISSIONS.put(key, uid); return true; }
  if (owner === uid) return true;
  const role = teamRoleFor(await readTeam(env, siteId), uid, email);
  if (!role) return false;
  if (minRole === "read") return true;
  return role === "editor" || role === "owner";
}

function checkSiteRead(env, siteId, uid, email) {
  return checkSiteAccess(env, siteId, uid, "read", email);
}

function checkSiteOwner(env, siteId, uid) {
  return checkRecordOwner(env, "site:" + siteId, uid);
}

// ---- Edge cache ----
function edgeCacheStore() {
  try { return (typeof caches !== "undefined" && caches && caches.default) || null; } catch { return null; }
}

async function edgeCacheGet(key) {
  const store = edgeCacheStore();
  if (!store) return null;
  try {
    const res = await store.match(new Request(key));
    if (!res) return null;
    return await res.json();
  } catch { return null; }
}

async function edgeCachePut(key, value) {
  const store = edgeCacheStore();
  if (!store) return;
  try {
    await store.put(new Request(key), new Response(JSON.stringify(value), { headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=300" } }));
  } catch {}
}

// Change the cache generation for a site. Old cache keys stop being used at once.
async function purgeSiteCache(env, siteId) {
  if (!env || !env.SUBMISSIONS || !siteId) return;
  try { await env.SUBMISSIONS.put("gen:" + siteId, Date.now() + "-" + Math.random().toString(36).slice(2, 8)); } catch {}
}

async function findRedirect(env, siteId, subPath) {
  try {
    const raw = await env.SUBMISSIONS.get("redirects:" + siteId);
    if (!raw) return null;
    const rules = JSON.parse(raw);
    return (Array.isArray(rules) ? rules : []).find((r) => r && r.from === subPath) || null;
  } catch { return null; }
}

async function recordAb(env, prefix, siteId, variant) {
  if (!env || !env.SUBMISSIONS) return;
  try {
    await env.SUBMISSIONS.put(prefix + ":" + siteId + ":" + variant + ":" + Date.now() + ":" + Math.random().toString(36).slice(2, 8), "1", { expirationTtl: 2592000 });
  } catch {}
}

async function abResults(env, siteId, variants) {
  const out = {};
  const names = Array.isArray(variants) && variants.length ? variants : ["A", "B"];
  for (const v of names) out[v] = { views: 0, sends: 0 };
  if (!env || !env.SUBMISSIONS) return out;
  try {
    const views = await env.SUBMISSIONS.list({ prefix: "abv:" + siteId + ":" });
    for (const k of (views.keys || [])) {
      const v = k.name.split(":")[2];
      if (v && out[v]) out[v].views++;
    }
    const sends = await env.SUBMISSIONS.list({ prefix: "abc:" + siteId + ":" });
    for (const k of (sends.keys || [])) {
      const v = k.name.split(":")[2];
      if (v && out[v]) out[v].sends++;
    }
  } catch {}
  return out;
}

function htmlPageResponse(html, cors, custom) {
  const headers = {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=300, s-maxage=600"};
  if (!custom) Object.assign(headers, cors);
  return new Response(html, {status: 200, headers});
}

function redirectResponse(rule, cors, custom) {
  const headers = {"Location": rule.to};
  if (!custom) Object.assign(headers, cors);
  return new Response(null, {status: rule.code || 301, headers});
}

function envelopeResponse(envelope, cors, custom) {
  if (!envelope) return null;
  if (envelope.type === "redirect") return redirectResponse({to: envelope.to, code: envelope.status}, cors, custom);
  if (!envelope.html) return null;
  return htmlPageResponse(envelope.html, cors, custom);
}

// Serve a published site: redirects, multi-page records, A/B variants, edge cache.
async function servePublishedSite(request, env, siteId, subPath, cors, custom) {
  if (!env || !env.SUBMISSIONS || !siteId) return null;
  const kv = env.SUBMISSIONS;
  let path = subPath || "/";
  try { path = decodeURIComponent(path); } catch {}
  const isHome = !path || path === "/";
  let ab = null;
  try { const raw = await kv.get("ab:" + siteId); ab = raw ? JSON.parse(raw) : null; } catch {}
  // A/B tests swap the home page only. Other paths keep their page or redirect.
  if (isHome && ab && ab.variants && Object.keys(ab.variants).length) {
    const names = Object.keys(ab.variants);
    const cookieName = "wb_ab_" + siteId.replace(/[^a-z0-9_-]/gi, "_");
    let picked = "";
    const cookie = request.headers.get("Cookie") || "";
    const m = cookie.match(new RegExp("(?:^|;\\s*)" + cookieName + "=([^;]+)"));
    if (m && names.includes(m[1])) picked = m[1];
    if (!picked) picked = names[Math.floor(Math.random() * names.length)];
    const redirect = await findRedirect(env, siteId, path);
    if (redirect) return redirectResponse(redirect, cors, custom);
    await recordAb(env, "abv", siteId, picked);
    const html = String(ab.variants[picked] || "");
    const headers = {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "private, no-store", "Set-Cookie": cookieName + "=" + picked + "; Path=/; Max-Age=2592000; SameSite=Lax"};
    if (!custom) Object.assign(headers, cors);
    return new Response(html, {status: 200, headers});
  }
  const gen = (await kv.get("gen:" + siteId)) || "0";
  // Cache keys stay on the Worker's own origin, because the Cache API only stores same-zone URLs.
  let cacheOrigin = "https://spark-webster.sparkx.workers.dev";
  try { cacheOrigin = new URL(request.url).origin; } catch {}
  const cacheKey = cacheOrigin + "/__wb_cache/" + (custom ? "h/" + encodeURIComponent(custom) : "s/" + encodeURIComponent(siteId)) + "?v=" + encodeURIComponent(gen) + "&p=" + encodeURIComponent(subPath);
  const cached = await edgeCacheGet(cacheKey);
  if (cached) return envelopeResponse(cached, cors, custom);
  const redirect = await findRedirect(env, siteId, path);
  let envelope;
  if (redirect) {
    envelope = {type: "redirect", status: redirect.code || 301, to: redirect.to};
  } else {
    let html = null;
    if (path && path !== "/") {
      let pageRaw = null;
      try {
        pageRaw = await kv.get("page:" + siteId + ":" + path);
        if (!pageRaw && path.length > 1 && path.endsWith("/")) pageRaw = await kv.get("page:" + siteId + ":" + path.slice(0, -1));
      } catch {}
      if (pageRaw) { try { const p = JSON.parse(pageRaw); html = p && typeof p.html === "string" ? p.html : null; } catch {} }
    }
    if (html === null) html = await kv.get("html:" + siteId);
    if (html === null && siteId.startsWith("share_")) html = await kv.get("share:" + siteId.slice(6));
    if (!html) return null;
    envelope = {type: "html", html};
  }
  await edgeCachePut(cacheKey, envelope);
  return envelopeResponse(envelope, cors, custom);
}

// ---- Form delivery ----
function escHtml(v) {
  return String(v == null ? "" : v).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// Send a stored submission to the webhook and alert email. Saves the delivery state on the record.
async function deliverSubmission(env, record, key) {
  record.delivery = "none"; record.emailSent = false; record.webhookSent = false; record.deliveryError = "";
  let tried = false;
  const webhookUrl = (env && env.WEBHOOK_URL) || "";
  if (webhookUrl) {
    tried = true;
    try {
      const r = await fetch(webhookUrl, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(record)});
      record.webhookSent = !!(r && r.ok);
    } catch (e) { record.deliveryError = String((e && e.message) || e).slice(0, 200); }
  }
  const resendKey = (env && env.RESEND_API_KEY) || "";
  const notifyTo = (env && (env.NOTIFY_EMAIL || env.OWNER_EMAIL)) || "";
  if (resendKey && notifyTo) {
    tried = true;
    try {
      const from = (env && env.RESEND_FROM) || "Webster <onboarding@resend.dev>";
      const r = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {"Authorization": "Bearer " + resendKey, "Content-Type": "application/json"},
        body: JSON.stringify({
          from, to: [notifyTo],
          subject: "New contact form submission",
          html: "<p><b>Name:</b> " + escHtml(record.name) + "</p><p><b>Email:</b> " + escHtml(record.email) + "</p><p><b>Message:</b> " + escHtml(record.message) + "</p>"
        })
      });
      record.emailSent = !!(r && r.ok);
      if (!r.ok) record.deliveryError = "Email service returned status " + (r && r.status);
    } catch (e) { record.deliveryError = String((e && e.message) || e).slice(0, 200); }
  }
  record.delivery = tried ? ((record.emailSent || record.webhookSent) ? "sent" : "failed") : "none";
  record.deliveredAt = record.delivery === "sent" ? nowIso() : "";
  if (key && env && env.SUBMISSIONS) { try { await env.SUBMISSIONS.put(key, JSON.stringify(record)); } catch {} }
  return record;
}

function randToken(len = 24) {
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  let out = "";
  for (let i = 0; i < len; i++) out += chars[Math.floor(Math.random() * chars.length)];
  return out;
}

// Version keys look like publish:<siteId>:<timestamp>.
function siteIdFromVersion(version) {
  const m = String(version || "").match(/^publish:(.+):\d+$/);
  return m ? m[1] : "";
}

// True when the domain is already mapped to another user's site.
async function domainOwnedByOther(env, domain, siteId, uid) {
  if (!env || !env.SUBMISSIONS || !domain) return false;
  const existing = await env.SUBMISSIONS.get("domain:" + domain);
  if (!existing || existing === siteId) return false;
  const owner = await env.SUBMISSIONS.get("owner:site:" + existing);
  return !!(owner && owner !== uid);
}

function corsFor(request, env) {
  const requestOrigin = request.headers.get("Origin") || "";
  const allowedOrigin = ((env && env.ALLOWED_ORIGIN && requestOrigin === env.ALLOWED_ORIGIN) || /^https:\/\/[a-z0-9.-]+\.pages\.dev$/.test(requestOrigin))
    ? requestOrigin
    : (env && env.ALLOWED_ORIGIN) || "*";
  return {
    "Access-Control-Allow-Origin": allowedOrigin,
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS"
  };
}

function userAiProvider(body) {
  const b = body && typeof body === 'object' ? body : {};
  const apiKey = String(b.userApiKey || b.apiKey || '').trim().slice(0, 500);
  const baseUrl = String(b.userBaseUrl || b.baseUrl || '').trim().slice(0, 500);
  const model = String(b.userModel || b.model || '').trim().slice(0, 200);
  const imageModel = String(b.userImageModel || b.imageModel || '').trim().slice(0, 200);
  if (baseUrl && !/^https:\/\//i.test(baseUrl)) return { apiKey: '', baseUrl: '', model: '', imageModel: '' };
  return { apiKey, baseUrl, model, imageModel };
}

export default {
  async _fetch(request, env) {
    const url = new URL(request.url);
    const cors = corsFor(request, env);
    if (request.method === "OPTIONS") return new Response(null, {headers: cors});

    // Serve published sites: redirects, pages, A/B variants, edge cache.
    if (request.method === "GET") {
      let siteId = null, subPath = url.pathname, customHost = null;
      const m = url.pathname.match(/^\/s\/([^/]+)(\/.*)?$/);
      if (m && env && env.SUBMISSIONS) {
        siteId = decodeURIComponent(m[1]);
        subPath = m[2] || "/";
      } else {
        const host = (request.headers.get("Host") || "").split(":")[0];
        if (host && host !== url.host && env && env.SUBMISSIONS) {
          const did = await env.SUBMISSIONS.get("domain:" + host);
          if (did) { siteId = did; subPath = url.pathname; customHost = host; }
        }
      }
      if (siteId) {
        const served = await servePublishedSite(request, env, siteId, subPath, cors, customHost);
        if (served) return served;
      }
    }

    // Public endpoints (no Firebase token).
    if (url.pathname === "/api/analytics" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "site").slice(0, 80);
      const event = String(body.event || "view").slice(0, 40).replace(/[^a-z0-9_-]/gi, "");
      if (env && env.SUBMISSIONS) {
        const prefix = event === "view" || !event ? "view:" : "evt:" + event + ":";
        const key = prefix + siteId + ":" + Date.now() + ":" + Math.random().toString(36).slice(2, 8);
        const ref = String(body.referrer || "").slice(0, 300);
        const ua = String(body.userAgent || "").slice(0, 300);
        const val = (event === "view" || !event) ? JSON.stringify({referrer: ref, ua: ua}) : "1";
        try { await env.SUBMISSIONS.put(key, val, {expirationTtl: 2592000}); } catch {}
      }
      return json({ok: true}, 200, cors);
    }

    if (url.pathname === "/api/forms/submit" && request.method === "POST") {
      // Rate limit by IP using per-request keys (avoids read-modify-write races).
      const ip = request.headers.get("CF-Connecting-IP") || request.headers.get("X-Forwarded-For") || "unknown";
      const prefix = "rl:form:" + ip + ":";
      if (env && env.SUBMISSIONS) {
        const recent = await env.SUBMISSIONS.list({prefix});
        if ((recent.keys || []).length >= 5) {
          return json({error: "Too many submissions. Try again later."}, 429, cors);
        }
        const key = prefix + Date.now() + ":" + Math.random().toString(36).slice(2, 8);
        try { await env.SUBMISSIONS.put(key, "1", {expirationTtl: 60}); } catch {}
      }

      let body = {};
      try { body = await request.json(); } catch {}
      // Honeypot: pretend success and keep the message in the spam folder.
      if (body && (body.website || body.url || body.hp)) {
        const hpSite = String(body.siteId || "site").slice(0, 80);
        const hpKey = "subm:" + hpSite + ":" + Date.now() + ":" + Math.random().toString(36).slice(2, 8);
        const hpRec = { siteId: hpSite, name: String(body.name || "").slice(0, 120), email: String(body.email || "").slice(0, 200), message: String(body.message || "").slice(0, 2000), createdAt: new Date().toISOString(), ip: request.headers.get("CF-Connecting-IP") || "", spam: true, delivery: "none", honeypot: true };
        try { if (env && env.SUBMISSIONS) await env.SUBMISSIONS.put(hpKey, JSON.stringify(hpRec)); } catch (e) {}
        return json({ok: true, message: "Thanks. Your message was received."}, 200, cors);
      }
      if (!body || typeof body.email !== "string" || !body.email.includes("@")) {
        return json({error: "A valid email is required"}, 400, cors);
      }
      const message = String(body.message || "").trim();
      if (message.length < 3) return json({error: "Message is too short."}, 400, cors);
      if (/https?:\/\//i.test(message) || /https?:\/\//i.test(String(body.name || ""))) {
        return json({error: "Links are not allowed in submissions."}, 400, cors);
      }
      // Turnstile: required when configured.
      const tsSecret = (env && env.TURNSTILE_SECRET) || "";
      if (tsSecret) {
        if (!body.turnstileToken) return json({error: "Spam check required."}, 400, cors);
      }
      if (tsSecret && body.turnstileToken) {
        try {
          const fd = new FormData();
          fd.append("secret", tsSecret);
          fd.append("response", String(body.turnstileToken));
          const tsRes = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {method: "POST", body: fd});
          const tsData = await tsRes.json().catch(() => ({}));
          if (!tsData || !tsData.success) return json({error: "Spam check failed."}, 400, cors);
        } catch {}
      }
      const siteId = String(body.siteId || "site").slice(0, 80);
      const key = "subm:" + siteId + ":" + Date.now() + ":" + Math.random().toString(36).slice(2, 8);
      const record = {
        key,
        siteId,
        name: String(body.name || "").slice(0, 120),
        email: String(body.email).slice(0, 200),
        message: String(body.message || "").slice(0, 2000),
        fields: (function () {
          const out = {};
          const skip = new Set(['siteId','name','email','message','website','url','hp','turnstileToken','ab']);
          for (const [k, v] of Object.entries(body || {})) {
            if (skip.has(k)) continue;
            if (typeof v === 'string') out[k] = v.slice(0, 2000);
            else if (v !== null && v !== undefined) out[k] = String(v).slice(0, 2000);
          }
          return out;
        })(),
        createdAt: new Date().toISOString(),
        ip: request.headers.get("CF-Connecting-IP") || "",
        spam: false,
        delivery: "pending"
      };
      // A/B test conversion: the page sends the variant it showed.
      const abVariant = String(body.ab || "").replace(/[^a-z0-9_-]/gi, "").slice(0, 20);
      if (abVariant) { record.ab = abVariant; await recordAb(env, "abc", siteId, abVariant); }
      try {
        if (env && env.SUBMISSIONS) await env.SUBMISSIONS.put(key, JSON.stringify(record));
      } catch (e) {}
      await deliverSubmission(env, record, key);

      // Auto-responder: thank the submitter when Resend is configured.
      if (env && env.RESEND_API_KEY && env.AUTO_RESPOND !== 'false') {
        try {
          await fetch('https://api.resend.com/emails', {
            method: 'POST',
            headers: { 'Authorization': 'Bearer ' + env.RESEND_API_KEY, 'Content-Type': 'application/json' },
            body: JSON.stringify({
              from: (env.RESEND_FROM || 'Webster <noreply@webster.local>'),
              to: [record.email],
              subject: 'We received your message',
              text: 'Hi ' + (record.name || 'there') + ',\n\nThanks for reaching out. We received your message and will get back to you soon.\n\n— ' + (env.NOTIFY_EMAIL ? '' : 'The team')
            })
          });
        } catch {}
      }

      return json({ok: true, message: "Thanks. Your message was received."}, 200, cors);
    }

        // Public image serving from R2.
    const imgMatch = url.pathname.match(/^\/api\/images\/(.+)$/);
    if (imgMatch && request.method === "GET") {
      if (!env || !env.IMAGES) return json({error: "Image storage not configured."}, 503, cors);
      const key = decodeURIComponent(imgMatch[1]);
      try {
        const obj = await env.IMAGES.get(key);
        if (!obj) return json({error: "Not found"}, 404, cors);
        const ct = (obj.httpMetadata && obj.httpMetadata.contentType) || "application/octet-stream";
        const headers = {"Content-Type": ct, "Cache-Control": "public, max-age=31536000, immutable", ...cors};
        return new Response(obj.body, {status: 200, headers});
      } catch (e) {
        return json({error: "Storage failed"}, 500, cors);
      }
    }

    if (url.pathname === "/api/uptime/check" && request.method === "GET") {
      const target = (url.searchParams.get("url") || "").trim();
      if (!/^https?:\/\//i.test(target)) return json({error: "valid url is required"}, 400, cors);
      let parsedTarget;
      try { parsedTarget = new URL(target); } catch { return json({error: "valid url is required"}, 400, cors); }
      if (isBlockedHost(parsedTarget.hostname)) return json({error: "Blocked host"}, 400, cors);
      const t0 = Date.now();
      try {
        const r = await fetch(target, { method: "HEAD" });
        return json({ok: r.ok, status: r.status, ms: Date.now() - t0}, 200, cors);
      } catch (e) {
        return json({ok: false, error: String(e && e.message), ms: Date.now() - t0}, 200, cors);
      }
    }

    // Auth required from here.
    const auth = request.headers.get("Authorization") || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    const verifiedUid = token ? await verifyFirebaseToken(token, env) : false;
    if (!verifiedUid) return json({error: "Unauthorized"}, 401, cors);
    const verifiedEmail = emailFromToken(token);

    // Proxy a Netlify deploy so the browser avoids CORS. The user's token is used once and not stored.
    if (url.pathname === "/api/deploy/netlify" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const netlifyToken = String(body.token || "").trim();
      const files = Array.isArray(body.files) ? body.files : [];
      const siteName = String(body.name || "spark-site").trim().replace(/[^a-z0-9-]/gi, "-").toLowerCase() || "spark-site";
      if (!netlifyToken) return json({error: "Netlify token is required."}, 400, cors);
      if (!files.length) return json({error: "No files to deploy."}, 400, cors);
      try {
        const create = await fetch("https://api.netlify.com/api/v1/sites", {
          method: "POST",
          headers: { "Authorization": "Bearer " + netlifyToken, "Content-Type": "application/json" },
          body: JSON.stringify({ name: siteName })
        });
        const site = await create.json().catch(() => ({}));
        if (!create.ok) return json({error: site.message || ("Netlify returned " + create.status)}, 502, cors);
        const form = new FormData();
        files.forEach((f) => {
          form.append("files[" + String(f.name) + "]", new Blob([String(f.content || "")], { type: "text/plain" }), String(f.name));
        });
        const deploy = await fetch("https://api.netlify.com/api/v1/sites/" + site.id + "/deploys", {
          method: "POST",
          headers: { "Authorization": "Bearer " + netlifyToken },
          body: form
        });
        const dep = await deploy.json().catch(() => ({}));
        if (!deploy.ok) return json({error: dep.message || ("Deploy failed: " + deploy.status)}, 502, cors);
        const url = dep.ssl_url || dep.url || site.url || ("https://" + site.name + ".netlify.app");
        await audit(env, verifiedUid, "deploy.netlify", {siteId: site.id, files: files.length});
        return json({ok: true, url, siteId: site.id, deployId: dep.id}, 200, cors);
      } catch (e) {
        return json({error: (e && e.message) || "Netlify deploy failed."}, 502, cors);
      }
    }

    // Proxy a Cloudflare Pages deploy so the browser avoids CORS. Token and account id are used once.
    if (url.pathname === "/api/deploy/pages" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const cfToken = String(body.token || "").trim();
      const accountId = String(body.accountId || "").trim();
      const projectName = String(body.name || "spark-site").trim().replace(/[^a-z0-9-]/gi, "-").toLowerCase() || "spark-site";
      const files = Array.isArray(body.files) ? body.files : [];
      if (!cfToken || !accountId) return json({error: "Cloudflare token and account id are required."}, 400, cors);
      if (!files.length) return json({error: "No files to deploy."}, 400, cors);
      try {
        // Create the project if it does not exist.
        await fetch("https://api.cloudflare.com/client/v4/accounts/" + accountId + "/pages/projects", {
          method: "POST",
          headers: { "Authorization": "Bearer " + cfToken, "Content-Type": "application/json" },
          body: JSON.stringify({ name: projectName, production_branch: "main" })
        }).catch(() => {});
        const zipBytes = buildZipBytes(files);
        const form = new FormData();
        form.append("file", new Blob([zipBytes], { type: "application/zip" }), projectName + ".zip");
        const dep = await fetch("https://api.cloudflare.com/client/v4/accounts/" + accountId + "/pages/projects/" + projectName + "/deployments", {
          method: "POST",
          headers: { "Authorization": "Bearer " + cfToken },
          body: form
        });
        const data = await dep.json().catch(() => ({}));
        if (!dep.ok) return json({error: (data.errors && data.errors[0] && data.errors[0].message) || ("Pages deploy failed: " + dep.status)}, 502, cors);
        const url = (data.result && (data.result.url || (data.result.aliases && data.result.aliases[0]))) || ("https://" + projectName + ".pages.dev");
        await audit(env, verifiedUid, "deploy.pages", {project: projectName, files: files.length});
        return json({ok: true, url, id: data.result && data.result.id}, 200, cors);
      } catch (e) {
        return json({error: (e && e.message) || "Cloudflare Pages deploy failed."}, 502, cors);
      }
    }

    // Simple per-page comments for team review.
    if (url.pathname === "/api/comments" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      const page = (url.searchParams.get("page") || "/").trim();
      if (!siteId) return json({comments: []}, 200, cors);
      if (!env || !env.SUBMISSIONS) return json({comments: []}, 200, cors);
      let list = []; try { const raw = await env.SUBMISSIONS.get("comments:" + siteId + ":" + page); list = raw ? JSON.parse(raw) : []; } catch {}
      return json({comments: list}, 200, cors);
    }
    if (url.pathname === "/api/comments" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").trim();
      const page = String(body.page || "/").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const key = "comments:" + siteId + ":" + page;
      let list = []; try { const raw = await env.SUBMISSIONS.get(key); list = raw ? JSON.parse(raw) : []; } catch {}
      const action = String(body.action || "add").trim();
      if (action === "add") {
        const text = String(body.text || "").trim();
        if (!text) return json({error: "text is required"}, 400, cors);
        const item = { id: String(Date.now()) + '-' + Math.random().toString(36).slice(2, 8), text, author: verifiedEmail || verifiedUid, createdAt: new Date().toISOString(), parentId: body.parentId ? String(body.parentId) : null, resolved: false };
        list.push(item);
        await env.SUBMISSIONS.put(key, JSON.stringify(list));
        await audit(env, verifiedUid, "comment.add", {siteId, page});
        return json({ok: true, comment: item, comments: list}, 200, cors);
      }
      if (action === "resolve") {
        const id = String(body.id || "").trim();
        const item = list.find((c) => c.id === id);
        if (!item) return json({error: "comment not found"}, 404, cors);
        item.resolved = !!body.resolved;
        await env.SUBMISSIONS.put(key, JSON.stringify(list));
        await audit(env, verifiedUid, "comment.resolve", {siteId, page, id});
        return json({ok: true, comments: list}, 200, cors);
      }
      if (action === "delete") {
        const id = String(body.id || "").trim();
        const before = list.length;
        list = list.filter((c) => c.id !== id && c.parentId !== id);
        if (list.length === before) return json({error: "comment not found"}, 404, cors);
        await env.SUBMISSIONS.put(key, JSON.stringify(list));
        await audit(env, verifiedUid, "comment.delete", {siteId, page, id});
        return json({ok: true, comments: list}, 200, cors);
      }
      return json({error: "unknown action"}, 400, cors);
    }

    // Per-user AI provider settings. Stored in KV, not in client storage.
    if (url.pathname === "/api/user/ai-provider" && request.method === "GET") {
      if (!env || !env.SUBMISSIONS) return json({provider: null}, 200, cors);
      const raw = await env.SUBMISSIONS.get("ai:provider:" + verifiedUid);
      let provider = null;
      try { provider = raw ? JSON.parse(raw) : null; } catch {}
      return json({provider}, 200, cors);
    }
    if (url.pathname === "/api/user/ai-provider" && request.method === "POST") {
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      let body = {}; try { body = await request.json(); } catch {}
      const u = userAiProvider(body);
      if (!u.apiKey) return json({error: "apiKey is required"}, 400, cors);
      const provider = { apiKey: u.apiKey, baseUrl: u.baseUrl, model: u.model, imageModel: u.imageModel, updatedAt: new Date().toISOString() };
      await env.SUBMISSIONS.put("ai:provider:" + verifiedUid, JSON.stringify(provider));
      await audit(env, verifiedUid, "ai.provider.save", {model: provider.model, imageModel: provider.imageModel});
      return json({ok: true, provider}, 200, cors);
    }
    if (url.pathname === "/api/user/ai-provider" && request.method === "DELETE") {
      if (env && env.SUBMISSIONS) await env.SUBMISSIONS.delete("ai:provider:" + verifiedUid);
      await audit(env, verifiedUid, "ai.provider.clear");
      return json({ok: true}, 200, cors);
    }

    // Monthly AI request cap. A limit of 0 means no cap.
    if (url.pathname === "/api/user/ai-usage" && request.method === "GET") {
      const month = monthKey();
      const usage = await aiUsageFor(env, verifiedUid);
      const limit = await aiLimitFor(env, verifiedUid);
      return json({month, used: usage.used, limit}, 200, cors);
    }
    if (url.pathname === "/api/user/ai-usage" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const raw = body.monthlyLimit;
      const limit = raw === "" || raw === null || raw === undefined ? 200 : parseInt(raw, 10);
      if (!Number.isFinite(limit) || limit < 0 || limit > 10000) return json({error: "monthlyLimit must be 0 to 10000"}, 400, cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      await env.SUBMISSIONS.put("ai:limit:" + verifiedUid, String(limit));
      await audit(env, verifiedUid, "ai.limit.set", {limit});
      return json({ok: true, limit}, 200, cors);
    }

    // Test a custom provider without saving it. Uses the same request path as chat.
    if (url.pathname === "/api/user/ai-provider/test" && request.method === "POST") {
      const rl = await rateLimit(env, "provider-test:" + verifiedUid, 20, 60);
      if (!rl.ok) return json({error: "Too many provider tests. Try again in a minute."}, 429, cors);
      let body = {}; try { body = await request.json(); } catch {}
      const u = userAiProvider(body);
      let stored = null;
      if (env && env.SUBMISSIONS) { try { const raw = await env.SUBMISSIONS.get("ai:provider:" + verifiedUid); stored = raw ? JSON.parse(raw) : null; } catch {} }
      const aiKey = u.apiKey || (stored && stored.apiKey) || (env && env.AI_API_KEY) || "";
      let endpoint = u.baseUrl || (stored && stored.baseUrl) || (env && env.AI_BASE_URL) || "";
      const model = u.model || (stored && stored.model) || (env && env.AI_MODEL) || "";
      if (!aiKey || !endpoint || !model) return json({error: "Add an API key, base URL, and model first."}, 400, cors);
      if (!endpoint.includes("/chat/completions")) {
        // Accept a base URL such as https://api.example.com/v1.
        endpoint = endpoint.replace(/\/+$/, "") + "/chat/completions";
      }
      const quota = await checkAiQuota(env, verifiedUid);
      if (!quota.ok) return quotaResponse(quota, cors);
      await recordAiUsage(env, verifiedUid);
      try {
        const r = await fetch(endpoint, {
          method: "POST",
          headers: {"Authorization": "Bearer " + aiKey, "Content-Type": "application/json"},
          body: JSON.stringify({model, messages: [{role: "user", content: "Reply with OK."}], max_tokens: 8, temperature: 0})
        });
        const data = await r.json().catch(() => ({}));
        if (!r.ok) {
          const detail = data && (data.error?.message || data.message || (typeof data.error === "string" ? data.error : ""));
          await audit(env, verifiedUid, "ai.provider.test.failed", {status: r.status, model});
          return json({error: String(detail || ("The provider returned status " + r.status + ".")).slice(0, 300)}, 502, cors);
        }
        const choice = data && data.choices && data.choices[0] && data.choices[0].message ? data.choices[0].message.content : "";
        const text = String(choice || "").trim().slice(0, 100);
        await audit(env, verifiedUid, "ai.provider.test.ok", {model});
        return json({ok: true, model, text}, 200, cors);
      } catch (e) {
        await audit(env, verifiedUid, "ai.provider.test.failed", {model});
        return json({error: "Could not reach the provider. Check the base URL."}, 502, cors);
      }
    }

    // Site-scoped records: the signed-in user must own the record.
    // The first user to touch an unowned record claims it.
    if (url.pathname === "/api/analytics/summary" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      let views = 0, submissions = 0, events = 0;
      if (env && env.SUBMISSIONS) {
        try {
          const list = await env.SUBMISSIONS.list({prefix: "view:" + siteId + ":"});
          views = (list.keys || []).length;
          const legacy = await env.SUBMISSIONS.get("views:" + siteId);
          if (legacy) views += (parseInt(legacy, 10) || 0);
        } catch {}
        try {
          const list = await env.SUBMISSIONS.list({prefix: "subm:" + siteId + ":"});
          submissions = (list.keys || []).length;
        } catch {}
        try {
          const list = await env.SUBMISSIONS.list({prefix: "evt:"});
          events = (list.keys || []).filter((k) => k.name.includes(":" + siteId + ":")).length;
        } catch {}
      }
      return json({views, submissions, events}, 200, cors);
    }

    if (url.pathname === "/api/analytics/breakdown" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      const referrers = {}, devices = {};
      if (env && env.SUBMISSIONS) {
        try {
          const list = await env.SUBMISSIONS.list({prefix: "view:" + siteId + ":"});
          for (const k of (list.keys || [])) {
            const v = await env.SUBMISSIONS.get(k.name);
            let rec = {}; try { rec = v ? JSON.parse(v) : {}; } catch {}
            const r = rec.referrer || '(direct)';
            referrers[r] = (referrers[r] || 0) + 1;
            const ua = String(rec.ua || '');
            const dev = /mobile|android|iphone|ipad/i.test(ua) ? 'mobile' : 'desktop';
            devices[dev] = (devices[dev] || 0) + 1;
          }
        } catch {}
      }
      const topRef = Object.entries(referrers).sort((a,b)=>b[1]-a[1]).slice(0,10).map(([k,v])=>({referrer:k,views:v}));
      const devList = Object.entries(devices).map(([k,v])=>({device:k,views:v}));
      return json({referrers: topRef, devices: devList}, 200, cors);
    }

    // Time-bucketed analytics for charts: views and submissions per day.
    if (url.pathname === "/api/analytics/timeseries" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      const buckets = {};
      const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);
      if (env && env.SUBMISSIONS) {
        try {
          const list = await env.SUBMISSIONS.list({prefix: "view:" + siteId + ":"});
          for (const k of (list.keys || [])) {
            const parts = k.name.split(":");
            const ts = parseInt(parts[2], 10);
            if (!Number.isFinite(ts)) continue;
            const d = dayOf(ts);
            if (!buckets[d]) buckets[d] = {date: d, views: 0, submissions: 0};
            buckets[d].views++;
          }
        } catch {}
        try {
          const list = await env.SUBMISSIONS.list({prefix: "subm:" + siteId + ":"});
          for (const k of (list.keys || [])) {
            const parts = k.name.split(":");
            const ts = parseInt(parts[2], 10);
            if (!Number.isFinite(ts)) continue;
            const d = dayOf(ts);
            if (!buckets[d]) buckets[d] = {date: d, views: 0, submissions: 0};
            buckets[d].submissions++;
          }
        } catch {}
      }
      const series = Object.values(buckets).sort((a, b) => a.date.localeCompare(b.date));
      return json({siteId, series}, 200, cors);
    }

    // Lightweight presence for the builder: who is viewing/editing a site.
    if (url.pathname === "/api/presence" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({users: []}, 200, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({users: []}, 200, cors);
      let rec = {}; try { const raw = await env.SUBMISSIONS.get("presence:" + siteId); rec = raw ? JSON.parse(raw) : {}; } catch {}
      const now = Date.now();
      const users = Object.entries(rec).filter(([, v]) => now - (v.lastSeen || 0) < 90000).map(([uid, v]) => ({uid, email: v.email || uid, lastSeen: v.lastSeen}));
      return json({users}, 200, cors);
    }
    if (url.pathname === "/api/presence" && request.method === "POST") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "read", verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({ok: true}, 200, cors);
      let rec = {}; try { const raw = await env.SUBMISSIONS.get("presence:" + siteId); rec = raw ? JSON.parse(raw) : {}; } catch {}
      rec[verifiedUid] = {email: verifiedEmail || verifiedUid, lastSeen: Date.now()};
      // Prune stale entries.
      const now = Date.now();
      for (const k of Object.keys(rec)) if (now - (rec[k].lastSeen || 0) > 300000) delete rec[k];
      try { await env.SUBMISSIONS.put("presence:" + siteId, JSON.stringify(rec)); } catch {}
      return json({ok: true}, 200, cors);
    }

    // GitHub export: push a build to the user's repository via the GitHub API.
    if (url.pathname === "/api/export/github" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const token = String(body.token || "").trim();
      const repo = String(body.repo || "").trim();
      const files = Array.isArray(body.files) ? body.files : [];
      if (!token || !repo) return json({error: "GitHub token and repo (owner/name) are required."}, 400, cors);
      if (!files.length) return json({error: "No files to export."}, 400, cors);
      try {
        // Get default branch ref.
        const refRes = await fetch("https://api.github.com/repos/" + repo + "/git/ref/heads/main", {headers: {Authorization: "Bearer " + token, "Accept": "application/vnd.github+json", "User-Agent": "spark-webster"}});
        let parentSha = null, baseTree = null;
        if (refRes.ok) { const r = await refRes.json(); parentSha = r.object && r.object.sha; }
        // Create blobs for each file.
        const treeEntries = [];
        for (const f of files) {
          const blobRes = await fetch("https://api.github.com/repos/" + repo + "/git/blobs", {method: "POST", headers: {Authorization: "Bearer " + token, "Accept": "application/vnd.github+json", "Content-Type": "application/json", "User-Agent": "spark-webster"}, body: JSON.stringify({content: String(f.content || ""), encoding: "utf-8"})});
          const blob = await blobRes.json().catch(() => ({}));
          if (!blobRes.ok || !blob.sha) throw new Error(blob.message || "blob failed");
          treeEntries.push({path: String(f.name), mode: "100644", type: "blob", sha: blob.sha});
        }
        const treeRes = await fetch("https://api.github.com/repos/" + repo + "/git/trees", {method: "POST", headers: {Authorization: "Bearer " + token, "Accept": "application/vnd.github+json", "Content-Type": "application/json", "User-Agent": "spark-webster"}, body: JSON.stringify({base_tree: baseTree, tree: treeEntries})});
        const tree = await treeRes.json().catch(() => ({}));
        if (!treeRes.ok || !tree.sha) throw new Error(tree.message || "tree failed");
        const commitRes = await fetch("https://api.github.com/repos/" + repo + "/git/commits", {method: "POST", headers: {Authorization: "Bearer " + token, "Accept": "application/vnd.github+json", "Content-Type": "application/json", "User-Agent": "spark-webster"}, body: JSON.stringify({message: "Deploy from Spark-Webster", tree: tree.sha, parents: parentSha ? [parentSha] : []})});
        const commit = await commitRes.json().catch(() => ({}));
        if (!commitRes.ok || !commit.sha) throw new Error(commit.message || "commit failed");
        // Update or create main ref.
        if (parentSha) {
          await fetch("https://api.github.com/repos/" + repo + "/git/refs/heads/main", {method: "PATCH", headers: {Authorization: "Bearer " + token, "Accept": "application/vnd.github+json", "Content-Type": "application/json", "User-Agent": "spark-webster"}, body: JSON.stringify({sha: commit.sha, force: true})});
        } else {
          await fetch("https://api.github.com/repos/" + repo + "/git/refs", {method: "POST", headers: {Authorization: "Bearer " + token, "Accept": "application/vnd.github+json", "Content-Type": "application/json", "User-Agent": "spark-webster"}, body: JSON.stringify({ref: "refs/heads/main", sha: commit.sha})});
        }
        await audit(env, verifiedUid, "export.github", {repo, files: files.length});
        return json({ok: true, commit: commit.sha, url: "https://github.com/" + repo}, 200, cors);
      } catch (e) {
        return json({error: (e && e.message) || "GitHub export failed."}, 502, cors);
      }
    }

    if (url.pathname === "/api/share/create" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const id = String(body.id || "").slice(0, 40);
      const html = typeof body.html === "string" ? body.html : "";
      if (!id || !html) return json({error: "id and html are required"}, 400, cors);
      if (!(await checkRecordOwner(env, "share:" + id, verifiedUid))) return forbidden(cors);
      try { if (env && env.SUBMISSIONS) await env.SUBMISSIONS.put("share:" + id, html); } catch {}
      const origin = (env && env.ALLOWED_ORIGIN) || "";
      return json({ok: true, url: origin + "/s/share_" + id}, 200, cors);
    }

    if (url.pathname === "/api/sites/version" && request.method === "GET") {
      const version = (url.searchParams.get("version") || "").trim();
      if (!version) return json({error: "version is required"}, 400, cors);
      const vSite = siteIdFromVersion(version);
      if (!vSite) return json({error: "version not found"}, 404, cors);
      if (!(await checkSiteRead(env, vSite, verifiedUid, verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const v = await env.SUBMISSIONS.get(version);
      if (!v) return json({error: "version not found"}, 404, cors);
      let rec = null; try { rec = JSON.parse(v); } catch {}
      const versionKey = rec && rec.versionKey;
      const html = versionKey ? await env.SUBMISSIONS.get(versionKey) : null;
      return json({version, html: html || ""}, 200, cors);
    }

    if (url.pathname === "/api/sites/versions" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({versions: []}, 200, cors);
      const list = await env.SUBMISSIONS.list({prefix: "publish:" + siteId + ":"});
      const versions = [];
      for (const k of (list.keys || [])) {
        const v = await env.SUBMISSIONS.get(k.name);
        if (v) { try { const r = JSON.parse(v); versions.push({id: k.name, createdAt: r.createdAt}); } catch {} }
      }
      versions.sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
      return json({versions}, 200, cors);
    }

    if (url.pathname === "/api/sites/rollback" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80);
      const version = String(body.version || "").slice(0, 120);
      if (!siteId || !version) return json({error: "siteId and version are required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (siteIdFromVersion(version) !== siteId) return json({error: "version does not belong to this site"}, 403, cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const v = await env.SUBMISSIONS.get(version);
      if (!v) return json({error: "version not found"}, 404, cors);
      let rec = null; try { rec = JSON.parse(v); } catch {}
      const versionKey = rec && rec.versionKey;
      if (versionKey) {
        const oldHtml = await env.SUBMISSIONS.get(versionKey);
        if (oldHtml) { await env.SUBMISSIONS.put("html:" + siteId, oldHtml); await purgeSiteCache(env, siteId); }
      }
      return json({ok: true, message: "Rolled back. The previous version is now live."}, 200, cors);
    }

    if (url.pathname === "/api/ai/image" && request.method === "POST") {
      const imageRl = await rateLimit(env, "ai:" + verifiedUid, 120, 60);
      if (!imageRl.ok) {
        await audit(env, verifiedUid, "ai.rate.limited", {endpoint: "image"});
        return json({error: "Too many AI requests. Try again in a minute."}, 429, cors);
      }
      let body = {}; try { body = await request.json(); } catch {}
      const u = userAiProvider(body);
      let stored = null;
      if (env && env.SUBMISSIONS) { try { const raw = await env.SUBMISSIONS.get("ai:provider:" + verifiedUid); stored = raw ? JSON.parse(raw) : null; } catch {} }
      const aiKey = u.apiKey || (stored && stored.apiKey) || (env && env.AI_API_KEY);
      const hasCfAi = !!(env && env.AI && typeof env.AI.run === "function");
      if (!aiKey && !hasCfAi) return json({error: "AI not configured"}, 503, cors);
      if (!env || !env.IMAGES) return json({error: "Image storage not configured"}, 503, cors);
      const prompt = String(body.prompt || "").slice(0, 500);
      if (!prompt) return json({error: "prompt is required"}, 400, cors);
      const siteId = String(body.siteId || "site").slice(0, 60).replace(/[^a-z0-9_-]/gi, "") || "site";
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      const model = u.imageModel || u.model || (stored && (stored.imageModel || stored.model)) || (env && env.AI_IMAGE_MODEL) || "gemini-2.5-flash-image";
      let bytes = null, contentType = "image/png";

      const imageQuota = await checkAiQuota(env, verifiedUid);
      if (!imageQuota.ok) return quotaResponse(imageQuota, cors);
      await recordAiUsage(env, verifiedUid);

      // Primary: Cloudflare Workers AI (works without external billing).
      if (!bytes && hasCfAi) {
        const cfModel = (env && env.CF_IMAGE_MODEL) || "@cf/black-forest-labs/flux-1-schnell";
        try {
          const out = await env.AI.run(cfModel, { prompt });
          const imgB64 = out && ((out.result && out.result.image) || out.image);
          if (imgB64) {
            const bin = atob(imgB64);
            const arr = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
            bytes = arr;
            contentType = imgB64.startsWith("/9j/") ? "image/jpeg" : "image/png";
          }
        } catch {}
      }

      // Fallback: Gemini / Imagen via API key.
      if (!bytes && aiKey) {
        // Imagen models use :predict; Gemini image models use :generateContent.
        if (/^imagen/i.test(model)) {
          try {
            const res = await fetch("https://generativelanguage.googleapis.com/v1beta/models/" + encodeURIComponent(model) + ":predict?key=" + encodeURIComponent(aiKey), {
              method: "POST",
              headers: {"Content-Type": "application/json"},
              body: JSON.stringify({instances: [{prompt}], parameters: {sampleCount: 1}})
            });
            const data = await res.json().catch(() => ({}));
            const pred = data && Array.isArray(data.predictions) ? data.predictions[0] : null;
            if (pred && pred.bytesBase64Encoded) {
              const bin = atob(pred.bytesBase64Encoded);
              const arr = new Uint8Array(bin.length);
              for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
              bytes = arr;
              contentType = pred.mimeType || "image/png";
            }
          } catch {}
        }
        // Gemini native generateContent with image modality.
        if (!bytes) {
          try {
            const m = /^imagen/i.test(model) ? "gemini-2.5-flash-image" : model;
            const res = await fetch("https://generativelanguage.googleapis.com/v1beta/models/" + encodeURIComponent(m) + ":generateContent?key=" + encodeURIComponent(aiKey), {
              method: "POST",
              headers: {"Content-Type": "application/json"},
              body: JSON.stringify({contents: [{parts: [{text: prompt}]}], generationConfig: {responseModalities: ["IMAGE", "TEXT"]}})
            });
            const data = await res.json().catch(() => ({}));
            const cand = data && data.candidates && data.candidates[0];
            const part = cand && cand.content && cand.content.parts && cand.content.parts.find((p) => p.inlineData);
            if (part && part.inlineData && part.inlineData.data) {
              const bin = atob(part.inlineData.data);
              const arr = new Uint8Array(bin.length);
              for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
              bytes = arr;
              contentType = part.inlineData.mimeType || "image/png";
            }
          } catch {}
        }
        // OpenAI-compatible image generation.
        if (!bytes) {
          try {
            const base = u.baseUrl || (stored && stored.baseUrl) || (env && env.AI_BASE_URL) || "";
            let imgUrl = base;
            if (imgUrl.includes("/chat/completions")) imgUrl = imgUrl.replace("/chat/completions", "/images/generations");
            else if (!/\/images\/generations$/.test(imgUrl)) {
              try { imgUrl = new URL(base).origin + "/v1/images/generations"; } catch {}
            }
            if (imgUrl) {
              const res = await fetch(imgUrl, {
                method: "POST",
                headers: {"Authorization": "Bearer " + aiKey, "Content-Type": "application/json"},
                body: JSON.stringify({model: model, prompt: prompt, n: 1, size: "1024x1024", response_format: "b64_json"})
              });
              const data = await res.json().catch(() => ({}));
              const b64 = data && Array.isArray(data.data) && data.data[0] ? data.data[0].b64_json : null;
              if (b64) {
                const bin = atob(b64);
                const arr = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
                bytes = arr;
                contentType = "image/png";
              }
            }
          } catch {}
        }
      }

      if (!bytes) return json({error: "Image generation failed. Check AI_IMAGE_MODEL and provider support."}, 502, cors);
      const key = "img/" + siteId + "/" + Date.now() + "-" + Math.random().toString(36).slice(2, 8);
      try { await env.IMAGES.put(key, bytes, {httpMetadata: {contentType}}); } catch (e) { return json({error: "Storage failed"}, 500, cors); }
      return json({ok: true, key, url: "/api/images/" + key}, 200, cors);
    }

    if (url.pathname === "/api/ai/alttext" && request.method === "POST") {
      const alttextRl = await rateLimit(env, "ai:" + verifiedUid, 120, 60);
      if (!alttextRl.ok) {
        await audit(env, verifiedUid, "ai.rate.limited", {endpoint: "alttext"});
        return json({error: "Too many AI requests. Try again in a minute."}, 429, cors);
      }
      let body = {}; try { body = await request.json(); } catch {}
      const u = userAiProvider(body);
      let stored = null;
      if (env && env.SUBMISSIONS) { try { const raw = await env.SUBMISSIONS.get("ai:provider:" + verifiedUid); stored = raw ? JSON.parse(raw) : null; } catch {} }
      const aiKey = u.apiKey || (stored && stored.apiKey) || (env && env.AI_API_KEY);
      if (!aiKey) return json({error: "AI not configured"}, 503, cors);
      const data = String(body.data || body.image || "");
      if (!data) return json({error: "image data is required"}, 400, cors);
      let b64 = data, mime = "image/png";
      if (data.startsWith("data:")) {
        const m = data.match(/^data:([^;]+);base64,(.+)$/);
        if (!m) return json({error: "Invalid data URL"}, 400, cors);
        mime = m[1]; b64 = m[2];
      }
      const model = u.model || (stored && stored.model) || (env && env.AI_MODEL) || "gemini-2.0-flash";
      const alttextQuota = await checkAiQuota(env, verifiedUid);
      if (!alttextQuota.ok) return quotaResponse(alttextQuota, cors);
      await recordAiUsage(env, verifiedUid);
      try {
        const res = await fetch("https://generativelanguage.googleapis.com/v1beta/models/" + encodeURIComponent(model) + ":generateContent?key=" + encodeURIComponent(aiKey), {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({
            contents: [{parts: [{text: "Write a concise, descriptive alt text for this image. Return only the alt text, no quotes."}, {inlineData: {mimeType: mime, data: b64}}]}]
          })
        });
        const j = await res.json().catch(() => ({}));
        const text = j && j.candidates && j.candidates[0] && j.candidates[0].content && j.candidates[0].content.parts && j.candidates[0].content.parts.map((p)=>p.text||"").join("").trim();
        if (text) return json({ok: true, text}, 200, cors);
        return json({error: "No alt text returned"}, 502, cors);
      } catch (e) {
        return json({error: "Alt text failed: " + (e && e.message)}, 502, cors);
      }
    }

    function isBlockedHost(host) {
      host = String(host || "").toLowerCase().trim();
      if (!host) return true;
      // Block localhost and common internal names.
      if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) return true;
      // Strip brackets for IPv6.
      const h = host.replace(/^\[|\]$/g, "");
      // IPv4 checks.
      const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
      if (m) {
        const [a,b,c,d] = m.slice(1).map(Number);
        if (a === 127) return true;            // loopback
        if (a === 10) return true;             // private
        if (a === 192 && b === 168) return true; // private
        if (a === 172 && b >= 16 && b <= 31) return true; // private
        if (a === 169 && b === 254) return true; // link-local / metadata
        if (a === 0) return true;
        if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
        if (a >= 224) return true; // multicast/reserved
      }
      // IPv6 loopback / link-local / unique-local.
      if (h === "::1" || h === "::" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;
      // Block cloud metadata hostnames.
      if (host === "metadata.google.internal" || host === "metadata" || host.endsWith(".metadata")) return true;
      return false;
    }

    if (url.pathname === "/api/import/url" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const target = String(body.url || "").trim();
      if (!/^https?:\/\//i.test(target)) return json({error: "A valid http(s) URL is required"}, 400, cors);
      let parsed;
      try { parsed = new URL(target); } catch { return json({error: "Invalid URL"}, 400, cors); }
      if (isBlockedHost(parsed.hostname)) return json({error: "Blocked host"}, 400, cors);

      const MAX_BYTES = 500 * 1024;
      const MAX_REDIRECTS = 3;
      let currentUrl = target;
      let redirects = 0;
      let response;
      try {
        while (true) {
          response = await fetch(currentUrl, { headers: {"User-Agent": "Webster-Importer/1.0"}, redirect: "manual" });
          if (response.status >= 300 && response.status < 400) {
            const loc = response.headers.get("Location");
            if (!loc) break;
            if (redirects >= MAX_REDIRECTS) return json({error: "Too many redirects"}, 400, cors);
            let next;
            try { next = new URL(loc, currentUrl); } catch { return json({error: "Bad redirect"}, 400, cors); }
            if (!/^https?:$/i.test(next.protocol)) return json({error: "Bad redirect protocol"}, 400, cors);
            if (isBlockedHost(next.hostname)) return json({error: "Blocked redirect host"}, 400, cors);
            currentUrl = next.toString();
            redirects++;
            continue;
          }
          break;
        }
      } catch (e) {
        return json({error: "Fetch failed: " + (e && e.message)}, 502, cors);
      }
      // Read with size limit.
      const reader = response.body ? response.body.getReader() : null;
      let received = 0;
      const chunks = [];
      if (reader) {
        while (true) {
          const {done, value} = await reader.read();
          if (done) break;
          received += value.byteLength;
          if (received > MAX_BYTES) { try { await reader.cancel(); } catch {} break; }
          chunks.push(value);
        }
      }
      const buf = new Uint8Array(received > MAX_BYTES ? MAX_BYTES : received);
      let off = 0;
      for (const c of chunks) {
        const n = Math.min(c.byteLength, buf.byteLength - off);
        buf.set(c.subarray(0, n), off);
        off += n;
        if (off >= buf.byteLength) break;
      }
      const html = new TextDecoder().decode(buf);
      if (!html) return json({error: "Empty response"}, 502, cors);
      return json({ok: true, html: html.slice(0, 200000), status: response.status}, 200, cors);
    }

    if (url.pathname === "/api/ai/edit" && request.method === "POST") {
      const editRl = await rateLimit(env, "ai:" + verifiedUid, 120, 60);
      if (!editRl.ok) {
        await audit(env, verifiedUid, "ai.rate.limited", {endpoint: "edit"});
        return json({error: "Too many AI requests. Try again in a minute."}, 429, cors);
      }
      let body = {}; try { body = await request.json(); } catch {}
      const u = userAiProvider(body);
      let stored = null;
      if (env && env.SUBMISSIONS) { try { const raw = await env.SUBMISSIONS.get("ai:provider:" + verifiedUid); stored = raw ? JSON.parse(raw) : null; } catch {} }
      const aiKey = u.apiKey || (stored && stored.apiKey) || (env && env.AI_API_KEY);
      const baseUrl = u.baseUrl || (stored && stored.baseUrl) || (env && env.AI_BASE_URL) || "";
      const model = u.model || (stored && stored.model) || (env && env.AI_MODEL) || "";
      if (!aiKey || !baseUrl || !model) return json({error: "AI not configured"}, 503, cors);
      const instruction = String(body.instruction || "").slice(0, 1000);
      const html = typeof body.html === "string" ? body.html.slice(0, 60000) : "";
      if (!instruction) return json({error: "instruction is required"}, 400, cors);
      const system = "You are a web editor. Given an HTML document and an instruction, return ONLY the complete modified HTML document. No markdown, no explanation, no code fences.";
      const user = "Instruction: " + instruction + "\n\nHTML:\n" + html;
      const editQuota = await checkAiQuota(env, verifiedUid);
      if (!editQuota.ok) return quotaResponse(editQuota, cors);
      await recordAiUsage(env, verifiedUid);
      try {
        const res = await fetch(baseUrl, {
          method: "POST",
          headers: {"Authorization": "Bearer " + aiKey, "Content-Type": "application/json"},
          body: JSON.stringify({model: model, messages: [{role:"system",content:system},{role:"user",content:user}], max_tokens: 4000, temperature: 0.4})
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) return json({error: data?.error?.message || "AI edit failed."}, 502, cors);
        const choice = data.choices && data.choices[0] && data.choices[0].message ? data.choices[0].message.content : "";
        const text = String(choice || "").trim();
        if (!text) return json({error: "Empty reply."}, 502, cors);
        return json({ok: true, html: text}, 200, cors);
      } catch (e) {
        return json({error: "AI edit failed."}, 502, cors);
      }
    }


    if (url.pathname === "/api/forms/list" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      const folder = (url.searchParams.get("folder") || "inbox").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({submissions: []}, 200, cors);
      const list = await env.SUBMISSIONS.list({prefix: "subm:" + siteId + ":"});
      const out = [];
      for (const k of (list.keys || []).slice(0, 200)) {
        const v = await env.SUBMISSIONS.get(k.name);
        if (!v) continue;
        try {
          const rec = JSON.parse(v);
          const isSpam = !!rec.spam;
          if (folder === "spam" && !isSpam) continue;
          if (folder !== "spam" && folder !== "all" && isSpam) continue;
          out.push({ ...rec, key: k.name, spam: isSpam, delivery: rec.delivery || "none" });
        } catch {}
      }
      out.sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
      return json({submissions: out, folder}, 200, cors);
    }

    if (url.pathname === "/api/redirects" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({redirects: []}, 200, cors);
      const raw = await env.SUBMISSIONS.get("redirects:" + siteId);
      let redirects = []; try { redirects = raw ? JSON.parse(raw) : []; } catch {}
      return json({redirects}, 200, cors);
    }

    if (url.pathname === "/api/redirects" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80);
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      let list = []; try { const raw = await env.SUBMISSIONS.get("redirects:" + siteId); list = raw ? JSON.parse(raw) : []; } catch {}
      let from = String(body.from || "").trim().slice(0, 200);
      const to = String(body.to || "").trim().slice(0, 500);
      const code = body.code === 302 ? 302 : 301;
      if (from && !from.startsWith("/")) from = "/" + from;
      if (!from || !to) return json({error: "from and to are required"}, 400, cors);
      if (!(to.startsWith("/") || /^https?:\/\//i.test(to))) return json({error: "to must be a path or an http(s) URL"}, 400, cors);
      list = list.filter((r) => r.from !== from);
      list.push({ from, to, code });
      await env.SUBMISSIONS.put("redirects:" + siteId, JSON.stringify(list));
      await purgeSiteCache(env, siteId);
      return json({ok: true, redirects: list}, 200, cors);
    }

    if (url.pathname === "/api/redirects" && request.method === "DELETE") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80);
      let from = String(body.from || "").trim().slice(0, 200);
      if (from && !from.startsWith("/")) from = "/" + from;
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      let list = []; try { const raw = await env.SUBMISSIONS.get("redirects:" + siteId); list = raw ? JSON.parse(raw) : []; } catch {}
      list = list.filter((r) => r.from !== from);
      await env.SUBMISSIONS.put("redirects:" + siteId, JSON.stringify(list));
      await purgeSiteCache(env, siteId);
      return json({ok: true, redirects: list}, 200, cors);
    }

    if (url.pathname === "/api/health") {
      return json({ok: true, service: "spark-webster-cloudflare-api", ai: !!(env.AI_API_KEY) && !!env.AI_BASE_URL && !!env.AI_MODEL}, 200, cors);
    }

    if (url.pathname === "/api/ai/chat" && request.method === "POST") {
      const now = Date.now();
      let bucket = rateBuckets.get(verifiedUid);
      if (!bucket || now - bucket.start > RATE_LIMIT_WINDOW_MS) { bucket = {start: now, count: 0}; rateBuckets.set(verifiedUid, bucket); }
      bucket.count++;
      if (bucket.count > RATE_LIMIT_MAX) {
        await audit(env, verifiedUid, "ai.rate.limited", {endpoint: "chat"});
        return json({error: "Rate limit exceeded. Try again in a minute."}, 429, cors);
      }
      const chatRl = await rateLimit(env, "ai:" + verifiedUid, 120, 60);
      if (!chatRl.ok) {
        await audit(env, verifiedUid, "ai.rate.limited", {endpoint: "chat"});
        return json({error: "Too many AI requests. Try again in a minute."}, 429, cors);
      }
      let body;
      try { body = await request.json(); } catch { return json({error: "Invalid JSON body"}, 400, cors); }
      const u = userAiProvider(body);
      let stored = null;
      if (env && env.SUBMISSIONS) { try { const raw = await env.SUBMISSIONS.get("ai:provider:" + verifiedUid); stored = raw ? JSON.parse(raw) : null; } catch {} }
      const key = u.apiKey || (stored && stored.apiKey) || (env.AI_API_KEY || "");
      const endpoint = u.baseUrl || (stored && stored.baseUrl) || (env.AI_BASE_URL || "");
      const model = u.model || (stored && stored.model) || (env.AI_MODEL || "");
      if (!key || !endpoint || !model) {
        return json({error: "AI is not set up on the Worker. Add AI_API_KEY, AI_BASE_URL and AI_MODEL as Worker variables."}, 503, cors);
      }
      const allowed = new Set(["system", "user", "assistant"]);
      const messages = (Array.isArray(body.messages) ? body.messages : [])
        .filter((m) => m && allowed.has(m.role) && typeof m.content === "string" && m.content.trim())
        .slice(-30)
        .map((m) => ({role: m.role, content: m.content}));
      if (!messages.length) return json({error: "messages are required"}, 400, cors);

      const wantStream = body.stream === true;
      const payload = {model, messages, stream: wantStream};
      if (typeof body.temperature === "number") payload.temperature = Math.min(1.2, Math.max(0, body.temperature));
      if (Number.isInteger(body.max_tokens) && body.max_tokens > 0) payload.max_tokens = Math.min(4000, body.max_tokens);

      const chatQuota = await checkAiQuota(env, verifiedUid);
      if (!chatQuota.ok) return quotaResponse(chatQuota, cors);
      await recordAiUsage(env, verifiedUid);

      let upstream;
      try {
        upstream = await fetch(endpoint, {
          method: "POST",
          headers: {"Authorization": "Bearer " + key, "Content-Type": "application/json"},
          body: JSON.stringify(payload)
        });
      } catch {
        return json({error: "Could not reach the AI service. Check AI_BASE_URL on the Worker."}, 502, cors);
      }
      if (wantStream) {
        if (!upstream.ok) {
          const raw = await upstream.text();
          let data = null; try { data = JSON.parse(raw); } catch { data = null; }
          const detail = data && (data.error?.message || data.message || (typeof data.error === "string" ? data.error : ""));
          const msg = typeof detail === "string" && detail ? detail : ("The AI service returned status " + upstream.status + ".");
          const status = upstream.status >= 400 && upstream.status < 500 ? upstream.status : 502;
          return json({error: msg}, status, cors);
        }
        const ct = (upstream.headers.get("Content-Type") || "").toLowerCase();
        // Graceful fallback: if the provider did not stream (no SSE), read the full reply.
        if (!ct.includes("text/event-stream")) {
          const raw = await upstream.text();
          let data = null; try { data = JSON.parse(raw); } catch { data = null; }
          const choice = data && data.choices && data.choices[0] && data.choices[0].message ? data.choices[0].message.content : (data ? (data.output_text ?? "") : "");
          const text = Array.isArray(choice)
            ? choice.map((p) => (typeof p === "string" ? p : (p && p.text) || "")).join("")
            : String(choice || "");
          if (!text.trim()) return json({error: "The AI service returned an empty reply."}, 502, cors);
          return json({text, model: (data && data.model) || model}, 200, cors);
        }
        return new Response(upstream.body, {status: 200, headers: {...cors, "Content-Type": "text/event-stream", "Cache-Control": "no-cache", "Connection": "keep-alive"}});
      }

      const raw = await upstream.text();
      let data = null;
      try { data = JSON.parse(raw); } catch { data = null; }
      if (!upstream.ok || !data) {
        const detail = data && (data.error?.message || data.message || (typeof data.error === "string" ? data.error : ""));
        const msg = typeof detail === "string" && detail ? detail : ("The AI service returned status " + upstream.status + ".");
        const status = upstream.status >= 400 && upstream.status < 500 ? upstream.status : 502;
        return json({error: msg}, status, cors);
      }
      const choice = data.choices && data.choices[0] && data.choices[0].message ? data.choices[0].message.content : (data.output_text ?? "");
      const text = Array.isArray(choice)
        ? choice.map((p) => (typeof p === "string" ? p : (p && p.text) || "")).join("")
        : String(choice || "");
      if (!text.trim()) return json({error: "The AI service returned an empty reply."}, 502, cors);
      return json({text, model: data.model || model}, 200, cors);
    }

    if (url.pathname === "/api/domains/search" && request.method === "GET") {
      const query = url.searchParams.get("query")?.trim();
      if (!query) return json({error: "query is required"}, 400, cors);
      const token = (env && (env.CF_API_TOKEN || env.CLOUDFLARE_API_TOKEN)) || "";
      if (!token) {
        return json({query, results: [], message: "Domain registrar not configured. Add CF_API_TOKEN and CF_ACCOUNT_ID as Worker secrets."}, 200, cors);
      }
      const accountId = (env && (env.CF_ACCOUNT_ID || env.CLOUDFLARE_ACCOUNT_ID)) || "";
      if (!accountId) return json({query, results: [], message: "CF_ACCOUNT_ID is required for registrar lookups."}, 200, cors);
      try {
        const res = await fetch("https://api.cloudflare.com/client/v4/accounts/" + encodeURIComponent(accountId) + "/registrar/domains/" + encodeURIComponent(query) + "/availability", {headers: {"Authorization": "Bearer " + token}});
        const data = await res.json().catch(() => ({}));
        const available = !!(data && data.result && data.result.available);
        return json({query, results: [{domain: query, available, price: data?.result?.price}], message: data?.errors?.[0]?.message || ""}, 200, cors);
      } catch {
        return json({query, results: [], message: "Registrar lookup failed. Check CF_API_TOKEN permissions."}, 200, cors);
      }
    }

    // Point a custom domain at the Worker route that serves published sites.
    if (url.pathname === "/api/domains/connect" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const domain = String(body.domain || "").trim().toLowerCase().slice(0, 200);
      if (!domain || !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(domain) || !domain.includes(".")) return json({error: "A valid domain is required"}, 400, cors);
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      if (siteId) {
        if (await domainOwnedByOther(env, domain, siteId, verifiedUid)) return json({error: "This domain is used by another user's site."}, 403, cors);
        if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
        if (env && env.SUBMISSIONS) { try { await env.SUBMISSIONS.put("domain:" + domain, siteId); await purgeSiteCache(env, siteId); } catch {} }
      }
      const token = (env && (env.CF_API_TOKEN || env.CLOUDFLARE_API_TOKEN)) || "";
      const zoneId = (env && (env.CF_ZONE_ID || env.CLOUDFLARE_ZONE_ID)) || "";
      const target = (env && env.WORKER_TARGET) || "spark-webster.sparkx.workers.dev";
      if (!token || !zoneId) {
        return json({ok: false, domain, status: "not_configured", message: "Domain mapping saved, but DNS was not changed. Add CF_API_TOKEN and CF_ZONE_ID to the Worker to create the DNS record and Worker route."}, 503, cors);
      }
      const headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"};
      let dnsOk = false, dnsError = "";
      try {
        const r = await fetch("https://api.cloudflare.com/client/v4/zones/" + encodeURIComponent(zoneId) + "/dns_records", {method: "POST", headers, body: JSON.stringify({type: "CNAME", name: domain, content: target, proxied: true, ttl: 1})});
        const j = await r.json().catch(() => ({}));
        dnsOk = !!(r.ok && j && j.success !== false);
        if (!dnsOk) dnsError = (j && j.errors && j.errors[0] && j.errors[0].message) || ("DNS request failed with status " + r.status);
      } catch (e) { dnsError = String((e && e.message) || e); }
      if (!dnsOk) {
        await logError(env, "domains/connect:dns", new Error(dnsError || "DNS failed"), {domain});
        return json({ok: false, domain, status: "dns_failed", message: "Could not point " + domain + " at the Worker: " + (dnsError || "Cloudflare refused the DNS record.")}, 502, cors);
      }
      let routeOk = false, routeError = "";
      try {
        const r = await fetch("https://api.cloudflare.com/client/v4/zones/" + encodeURIComponent(zoneId) + "/workers/routes", {method: "POST", headers, body: JSON.stringify({pattern: domain + "/*", script: (env && env.WORKER_NAME) || "spark-webster"})});
        const j = await r.json().catch(() => ({}));
        routeOk = !!(r.ok && j && j.success !== false);
        if (!routeOk) routeError = (j && j.errors && j.errors[0] && j.errors[0].message) || ("Route request failed with status " + r.status);
      } catch (e) { routeError = String((e && e.message) || e); }
      try { if (env && env.SUBMISSIONS) await env.SUBMISSIONS.put("domainstatus:" + domain, JSON.stringify({domain, siteId, dns: true, route: routeOk, at: nowIso()})); } catch {}
      if (!routeOk) {
        await logError(env, "domains/connect:route", new Error(routeError || "Route failed"), {domain});
        return json({ok: false, domain, status: "route_failed", dns: true, message: "DNS points " + domain + " at the Worker, but the Worker route was not added: " + (routeError || "Cloudflare refused the route.")}, 502, cors);
      }
      return json({ok: true, domain, status: "connected", message: domain + " now points at the Worker and serves your published site."}, 200, cors);
    }

    if (url.pathname === "/api/sites/schedule" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({schedule: null}, 200, cors);
      const raw = await env.SUBMISSIONS.get("schedule:" + siteId);
      let schedule = null; try { schedule = raw ? JSON.parse(raw) : null; } catch {}
      return json({schedule}, 200, cors);
    }

    if (url.pathname === "/api/sites/schedule" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80);
      const domain = String(body.domain || "").slice(0, 200);
      const publishAt = body.publishAt;
      const when = typeof publishAt === "number" ? publishAt : Date.parse(String(publishAt || ""));
      if (!siteId || !domain) return json({error: "siteId and domain are required"}, 400, cors);
      if (!when || isNaN(when)) return json({error: "publishAt must be a valid time"}, 400, cors);
      // Check the domain before claiming the site, so a refused call leaves no trace.
      if (await domainOwnedByOther(env, domain, siteId, verifiedUid)) return json({error: "This domain is used by another user's site."}, 403, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const html = typeof body.html === "string" ? body.html : "";
      const record = {siteId, domain, publishAt: new Date(when).toISOString(), createdAt: new Date().toISOString()};
      // Drop the old schedule HTML first, so a new schedule never reuses it.
      await env.SUBMISSIONS.delete("schedulehtml:" + siteId);
      if (html) await env.SUBMISSIONS.put("schedulehtml:" + siteId, html);
      await env.SUBMISSIONS.put("schedule:" + siteId, JSON.stringify(record));
      return json({ok: true, schedule: record}, 200, cors);
    }

    if (url.pathname === "/api/sites/schedule" && request.method === "DELETE") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80);
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      await env.SUBMISSIONS.delete("schedule:" + siteId);
      await env.SUBMISSIONS.delete("schedulehtml:" + siteId);
      return json({ok: true}, 200, cors);
    }

    // ---- Site registry, stable ids, drafts ----
    if (url.pathname === "/api/sites/list" && request.method === "GET") {
      const out = [];
      if (env && env.SUBMISSIONS) {
        try {
          const owned = await env.SUBMISSIONS.list({prefix: "owner:site:"});
          for (const k of (owned.keys || [])) {
            const owner = await env.SUBMISSIONS.get(k.name);
            const siteId = k.name.slice("owner:site:".length);
            if (owner !== verifiedUid) continue;
            let name = siteId, updatedAt = "";
            try { const raw = await env.SUBMISSIONS.get("site:" + siteId); if (raw) { const s = JSON.parse(raw); name = s.name || siteId; updatedAt = s.updatedAt || s.createdAt || ""; } } catch {}
            out.push({siteId, name, role: "owner", updatedAt});
          }
        } catch {}
      }
      return json({sites: out}, 200, cors);
    }

    if (url.pathname === "/api/sites/rename" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      const name = String(body.name || "").slice(0, 120).trim();
      if (!siteId || !name) return json({error: "siteId and name are required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      let site = {siteId, name, createdAt: nowIso()};
      try { const raw = await env.SUBMISSIONS.get("site:" + siteId); if (raw) site = JSON.parse(raw); } catch {}
      site = {...site, siteId, name, updatedAt: nowIso()};
      await env.SUBMISSIONS.put("site:" + siteId, JSON.stringify(site));
      return json({ok: true, site}, 200, cors);
    }

    if (url.pathname === "/api/sites/draft" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({draft: null}, 200, cors);
      const raw = await env.SUBMISSIONS.get("draft:" + siteId);
      let draft = null; try { draft = raw ? JSON.parse(raw) : null; } catch {}
      return json({draft}, 200, cors);
    }

    if (url.pathname === "/api/sites/draft" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      const state = typeof body.state === "string" ? body.state : JSON.stringify(body.state || "");
      if (!state || state.length > 500000) return json({error: "state is required and must be smaller than 500 KB"}, 400, cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const savedAt = nowIso();
      await env.SUBMISSIONS.put("draft:" + siteId, JSON.stringify({siteId, state, savedAt}));
      return json({ok: true, savedAt}, 200, cors);
    }

    if (url.pathname === "/api/sites/draft" && request.method === "DELETE") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (env && env.SUBMISSIONS) await env.SUBMISSIONS.delete("draft:" + siteId);
      return json({ok: true}, 200, cors);
    }

    // ---- Multi-page sites ----
    function cleanPagePath(p) {
      let path = String(p || "").trim().slice(0, 200);
      if (!path) return "";
      if (!path.startsWith("/")) path = "/" + path;
      if (path === "/" || path.includes("..") || path.includes("?") || path.includes("#") || /\s/.test(path)) return "";
      return path;
    }

    if (url.pathname === "/api/pages" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      const pages = [];
      if (env && env.SUBMISSIONS) {
        const list = await env.SUBMISSIONS.list({prefix: "page:" + siteId + ":"});
        for (const k of (list.keys || [])) {
          const raw = await env.SUBMISSIONS.get(k.name);
          if (!raw) continue;
          try { const p = JSON.parse(raw); pages.push({path: p.path, title: p.title || "", updatedAt: p.updatedAt || ""}); } catch {}
        }
      }
      pages.sort((a, b) => String(a.path).localeCompare(String(b.path)));
      return json({pages}, 200, cors);
    }

    if (url.pathname === "/api/page" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      const path = cleanPagePath(url.searchParams.get("path"));
      if (!siteId || !path) return json({error: "siteId and path are required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({page: null}, 200, cors);
      const raw = await env.SUBMISSIONS.get("page:" + siteId + ":" + path);
      let page = null; try { page = raw ? JSON.parse(raw) : null; } catch {}
      return json({page}, 200, cors);
    }

    if (url.pathname === "/api/pages" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      const path = cleanPagePath(body.path);
      const title = String(body.title || "").slice(0, 120).trim();
      const html = typeof body.html === "string" ? body.html : "";
      if (!siteId || !path) return json({error: "siteId and a valid path are required"}, 400, cors);
      if (!html) return json({error: "html is required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const page = {path, title: title || path, html, updatedAt: nowIso()};
      await env.SUBMISSIONS.put("page:" + siteId + ":" + path, JSON.stringify(page));
      await purgeSiteCache(env, siteId);
      return json({ok: true, page: {path: page.path, title: page.title, updatedAt: page.updatedAt}}, 200, cors);
    }

    if (url.pathname === "/api/pages" && request.method === "DELETE") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      const path = cleanPagePath(body.path);
      if (!siteId || !path) return json({error: "siteId and a valid path are required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (env && env.SUBMISSIONS) { await env.SUBMISSIONS.delete("page:" + siteId + ":" + path); await purgeSiteCache(env, siteId); }
      return json({ok: true}, 200, cors);
    }

    // ---- Real A/B tests ----
    if (url.pathname === "/api/sites/ab" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      let ab = null;
      if (env && env.SUBMISSIONS) { try { const raw = await env.SUBMISSIONS.get("ab:" + siteId); ab = raw ? JSON.parse(raw) : null; } catch {} }
      const names = ab && ab.variants ? Object.keys(ab.variants) : [];
      return json({running: !!(ab && names.length), variants: names, results: await abResults(env, siteId, names)}, 200, cors);
    }

    if (url.pathname === "/api/sites/ab" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      const variants = body.variants && typeof body.variants === "object" ? body.variants : null;
      const names = variants ? Object.keys(variants) : [];
      if (!variants || names.length < 2 || names.length > 4) return json({error: "variants must hold 2 to 4 HTML versions"}, 400, cors);
      for (const n of names) {
        if (!/^[A-Za-z0-9_-]{1,20}$/.test(n)) return json({error: "variant names must be short letters or numbers"}, 400, cors);
        if (typeof variants[n] !== "string" || !variants[n]) return json({error: "variant " + n + " needs HTML"}, 400, cors);
      }
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      await env.SUBMISSIONS.put("ab:" + siteId, JSON.stringify({siteId, variants, createdAt: nowIso()}));
      await purgeSiteCache(env, siteId);
      return json({ok: true, variants: names}, 200, cors);
    }

    if (url.pathname === "/api/sites/ab" && request.method === "DELETE") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (env && env.SUBMISSIONS) { await env.SUBMISSIONS.delete("ab:" + siteId); await purgeSiteCache(env, siteId); }
      return json({ok: true}, 200, cors);
    }

    // ---- Team invites with roles ----
    if (url.pathname === "/api/team" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      const members = (await readTeam(env, siteId)).map((m) => ({email: m.email, role: m.role, status: m.status, uid: m.uid || "", joinedAt: m.joinedAt || "", invitedAt: m.invitedAt || ""}));
      return json({members}, 200, cors);
    }

    if (url.pathname === "/api/team/invite" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      const email = String(body.email || "").trim().toLowerCase().slice(0, 200);
      const role = body.role === "viewer" ? "viewer" : "editor";
      if (!siteId || !email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({error: "siteId and a valid email are required"}, 400, cors);
      if (!(await checkSiteOwner(env, siteId, verifiedUid))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const current = await readTeam(env, siteId);
      if (current.some((m) => m && m.status === "active" && String(m.email || "").toLowerCase() === email)) {
        return json({error: email + " is already on this team."}, 409, cors);
      }
      const token = randToken(24);
      const invite = {token, siteId, email, role, invitedBy: verifiedUid, createdAt: nowIso(), expiresAt: new Date(Date.now() + 7 * 86400000).toISOString()};
      await env.SUBMISSIONS.put("invite:" + token, JSON.stringify(invite), {expirationTtl: 604800});
      const list = (await readTeam(env, siteId)).filter((m) => String(m.email || "").toLowerCase() !== email || m.status === "active");
      list.push({email, role, status: "pending", invitedAt: nowIso(), invitedBy: verifiedUid});
      await writeTeam(env, siteId, list);
      const base = ((env && env.ALLOWED_ORIGIN) || "https://spark-webster.pages.dev").replace(/\/+$/, "");
      const inviteUrl = base + "/?invite=" + token;
      let emailSent = false;
      const resendKey = (env && env.RESEND_API_KEY) || "";
      if (resendKey) {
        try {
          const from = (env && env.RESEND_FROM) || "Webster <onboarding@resend.dev>";
          const r = await fetch("https://api.resend.com/emails", {
            method: "POST",
            headers: {"Authorization": "Bearer " + resendKey, "Content-Type": "application/json"},
            body: JSON.stringify({from, to: [email], subject: "You are invited to edit " + siteId + " on Webster", text: "Accept the invite: " + inviteUrl + "\nThe invite expires in 7 days."})
          });
          emailSent = !!(r && r.ok);
        } catch {}
      }
      return json({ok: true, email, role, inviteUrl, emailSent, message: emailSent ? "Invite email sent to " + email + "." : "Invite created. Email is not set up, so share this link: " + inviteUrl}, 200, cors);
    }

    if (url.pathname === "/api/team/accept" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const token = String(body.token || "").slice(0, 80).trim();
      if (!token) return json({error: "token is required"}, 400, cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const raw = await env.SUBMISSIONS.get("invite:" + token);
      let invite = null; try { invite = raw ? JSON.parse(raw) : null; } catch {}
      if (!invite || !invite.siteId) return json({error: "Invite not found or expired."}, 404, cors);
      if (invite.expiresAt && Date.parse(invite.expiresAt) < Date.now()) { await env.SUBMISSIONS.delete("invite:" + token); return json({error: "Invite expired."}, 410, cors); }
      if (!verifiedEmail || String(invite.email || "").toLowerCase() !== verifiedEmail) return json({error: "This invite is for another email address."}, 403, cors);
      const next = (await readTeam(env, invite.siteId)).filter((m) => String(m.email || "").toLowerCase() !== String(invite.email || "").toLowerCase());
      next.push({email: invite.email, role: invite.role, uid: verifiedUid, status: "active", joinedAt: nowIso()});
      await writeTeam(env, invite.siteId, next);
      await env.SUBMISSIONS.delete("invite:" + token);
      return json({ok: true, siteId: invite.siteId, role: invite.role}, 200, cors);
    }

    if (url.pathname === "/api/team" && request.method === "DELETE") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      const email = String(body.email || "").trim().toLowerCase().slice(0, 200);
      if (!siteId || !email) return json({error: "siteId and email are required"}, 400, cors);
      if (!(await checkSiteOwner(env, siteId, verifiedUid))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const next = (await readTeam(env, siteId)).filter((m) => String(m.email || "").toLowerCase() !== email);
      await writeTeam(env, siteId, next);
      try {
        const invites = await env.SUBMISSIONS.list({prefix: "invite:"});
        for (const k of (invites.keys || [])) {
          const raw = await env.SUBMISSIONS.get(k.name);
          try { const inv = JSON.parse(raw); if (inv && inv.siteId === siteId && String(inv.email || "").toLowerCase() === email) await env.SUBMISSIONS.delete(k.name); } catch {}
        }
      } catch {}
      return json({ok: true, members: next}, 200, cors);
    }

    // ---- Forms inbox actions ----
    if (url.pathname === "/api/forms/resend" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      const key = String(body.key || "").slice(0, 200);
      if (!siteId || !key.startsWith("subm:" + siteId + ":")) return json({error: "siteId and key are required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const raw = await env.SUBMISSIONS.get(key);
      if (!raw) return json({error: "submission not found"}, 404, cors);
      let rec = null; try { rec = JSON.parse(raw); } catch {}
      if (!rec) return json({error: "submission is damaged"}, 500, cors);
      await deliverSubmission(env, rec, key);
      return json({ok: true, delivery: rec.delivery, emailSent: rec.emailSent, webhookSent: rec.webhookSent, deliveryError: rec.deliveryError, message: rec.delivery === "sent" ? "Sent again." : (rec.delivery === "none" ? "No email or webhook is set up, so nothing was sent." : "Send failed: " + (rec.deliveryError || "check the email and webhook settings."))}, 200, cors);
    }

    if (url.pathname === "/api/forms/spam" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      const key = String(body.key || "").slice(0, 200);
      if (!siteId || !key.startsWith("subm:" + siteId + ":")) return json({error: "siteId and key are required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const raw = await env.SUBMISSIONS.get(key);
      if (!raw) return json({error: "submission not found"}, 404, cors);
      let rec = null; try { rec = JSON.parse(raw); } catch {}
      if (!rec) return json({error: "submission is damaged"}, 500, cors);
      rec.spam = !!body.spam;
      await env.SUBMISSIONS.put(key, JSON.stringify(rec));
      return json({ok: true, spam: rec.spam}, 200, cors);
    }

    if (url.pathname === "/api/forms" && request.method === "DELETE") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80).trim();
      const key = String(body.key || "").slice(0, 200);
      if (!siteId || !key.startsWith("subm:" + siteId + ":")) return json({error: "siteId and key are required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (env && env.SUBMISSIONS) await env.SUBMISSIONS.delete(key);
      return json({ok: true}, 200, cors);
    }

    // ---- Site backup and restore ----
    if (url.pathname === "/api/sites/backup" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const kv = env.SUBMISSIONS;
      const html = (await kv.get("html:" + siteId)) || "";
      let redirects = []; try { const raw = await kv.get("redirects:" + siteId); redirects = raw ? JSON.parse(raw) : []; } catch {}
      let schedule = null, scheduleHtml = ""; try { const raw = await kv.get("schedule:" + siteId); schedule = raw ? JSON.parse(raw) : null; } catch {}
      if (schedule) scheduleHtml = (await kv.get("schedulehtml:" + siteId)) || "";
      const pages = [];
      const plist = await kv.list({prefix: "page:" + siteId + ":"});
      for (const k of (plist.keys || [])) {
        const raw = await kv.get(k.name); if (!raw) continue;
        try { const p = JSON.parse(raw); pages.push({path: p.path, title: p.title || "", html: p.html || ""}); } catch {}
      }
      let draft = null; try { const raw = await kv.get("draft:" + siteId); if (raw) { const d = JSON.parse(raw); draft = d.state || null; } } catch {}
      let ab = null; try { const raw = await kv.get("ab:" + siteId); if (raw) { const a = JSON.parse(raw); ab = a && a.variants ? {variants: a.variants} : null; } } catch {}
      let name = siteId, domain = "";
      try { const raw = await kv.get("site:" + siteId); if (raw) name = JSON.parse(raw).name || siteId; } catch {}
      try {
        const list = await kv.list({prefix: "publish:" + siteId + ":"});
        const keys = (list.keys || []).sort((a, b) => a.name.localeCompare(b.name));
        if (keys.length) { const r = JSON.parse((await kv.get(keys[keys.length - 1].name)) || "{}"); domain = r.domain || ""; }
      } catch {}
      return json({format: "webster-backup-v1", createdAt: nowIso(), siteId, name, domain, html, redirects, schedule, scheduleHtml, pages, draft, ab}, 200, cors);
    }

    if (url.pathname === "/api/sites/restore" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const bundle = body.bundle;
      if (!bundle || typeof bundle !== "object" || (bundle.format !== "webster-backup-v1" && typeof bundle.html !== "string")) return json({error: "A Webster backup bundle is required"}, 400, cors);
      const target = String(body.targetSiteId || bundle.siteId || "").slice(0, 80).trim();
      if (!target) return json({error: "targetSiteId is required"}, 400, cors);
      if (!(await checkSiteAccess(env, target, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const kv = env.SUBMISSIONS;
      const domain = String(body.domain || bundle.domain || "").trim().toLowerCase().slice(0, 200);
      if (domain && await domainOwnedByOther(env, domain, target, verifiedUid)) return json({error: "This domain is used by another user's site."}, 403, cors);
      const html = typeof bundle.html === "string" ? bundle.html : "";
      if (html) await kv.put("html:" + target, html);
      const redirects = (Array.isArray(bundle.redirects) ? bundle.redirects : [])
        .filter((r) => r && typeof r.from === "string" && typeof r.to === "string" && r.from.startsWith("/") && (r.to.startsWith("/") || /^https?:\/\//i.test(r.to)))
        .map((r) => ({from: r.from.slice(0, 200), to: r.to.slice(0, 500), code: r.code === 302 ? 302 : 301}));
      await kv.put("redirects:" + target, JSON.stringify(redirects));
      const pages = Array.isArray(bundle.pages) ? bundle.pages : [];
      let pageCount = 0;
      for (const p of pages) {
        const path = cleanPagePath(p && p.path);
        if (!path || typeof p.html !== "string" || !p.html) continue;
        await kv.put("page:" + target + ":" + path, JSON.stringify({path, title: String(p.title || "").slice(0, 120), html: p.html, updatedAt: nowIso()}));
        pageCount++;
      }
      if (typeof bundle.draft === "string" && bundle.draft) await kv.put("draft:" + target, JSON.stringify({siteId: target, state: bundle.draft, savedAt: nowIso()}));
      else await kv.delete("draft:" + target);
      let abVariants = null;
      if (bundle.ab && bundle.ab.variants && typeof bundle.ab.variants === "object") {
        const names = Object.keys(bundle.ab.variants).filter((n) => /^[A-Za-z0-9_-]{1,20}$/.test(n) && typeof bundle.ab.variants[n] === "string" && bundle.ab.variants[n]);
        if (names.length >= 2 && names.length <= 4) {
          abVariants = {};
          for (const n of names) abVariants[n] = bundle.ab.variants[n];
        }
      }
      if (abVariants) await kv.put("ab:" + target, JSON.stringify({siteId: target, variants: abVariants, createdAt: nowIso()}));
      else await kv.delete("ab:" + target);
      const sched = bundle.schedule;
      const schedDomain = (domain || String((sched && sched.domain) || "")).slice(0, 200);
      if (sched && sched.publishAt && schedDomain) {
        await kv.delete("schedulehtml:" + target);
        if (typeof bundle.scheduleHtml === "string" && bundle.scheduleHtml) await kv.put("schedulehtml:" + target, bundle.scheduleHtml);
        await kv.put("schedule:" + target, JSON.stringify({siteId: target, domain: schedDomain, publishAt: String(sched.publishAt), createdAt: nowIso()}));
      } else {
        await kv.delete("schedule:" + target);
        await kv.delete("schedulehtml:" + target);
      }
      if (domain && html) {
        await kv.put("domain:" + domain, target);
        const versionKey = "html:" + target + ":" + Date.now();
        await kv.put(versionKey, html);
        await kv.put("publish:" + target + ":" + Date.now(), JSON.stringify({siteId: target, domain, status: "published", ssl: "active", createdAt: nowIso(), versionKey, restored: true}));
      }
      const name = String(bundle.name || target).slice(0, 120);
      let site = {siteId: target, name, createdAt: nowIso()};
      try { const raw = await kv.get("site:" + target); if (raw) site = JSON.parse(raw); } catch {}
      site = {...site, siteId: target, name, updatedAt: nowIso()};
      await kv.put("site:" + target, JSON.stringify(site));
      await purgeSiteCache(env, target);
      await audit(env, verifiedUid, "site.restore", {siteId: target, domain: domain || undefined});
      return json({ok: true, siteId: target, restored: {html: !!html, domain: domain && html ? domain : "", redirects: redirects.length, pages: pageCount, draft: typeof bundle.draft === "string" && !!bundle.draft, schedule: !!(sched && sched.publishAt && schedDomain)}}, 200, cors);
    }

    // ---- Domain connection status ----
    if (url.pathname === "/api/domains/status" && request.method === "GET") {
      const domain = (url.searchParams.get("domain") || "").trim().toLowerCase().slice(0, 200);
      if (!domain) return json({error: "domain is required"}, 400, cors);
      if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9-]+)+$/.test(domain)) return json({error: "A valid domain is required"}, 400, cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const mappedSiteId = (await env.SUBMISSIONS.get("domain:" + domain)) || "";
      if (mappedSiteId && !(await checkSiteRead(env, mappedSiteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      let dns = null;
      const token = (env.CF_API_TOKEN || env.CLOUDFLARE_API_TOKEN) || "";
      const zoneId = (env.CF_ZONE_ID || env.CLOUDFLARE_ZONE_ID) || "";
      if (token && zoneId) {
        try {
          const r = await fetch("https://api.cloudflare.com/client/v4/zones/" + encodeURIComponent(zoneId) + "/dns_records?name=" + encodeURIComponent(domain), {headers: {"Authorization": "Bearer " + token}});
          const j = await r.json().catch(() => ({}));
          const rec = j && Array.isArray(j.result) ? j.result[0] : null;
          dns = rec ? {exists: true, type: rec.type || "", target: rec.content || "", proxied: !!rec.proxied} : {exists: false};
        } catch { dns = null; }
      }
      let live = false;
      if (mappedSiteId) {
        try {
          const ctrl = new AbortController();
          const t = setTimeout(() => ctrl.abort(), 4000);
          const r = await fetch("https://" + domain + "/", {method: "HEAD", signal: ctrl.signal});
          clearTimeout(t);
          live = !!(r && (r.ok || r.status < 500));
        } catch { live = false; }
      }
      let last = null; try { const raw = await env.SUBMISSIONS.get("domainstatus:" + domain); last = raw ? JSON.parse(raw) : null; } catch {}
      return json({domain, mapped: !!mappedSiteId, mappedSiteId, dns, live, last, status: live ? "live" : (mappedSiteId ? "pending" : "not_mapped")}, 200, cors);
    }

    // ---- Real domain purchase through the Cloudflare Registrar API (billable) ----
    if (url.pathname === "/api/domains/buy" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const domain = String(body.domain || "").trim().toLowerCase().slice(0, 200);
      if (!domain || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9-]+)+$/.test(domain)) return json({error: "A valid domain is required"}, 400, cors);
      if (body.confirm !== domain) return json({error: "Send confirm with the exact domain name to buy it. A purchase charges the account and cannot be refunded."}, 400, cors);
      const token = (env && (env.CF_API_TOKEN || env.CLOUDFLARE_API_TOKEN)) || "";
      const accountId = (env && (env.CF_ACCOUNT_ID || env.CLOUDFLARE_ACCOUNT_ID)) || "";
      if (!token || !accountId) return json({error: "Domain purchase is not set up. Add CF_API_TOKEN (with Registrar write permission) and CF_ACCOUNT_ID to the Worker. The Cloudflare account also needs a billing profile and a default registrant contact."}, 503, cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const years = Math.min(10, Math.max(1, parseInt(body.years, 10) || 1));
      const headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"};
      let check = null;
      try {
        const r = await fetch("https://api.cloudflare.com/client/v4/accounts/" + encodeURIComponent(accountId) + "/registrar/domain-check", {method: "POST", headers, body: JSON.stringify({domains: [domain]})});
        const j = await r.json().catch(() => ({}));
        if (!r.ok || !j || j.success === false) {
          const msg = (j && j.errors && j.errors[0] && j.errors[0].message) || ("Registrar check failed with status " + r.status);
          await logError(env, "domains/buy:check", new Error(msg), {domain});
          return json({error: msg}, 502, cors);
        }
        check = (Array.isArray(j.result) ? j.result[0] : null) || (j.result && (j.result.domains ? j.result.domains[0] : j.result)) || null;
      } catch (e) {
        await logError(env, "domains/buy:check", e, {domain});
        return json({error: "Registrar check failed: " + ((e && e.message) || e)}, 502, cors);
      }
      const registrable = !!(check && (check.registrable === true || check.available === true));
      if (!registrable) {
        const reason = (check && (check.reason || check.reason_text)) || "domain_unavailable";
        return json({error: "This domain cannot be bought: " + reason, reason}, 409, cors);
      }
      let result = null;
      try {
        const r = await fetch("https://api.cloudflare.com/client/v4/accounts/" + encodeURIComponent(accountId) + "/registrar/registrations", {
          method: "POST", headers,
          body: JSON.stringify({domain_name: domain, years, auto_renew: !!body.autoRenew})
        });
        const j = await r.json().catch(() => ({}));
        if (!r.ok || !j || j.success === false) {
          const msg = (j && j.errors && j.errors[0] && j.errors[0].message) || ("Registrar refused the order with status " + r.status);
          const order = {domain, uid: verifiedUid, state: "failed", completed: false, error: msg, createdAt: nowIso(), updatedAt: nowIso()};
          await env.SUBMISSIONS.put("order:" + domain, JSON.stringify(order));
          await logError(env, "domains/buy:register", new Error(msg), {domain});
          return json({error: msg, order}, 502, cors);
        }
        result = j.result || {};
      } catch (e) {
        const msg = "Registrar request failed: " + ((e && e.message) || e);
        await env.SUBMISSIONS.put("order:" + domain, JSON.stringify({domain, uid: verifiedUid, state: "unknown", completed: false, error: msg, createdAt: nowIso(), updatedAt: nowIso()}));
        await logError(env, "domains/buy:register", e, {domain});
        return json({error: msg}, 502, cors);
      }
      const registration = (result.context && result.context.registration) || null;
      const order = {domain, uid: verifiedUid, state: result.state || (result.completed ? "succeeded" : "pending"), completed: !!result.completed, registration, error: (result.error && (result.error.message || result.error.code)) || "", createdAt: nowIso(), updatedAt: nowIso()};
      await env.SUBMISSIONS.put("order:" + domain, JSON.stringify(order));
      return json({ok: order.state !== "failed", order}, 200, cors);
    }

    if (url.pathname === "/api/domains/verify-purchase" && request.method === "GET") {
      const domain = (url.searchParams.get("domain") || "").trim().toLowerCase().slice(0, 200);
      if (!domain) return json({error: "domain is required"}, 400, cors);
      const vRl = await rateLimit(env, "domain-verify:" + verifiedUid, 30, 60);
      if (!vRl.ok) return json({error: "Too many verification checks. Try again in a minute."}, 429, cors);
      const token = (env.CF_API_TOKEN || env.CLOUDFLARE_API_TOKEN) || "";
      const accountId = (env.CF_ACCOUNT_ID || env.CLOUDFLARE_ACCOUNT_ID) || "";
      if (!token || !accountId) return json({purchased: false, reason: "not configured"}, 200, cors);
      try {
        const r = await fetch("https://api.cloudflare.com/client/v4/accounts/" + encodeURIComponent(accountId) + "/registrar/registrations/" + encodeURIComponent(domain) + "/registration-status", {headers: {"Authorization": "Bearer " + token}});
        const j = await r.json().catch(() => ({}));
        if (!r.ok || !j || j.success === false) return json({purchased: false}, 200, cors);
        const result = j.result || {};
        const state = String(result.state || "").toLowerCase();
        const completed = !!result.completed || state === "registered" || state === "active" || state === "success" || state === "complete";
        const reg = (result.context && result.context.registration) || {};
        const expiresAt = reg.expires_at || result.expires_at || result.expiresAt || null;
        if (completed && env && env.SUBMISSIONS) {
          try { await env.SUBMISSIONS.put("domainmeta:" + domain, JSON.stringify({domain, uid: verifiedUid, state: result.state || "registered", expiresAt, checkedAt: nowIso()})); } catch {}
          await audit(env, verifiedUid, "domain.purchase.verified", {domain});
        }
        return json({purchased: completed, state: result.state || null, expiresAt}, 200, cors);
      } catch (e) {
        return json({purchased: false}, 200, cors);
      }
    }

    if (url.pathname === "/api/domains/order" && request.method === "GET") {
      const domain = (url.searchParams.get("domain") || "").trim().toLowerCase().slice(0, 200);
      if (!domain) return json({error: "domain is required"}, 400, cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const raw = await env.SUBMISSIONS.get("order:" + domain);
      let order = null; try { order = raw ? JSON.parse(raw) : null; } catch {}
      if (!order) return json({order: null}, 200, cors);
      if (order.uid !== verifiedUid) return forbidden(cors);
      // Ask the registrar for the current state while the order is still open.
      if (!order.completed && order.state !== "failed") {
        const token = (env.CF_API_TOKEN || env.CLOUDFLARE_API_TOKEN) || "";
        const accountId = (env.CF_ACCOUNT_ID || env.CLOUDFLARE_ACCOUNT_ID) || "";
        if (token && accountId) {
          try {
            const r = await fetch("https://api.cloudflare.com/client/v4/accounts/" + encodeURIComponent(accountId) + "/registrar/registrations/" + encodeURIComponent(domain) + "/registration-status", {headers: {"Authorization": "Bearer " + token}});
            const j = await r.json().catch(() => ({}));
            if (r.ok && j && j.success !== false && j.result) {
              const result = j.result;
              order.state = result.state || order.state;
              order.completed = !!result.completed;
              order.registration = (result.context && result.context.registration) || order.registration;
              order.updatedAt = nowIso();
              await env.SUBMISSIONS.put("order:" + domain, JSON.stringify(order));
            }
          } catch {}
        }
      }
      return json({order}, 200, cors);
    }

    // ---- Watch the live system (admins only) ----
    if (url.pathname === "/api/admin/status" && request.method === "GET") {
      if (!isAdmin(env, verifiedUid, verifiedEmail)) return json({error: "Admin access is required."}, 403, cors);
      const out = {cron: {}, errors: [], cronFails: 0};
      if (env && env.SUBMISSIONS) {
        try {
          const c = await env.SUBMISSIONS.list({prefix: "cronlast:"});
          for (const k of (c.keys || [])) {
            const raw = await env.SUBMISSIONS.get(k.name);
            if (!raw) continue;
            try { const j = JSON.parse(raw); out.cron[j.job || k.name] = j; if (j.ok === false) out.cronFails++; } catch {}
          }
        } catch {}
        try {
          const e = await env.SUBMISSIONS.list({prefix: "errlog:"});
          const keys = (e.keys || []).map((k) => k.name).sort().reverse().slice(0, 30);
          for (const k of keys) {
            const raw = await env.SUBMISSIONS.get(k);
            if (!raw) continue;
            try { out.errors.push(JSON.parse(raw)); } catch {}
          }
        } catch {}
      }
      if (env && env.SUBMISSIONS) {
        try {
          const a = await env.SUBMISSIONS.list({prefix: "audit:"});
          const keys = (a.keys || []).map((k) => k.name).sort().reverse().slice(0, 30);
          out.audit = [];
          for (const k of keys) {
            const raw = await env.SUBMISSIONS.get(k);
            if (!raw) continue;
            try { out.audit.push(JSON.parse(raw)); } catch {}
          }
        } catch { out.audit = []; }
      }
      return json(out, 200, cors);
    }

    if (url.pathname === "/api/sites/publish" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      if (!body.siteId || !body.domain) return json({error: "siteId and domain are required"}, 400, cors);
      const siteId = String(body.siteId).slice(0, 80);
      const domain = String(body.domain).slice(0, 200);
      // Check the domain before claiming the site, so a refused call leaves no trace.
      if (await domainOwnedByOther(env, domain, siteId, verifiedUid)) return json({error: "This domain is used by another user's site."}, 403, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      const html = typeof body.html === "string" ? body.html : "";
      const versionKey = "html:" + siteId + ":" + Date.now();
      const name = String(body.name || "").slice(0, 120).trim();
      if (env && env.SUBMISSIONS) {
        try { if (html) { await env.SUBMISSIONS.put(versionKey, html); await env.SUBMISSIONS.put("html:" + siteId, html); } } catch {}
        try { await env.SUBMISSIONS.put("domain:" + domain, siteId); } catch {}
        try { await env.SUBMISSIONS.put("publish:" + siteId + ":" + Date.now(), JSON.stringify({siteId, domain, status: "published", ssl: "active", createdAt: new Date().toISOString(), versionKey})); } catch {}
        let site = {siteId, name: name || siteId, createdAt: nowIso()};
        try { const raw = await env.SUBMISSIONS.get("site:" + siteId); if (raw) site = JSON.parse(raw); } catch {}
        site = {...site, siteId, name: name || site.name || siteId, updatedAt: nowIso()};
        try { await env.SUBMISSIONS.put("site:" + siteId, JSON.stringify(site)); } catch {}
        await purgeSiteCache(env, siteId);
      }
      await audit(env, verifiedUid, "site.publish", {siteId, domain});
      if (env && env.WEBHOOK_URL) {
        try { await fetch(env.WEBHOOK_URL, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({event: 'site.published', siteId, domain, at: new Date().toISOString()})}); } catch {}
      }
      return json({ok: true, status: "published", ssl: "active", siteId, domain, message: "Published. The site is now served at " + domain + " and /s/" + siteId + "."}, 200, cors);
    }

    if (url.pathname === "/api/sites/status" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      if (!env || !env.SUBMISSIONS) return json({status: "unknown"}, 200, cors);
      const list = await env.SUBMISSIONS.list({prefix: "publish:" + siteId + ":"});
      const keys = list.keys || [];
      if (!keys.length) return json({status: "never-published"}, 200, cors);
      keys.sort((a, b) => a.name.localeCompare(b.name));
      const v = await env.SUBMISSIONS.get(keys[keys.length - 1].name);
      let rec = null; try { rec = JSON.parse(v); } catch {}
      // Real SSL/reachability check.
      if (rec && rec.domain) {
        let ssl = "pending";
        try {
          const ctrl = new AbortController();
          const t = setTimeout(() => ctrl.abort(), 4000);
          const r = await fetch("https://" + rec.domain + "/", { method: "HEAD", signal: ctrl.signal });
          clearTimeout(t);
          if (r.ok || r.status < 500) ssl = "active";
        } catch { ssl = "pending"; }
        rec = { ...rec, ssl };
      }
      return json(rec || {status: "unknown"}, 200, cors);
    }

    // R2 image storage (optional binding IMAGES).
    if (url.pathname === "/api/images/upload" && request.method === "POST") {
      if (!env || !env.IMAGES) return json({error: "Image storage not configured. Bind an R2 bucket as IMAGES."}, 503, cors);
      const auth = request.headers.get("Authorization") || "";
      const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
      const uid = token ? await verifyFirebaseToken(token, env) : false;
      if (!uid) return json({error: "Authentication required"}, 401, cors);
      let body = {}; try { body = await request.json(); } catch {}
      const data = String(body.data || "");
      if (!data) return json({error: "data is required (base64 or data URL)"}, 400, cors);
      let bytes, contentType = String(body.contentType || "image/jpeg");
      if (data.startsWith("data:")) {
        const m = data.match(/^data:([^;]+);base64,(.+)$/);
        if (!m) return json({error: "Invalid data URL"}, 400, cors);
        contentType = m[1] || contentType;
        const bin = atob(m[2]);
        const arr = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
        bytes = arr;
      } else {
        const bin = atob(data);
        const arr = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
        bytes = arr;
      }
      if (bytes.length > 5 * 1024 * 1024) return json({error: "Image too large (max 5MB)"}, 413, cors);
      const siteId = String(body.siteId || "site").slice(0, 60).replace(/[^a-z0-9_-]/gi, "") || "site";
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      const key = "img/" + siteId + "/" + Date.now() + "-" + Math.random().toString(36).slice(2, 8);
      try { await env.IMAGES.put(key, bytes, {httpMetadata: {contentType}}); } catch (e) { return json({error: "Storage failed: " + (e && e.message)}, 500, cors); }
      const url = "/api/images/" + key;
      return json({ok: true, key, url}, 200, cors);
    }

    // ---------- Newsletter subscribe (public) ----------
    if (url.pathname === "/api/newsletter/subscribe" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const email = String(body.email || "").trim().toLowerCase();
      const siteId = String(body.siteId || "site").slice(0, 80);
      if (!email || !email.includes("@")) return json({error: "valid email required"}, 400, cors);
      if (env && env.SUBMISSIONS) {
        try { await env.SUBMISSIONS.put("nl:" + siteId + ":" + email, JSON.stringify({siteId, email, createdAt: new Date().toISOString()})); } catch {}
      }
      return json({ok: true}, 200, cors);
    }

    // ---------- Newsletter list (auth) ----------
    if (url.pathname === "/api/newsletter/list" && request.method === "GET") {
      if (!verifiedUid) return json({error: "Unauthorized"}, 401, cors);
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      const out = [];
      if (env && env.SUBMISSIONS) {
        try {
          const list = await env.SUBMISSIONS.list({prefix: "nl:" + siteId + ":"});
          for (const k of (list.keys || [])) {
            const v = await env.SUBMISSIONS.get(k.name);
            if (v) { try { out.push(JSON.parse(v)); } catch {} }
          }
        } catch {}
      }
      return json({subscribers: out}, 200, cors);
    }

    // ---------- Headless content API (public) ----------
    if (url.pathname === "/api/content" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId required"}, 400, cors);
      // read published plan from KV if stored
      let plan = null;
      if (env && env.SUBMISSIONS) {
        try { const v = await env.SUBMISSIONS.get("plan:" + siteId); if (v) plan = JSON.parse(v); } catch {}
      }
      return json({siteId, plan}, 200, cors);
    }

    // ---------- Scrape URL (auth) ----------
    if (url.pathname === "/api/scrape" && request.method === "POST") {
      if (!verifiedUid) return json({error: "Unauthorized"}, 401, cors);
      let body = {}; try { body = await request.json(); } catch {}
      const target = String(body.url || "").trim();
      if (!/^https?:\/\//i.test(target)) return json({error: "valid url required"}, 400, cors);
      let parsed; try { parsed = new URL(target); } catch { return json({error: "valid url required"}, 400, cors); }
      if (isBlockedHost(parsed.hostname)) return json({error: "Blocked host"}, 400, cors);
      try {
        const r = await fetch(target);
        const text = await r.text();
        const titleMatch = text.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
        const title = titleMatch ? titleMatch[1].trim() : "";
        const stripped = text.replace(/<script[\s\S]*?<\/script>/gi, "").replace(/<style[\s\S]*?<\/style>/gi, "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 4000);
        return json({ok: true, title, text: stripped}, 200, cors);
      } catch (e) { return json({error: String(e && e.message)}, 500, cors); }
    }

    // ---------- Mark submission spam (auth) ----------
    if (url.pathname === "/api/submissions/mark-spam" && request.method === "POST") {
      if (!verifiedUid) return json({error: "Unauthorized"}, 401, cors);
      let body = {}; try { body = await request.json(); } catch {}
      const key = String(body.key || "").trim();
      if (!key) return json({error: "key required"}, 400, cors);
      if (env && env.SUBMISSIONS) {
        try {
          const v = await env.SUBMISSIONS.get(key);
          if (v) { const rec = JSON.parse(v); rec.spam = !!body.spam; await env.SUBMISSIONS.put(key, JSON.stringify(rec)); }
        } catch {}
      }
      return json({ok: true}, 200, cors);
    }

    // ---------- Digest send (auth) ----------
    if (url.pathname === "/api/submissions/digest" && request.method === "POST") {
      if (!verifiedUid) return json({error: "Unauthorized"}, 401, cors);
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").trim();
      const email = String(body.email || "").trim();
      if (!siteId || !email) return json({error: "siteId and email required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      const subs = [];
      if (env && env.SUBMISSIONS) {
        try {
          const list = await env.SUBMISSIONS.list({prefix: "subm:" + siteId + ":"});
          for (const k of (list.keys || []).slice(0, 50)) {
            const v = await env.SUBMISSIONS.get(k.name);
            if (v) { try { subs.push(JSON.parse(v)); } catch {} }
          }
        } catch {}
      }
      if (env && env.RESEND_API_KEY) {
        try {
          await fetch('https://api.resend.com/emails', {
            method: 'POST',
            headers: {'Authorization': 'Bearer ' + env.RESEND_API_KEY, 'Content-Type': 'application/json'},
            body: JSON.stringify({from: (env.RESEND_FROM || 'Webster <noreply@webster.local>'), to:[email], subject: 'Submission digest for ' + siteId, text: subs.map((s) => (s.name||'') + ' <' + (s.email||'') + '>\n' + (s.message||'')).join('\n\n---\n\n')})
          });
        } catch {}
      }
      return json({ok: true, count: subs.length}, 200, cors);
    }

    // ---------- Store published plan (auth) for content API ----------
    if (url.pathname === "/api/plan/publish" && request.method === "POST") {
      if (!verifiedUid) return json({error: "Unauthorized"}, 401, cors);
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").trim();
      if (!siteId) return json({error: "siteId required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      try { if (env && env.SUBMISSIONS) await env.SUBMISSIONS.put("plan:" + siteId, JSON.stringify(body.plan || {})); } catch {}
      return json({ok: true}, 200, cors);
    }

    // ---------- Redirects store (auth) ----------
    if (url.pathname === "/api/redirects" && request.method === "GET") {
      if (!verifiedUid) return json({error: "Unauthorized"}, 401, cors);
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId required"}, 400, cors);
      if (!(await checkSiteRead(env, siteId, verifiedUid, verifiedEmail))) return forbidden(cors);
      let list = [];
      if (env && env.SUBMISSIONS) { try { const v = await env.SUBMISSIONS.get("redirects:" + siteId); if (v) list = JSON.parse(v); } catch {} }
      return json({redirects: list}, 200, cors);
    }
    if (url.pathname === "/api/redirects" && request.method === "POST") {
      if (!verifiedUid) return json({error: "Unauthorized"}, 401, cors);
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").trim();
      if (!siteId) return json({error: "siteId required"}, 400, cors);
      if (!(await checkSiteAccess(env, siteId, verifiedUid, "write", verifiedEmail))) return forbidden(cors);
      try { if (env && env.SUBMISSIONS) await env.SUBMISSIONS.put("redirects:" + siteId, JSON.stringify(body.redirects || [])); } catch {}
      return json({ok: true}, 200, cors);
    }

    return json({error: "Not found"}, 404, cors);
  },
  async _scheduled(event, env, ctx) {
    if (!env || !env.SUBMISSIONS) return;
    const cron = event && event.cron;
    // No cron means a direct call (for example in tests): run both jobs.
    const runSchedules = !cron || cron === "* * * * *";
    const runUptime = !cron || cron === "0 */6 * * *";
    // Publish due scheduled sites.
    if (runSchedules) try {
      const due = await env.SUBMISSIONS.list({prefix: "schedule:"});
      for (const k of (due.keys || [])) {
        let rec = null;
        try { const raw = await env.SUBMISSIONS.get(k.name); rec = raw ? JSON.parse(raw) : null; } catch {}
        if (!rec || !rec.siteId || !rec.domain) continue;
        const when = Date.parse(String(rec.publishAt || ""));
        if (!when || when > Date.now()) continue;
        const siteId = String(rec.siteId).slice(0, 80);
        const domain = String(rec.domain).slice(0, 200);
        const html = (await env.SUBMISSIONS.get("schedulehtml:" + siteId)) || "";
        const versionKey = "html:" + siteId + ":" + Date.now();
        if (html) { await env.SUBMISSIONS.put(versionKey, html); await env.SUBMISSIONS.put("html:" + siteId, html); }
        await env.SUBMISSIONS.put("domain:" + domain, siteId);
        await env.SUBMISSIONS.put("publish:" + siteId + ":" + Date.now(), JSON.stringify({siteId, domain, status: "published", ssl: "active", createdAt: new Date().toISOString(), versionKey, scheduled: true}));
        await env.SUBMISSIONS.delete(k.name);
        await env.SUBMISSIONS.delete("schedulehtml:" + siteId);
        await purgeSiteCache(env, siteId);
      }
      await recordCron(env, "schedules", true, "");
    } catch (e) {
      await logError(env, "cron:schedules", e);
      await recordCron(env, "schedules", false, (e && e.message) || String(e));
      await sendAlert(env, "Webster cron failed: scheduled publishes", String((e && e.stack) || e));
    }
    if (runUptime) try {
      const list = await env.SUBMISSIONS.list({prefix: "uptime:"});
      for (const k of (list.keys || [])) {
        const url = await env.SUBMISSIONS.get(k.name);
        if (!url) continue;
        const t0 = Date.now();
        let ok = false, status = 0;
        try { const r = await fetch(url, {method: "HEAD"}); ok = r.ok; status = r.status; } catch {}
        const rec = JSON.stringify({url, ok, status, ms: Date.now() - t0, checkedAt: new Date().toISOString()});
        await env.SUBMISSIONS.put("uptimeresult:" + k.name, rec, {expirationTtl: 2592000});
      }
      // Domain renewal reminders: warn once per month when a domain expires within 30 days.
      try {
        const metas = await env.SUBMISSIONS.list({prefix: "domainmeta:"});
        for (const k of (metas.keys || [])) {
          const raw = await env.SUBMISSIONS.get(k.name);
          if (!raw) continue;
          let meta = null; try { meta = JSON.parse(raw); } catch {}
          if (!meta || !meta.domain || !meta.expiresAt) continue;
          const expiry = Date.parse(meta.expiresAt);
          if (!expiry || isNaN(expiry)) continue;
          const daysLeft = Math.ceil((expiry - Date.now()) / 86400000);
          if (daysLeft > 30 || daysLeft < -30) continue;
          const reminderKey = "domainreminder:" + meta.domain + ":" + monthKey();
          if (await env.SUBMISSIONS.get(reminderKey)) continue;
          await env.SUBMISSIONS.put(reminderKey, "1", {expirationTtl: 2678400});
          await sendAlert(env, "Webster domain renewal: " + meta.domain, "The domain " + meta.domain + " expires on " + new Date(expiry).toISOString().slice(0, 10) + " (" + daysLeft + " days left). Renew it in Cloudflare Registrar.");
          await audit(env, meta.uid || "system", "domain.renewal.reminder", {domain: meta.domain, daysLeft});
        }
      } catch {}
      await recordCron(env, "uptime", true, "");
    } catch (e) {
      await logError(env, "cron:uptime", e);
      await recordCron(env, "uptime", false, (e && e.message) || String(e));
      await sendAlert(env, "Webster cron failed: uptime checks", String((e && e.stack) || e));
    }
  },
  async scheduled(event, env, ctx) {
    try { await this._scheduled(event, env, ctx); }
    catch (e) {
      await logError(env, "scheduled", e);
      await recordCron(env, "scheduler", false, (e && e.message) || String(e));
      await sendAlert(env, "Webster cron failed", String((e && e.stack) || e));
    }
  },
  async fetch(request, env) {
    try { return await this._fetch(request, env); }
    catch (e) {
      await logError(env, "fetch", e, {url: String((request && request.url) || "")});
      return json({error: "Internal error"}, 500, corsFor(request, env));
    }
  },
};

export function __resetFirebaseKeysForTests() { cachedKeys = null; cachedAt = 0; }
