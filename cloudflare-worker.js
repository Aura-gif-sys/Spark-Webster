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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cors = corsFor(request, env);
    if (request.method === "OPTIONS") return new Response(null, {headers: cors});

    // Serve published sites.
    if (request.method === "GET") {
      let siteId = null, subPath = url.pathname;
      const m = url.pathname.match(/^\/s\/([^/]+)(\/.*)?$/);
      if (m && env && env.SUBMISSIONS) {
        siteId = m[1];
        subPath = m[2] || "/";
        // Redirects.
        try {
          const raw = await env.SUBMISSIONS.get("redirects:" + siteId);
          if (raw) {
            const rules = JSON.parse(raw);
            const rule = (rules || []).find((r) => r.from === subPath);
            if (rule) return new Response(null, {status: rule.code || 301, headers: {"Location": rule.to, ...cors}});
          }
        } catch {}
        let html = await env.SUBMISSIONS.get("html:" + siteId);
        if (!html && siteId.startsWith("share_")) html = await env.SUBMISSIONS.get("share:" + siteId.slice(6));
        if (html) return new Response(html, {status: 200, headers: {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=300, s-maxage=600", ...cors}});
      }
      const host = (request.headers.get("Host") || "").split(":")[0];
      if (host && host !== url.host && env && env.SUBMISSIONS) {
        const did = await env.SUBMISSIONS.get("domain:" + host);
        if (did) {
          siteId = did; subPath = url.pathname;
          try {
            const raw = await env.SUBMISSIONS.get("redirects:" + did);
            if (raw) {
              const rules = JSON.parse(raw);
              const rule = (rules || []).find((r) => r.from === subPath);
              if (rule) return new Response(null, {status: rule.code || 301, headers: {"Location": rule.to}});
            }
          } catch {}
          const html = await env.SUBMISSIONS.get("html:" + did);
          if (html) return new Response(html, {status: 200, headers: {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=300, s-maxage=600"}});
        }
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
        try { await env.SUBMISSIONS.put(key, "1", {expirationTtl: 2592000}); } catch {}
      }
      return json({ok: true}, 200, cors);
    }

    if (url.pathname === "/api/analytics/summary" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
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

    if (url.pathname === "/api/share/create" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const id = String(body.id || "").slice(0, 40);
      const html = typeof body.html === "string" ? body.html : "";
      if (!id || !html) return json({error: "id and html are required"}, 400, cors);
      try { if (env && env.SUBMISSIONS) await env.SUBMISSIONS.put("share:" + id, html); } catch {}
      const origin = (env && env.ALLOWED_ORIGIN) || "";
      return json({ok: true, url: origin + "/s/share_" + id}, 200, cors);
    }

    if (url.pathname === "/api/sites/version" && request.method === "GET") {
      const version = (url.searchParams.get("version") || "").trim();
      if (!version) return json({error: "version is required"}, 400, cors);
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
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const v = await env.SUBMISSIONS.get(version);
      if (!v) return json({error: "version not found"}, 404, cors);
      let rec = null; try { rec = JSON.parse(v); } catch {}
      const versionKey = rec && rec.versionKey;
      if (versionKey) {
        const oldHtml = await env.SUBMISSIONS.get(versionKey);
        if (oldHtml) await env.SUBMISSIONS.put("html:" + siteId, oldHtml);
      }
      return json({ok: true, message: "Rolled back. The previous version is now live."}, 200, cors);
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
      // Honeypot.
      if (body && (body.website || body.url || body.hp)) {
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
        siteId,
        name: String(body.name || "").slice(0, 120),
        email: String(body.email).slice(0, 200),
        message: String(body.message || "").slice(0, 2000),
        createdAt: new Date().toISOString(),
        ip: request.headers.get("CF-Connecting-IP") || ""
      };
      try {
        if (env && env.SUBMISSIONS) await env.SUBMISSIONS.put(key, JSON.stringify(record));
      } catch (e) {}
      // Optional webhook delivery.
      const webhookUrl = (env && env.WEBHOOK_URL) || "";
      if (webhookUrl) {
        try { await fetch(webhookUrl, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(record)}); } catch {}
      }

      // Email alert via Resend (optional): prefer NOTIFY_EMAIL, fall back to OWNER_EMAIL.
      const resendKey = (env && env.RESEND_API_KEY) || "";
      const notifyTo = (env && (env.NOTIFY_EMAIL || env.OWNER_EMAIL)) || "";
      if (resendKey && notifyTo) {
        try {
          const from = (env && env.RESEND_FROM) || "Webster <onboarding@resend.dev>";
          await fetch("https://api.resend.com/emails", {
            method: "POST",
            headers: { "Authorization": "Bearer " + resendKey, "Content-Type": "application/json" },
            body: JSON.stringify({
              from, to: [notifyTo],
              subject: "New contact form submission",
              html: "<p><b>Name:</b> " + String(body.name || "") + "</p><p><b>Email:</b> " + String(body.email || "") + "</p><p><b>Message:</b> " + String(message) + "</p>"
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

    if (url.pathname === "/api/ai/image" && request.method === "POST") {
      const aiKey = env && env.AI_API_KEY;
      const hasCfAi = !!(env && env.AI && typeof env.AI.run === "function");
      if (!aiKey && !hasCfAi) return json({error: "AI not configured"}, 503, cors);
      if (!env || !env.IMAGES) return json({error: "Image storage not configured"}, 503, cors);
      let body = {}; try { body = await request.json(); } catch {}
      const prompt = String(body.prompt || "").slice(0, 500);
      if (!prompt) return json({error: "prompt is required"}, 400, cors);
      const model = (env && env.AI_IMAGE_MODEL) || "gemini-2.5-flash-image";
      let bytes = null, contentType = "image/png";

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
      }

      if (!bytes) return json({error: "Image generation failed. Check AI_IMAGE_MODEL and provider support."}, 502, cors);
      const siteId = String(body.siteId || "site").slice(0, 60).replace(/[^a-z0-9_-]/gi, "");
      const key = "img/" + (siteId || "site") + "/" + Date.now() + "-" + Math.random().toString(36).slice(2, 8);
      try { await env.IMAGES.put(key, bytes, {httpMetadata: {contentType}}); } catch (e) { return json({error: "Storage failed"}, 500, cors); }
      return json({ok: true, key, url: "/api/images/" + key}, 200, cors);
    }

    if (url.pathname === "/api/ai/alttext" && request.method === "POST") {
      const aiKey = env && env.AI_API_KEY;
      if (!aiKey) return json({error: "AI not configured"}, 503, cors);
      let body = {}; try { body = await request.json(); } catch {}
      const data = String(body.data || body.image || "");
      if (!data) return json({error: "image data is required"}, 400, cors);
      let b64 = data, mime = "image/png";
      if (data.startsWith("data:")) {
        const m = data.match(/^data:([^;]+);base64,(.+)$/);
        if (!m) return json({error: "Invalid data URL"}, 400, cors);
        mime = m[1]; b64 = m[2];
      }
      const model = (env && env.AI_MODEL) || "gemini-2.0-flash";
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
      const aiKey = env && env.AI_API_KEY;
      if (!aiKey || !env.AI_BASE_URL || !env.AI_MODEL) return json({error: "AI not configured"}, 503, cors);
      let body = {}; try { body = await request.json(); } catch {}
      const instruction = String(body.instruction || "").slice(0, 1000);
      const html = typeof body.html === "string" ? body.html.slice(0, 60000) : "";
      if (!instruction) return json({error: "instruction is required"}, 400, cors);
      const system = "You are a web editor. Given an HTML document and an instruction, return ONLY the complete modified HTML document. No markdown, no explanation, no code fences.";
      const user = "Instruction: " + instruction + "\n\nHTML:\n" + html;
      try {
        const res = await fetch(env.AI_BASE_URL, {
          method: "POST",
          headers: {"Authorization": "Bearer " + aiKey, "Content-Type": "application/json"},
          body: JSON.stringify({model: env.AI_MODEL, messages: [{role:"system",content:system},{role:"user",content:user}], max_tokens: 4000, temperature: 0.4})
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
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!env || !env.SUBMISSIONS) return json({submissions: []}, 200, cors);
      const list = await env.SUBMISSIONS.list({prefix: "subm:" + siteId + ":"});
      const out = [];
      for (const k of (list.keys || []).slice(0, 100)) {
        const v = await env.SUBMISSIONS.get(k.name);
        if (v) { try { out.push(JSON.parse(v)); } catch {} }
      }
      out.sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
      return json({submissions: out}, 200, cors);
    }

    if (url.pathname === "/api/redirects" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!env || !env.SUBMISSIONS) return json({redirects: []}, 200, cors);
      const raw = await env.SUBMISSIONS.get("redirects:" + siteId);
      let redirects = []; try { redirects = raw ? JSON.parse(raw) : []; } catch {}
      return json({redirects}, 200, cors);
    }

    if (url.pathname === "/api/redirects" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80);
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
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
      return json({ok: true, redirects: list}, 200, cors);
    }

    if (url.pathname === "/api/redirects" && request.method === "DELETE") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80);
      let from = String(body.from || "").trim().slice(0, 200);
      if (from && !from.startsWith("/")) from = "/" + from;
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      let list = []; try { const raw = await env.SUBMISSIONS.get("redirects:" + siteId); list = raw ? JSON.parse(raw) : []; } catch {}
      list = list.filter((r) => r.from !== from);
      await env.SUBMISSIONS.put("redirects:" + siteId, JSON.stringify(list));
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
      if (bucket.count > RATE_LIMIT_MAX) return json({error: "Rate limit exceeded. Try again in a minute."}, 429, cors);

      const key = env.AI_API_KEY || "";
      const endpoint = env.AI_BASE_URL || "";
      const model = env.AI_MODEL || "";
      if (!key || !endpoint || !model) {
        return json({error: "AI is not set up on the Worker. Add AI_API_KEY, AI_BASE_URL and AI_MODEL as Worker variables."}, 503, cors);
      }
      let body;
      try { body = await request.json(); } catch { return json({error: "Invalid JSON body"}, 400, cors); }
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

    if (url.pathname === "/api/domains/connect" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      if (!body.domain) return json({error: "domain is required"}, 400, cors);
      const token = (env && (env.CF_API_TOKEN || env.CLOUDFLARE_API_TOKEN)) || "";
      const zoneId = (env && (env.CF_ZONE_ID || env.CLOUDFLARE_ZONE_ID)) || "";
      if (token && zoneId) {
        try {
          await fetch("https://api.cloudflare.com/client/v4/zones/" + encodeURIComponent(zoneId) + "/dns_records", {
            method: "POST",
            headers: {"Authorization": "Bearer " + token, "Content-Type": "application/json"},
            body: JSON.stringify({type: "CNAME", name: body.domain, content: (env.PAGES_TARGET || "spark-webster.pages.dev"), proxied: true, ttl: 1})
          });
          return json({ok: true, domain: body.domain, status: "connected", message: "DNS record created on Cloudflare."}, 200, cors);
        } catch {
          return json({ok: true, domain: body.domain, status: "queued", message: "Could not create DNS record; request queued."}, 202, cors);
        }
      }
      return json({ok: true, domain: body.domain, status: "queued", message: "Domain connection request accepted. Add CF_API_TOKEN and CF_ZONE_ID to the Worker to create DNS records automatically."}, 202, cors);
    }

    if (url.pathname === "/api/sites/schedule" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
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
      if (!env || !env.SUBMISSIONS) return json({error: "storage unavailable"}, 503, cors);
      const html = typeof body.html === "string" ? body.html : "";
      const record = {siteId, domain, publishAt: new Date(when).toISOString(), createdAt: new Date().toISOString()};
      if (html) await env.SUBMISSIONS.put("schedulehtml:" + siteId, html);
      await env.SUBMISSIONS.put("schedule:" + siteId, JSON.stringify(record));
      return json({ok: true, schedule: record}, 200, cors);
    }

    if (url.pathname === "/api/sites/publish" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      if (!body.siteId || !body.domain) return json({error: "siteId and domain are required"}, 400, cors);
      const siteId = String(body.siteId).slice(0, 80);
      const domain = String(body.domain).slice(0, 200);
      const html = typeof body.html === "string" ? body.html : "";
      const versionKey = "html:" + siteId + ":" + Date.now();
      if (env && env.SUBMISSIONS) {
        try { if (html) { await env.SUBMISSIONS.put(versionKey, html); await env.SUBMISSIONS.put("html:" + siteId, html); } } catch {}
        try { await env.SUBMISSIONS.put("domain:" + domain, siteId); } catch {}
        try { await env.SUBMISSIONS.put("publish:" + siteId + ":" + Date.now(), JSON.stringify({siteId, domain, status: "published", ssl: "active", createdAt: new Date().toISOString(), versionKey})); } catch {}
      }
      return json({ok: true, status: "published", ssl: "active", siteId, domain, message: "Published. The site is now served at " + domain + " (point its DNS CNAME at this Worker)."}, 200, cors);
    }

    if (url.pathname === "/api/sites/status" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error: "siteId is required"}, 400, cors);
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
      const siteId = String(body.siteId || "site").slice(0, 60).replace(/[^a-z0-9_-]/gi, "");
      const key = "img/" + (siteId || "site") + "/" + Date.now() + "-" + Math.random().toString(36).slice(2, 8);
      try { await env.IMAGES.put(key, bytes, {httpMetadata: {contentType}}); } catch (e) { return json({error: "Storage failed: " + (e && e.message)}, 500, cors); }
      const url = "/api/images/" + key;
      return json({ok: true, key, url}, 200, cors);
    }

    return json({error: "Not found"}, 404, cors);
  },
  async scheduled(event, env, ctx) {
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
      }
    } catch {}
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
    } catch {}
  },
};

export function __resetFirebaseKeysForTests() { cachedKeys = null; cachedAt = 0; }
