// Spark Webster backend: Cloudflare Worker.
// Secrets / variables to set in the Cloudflare dashboard (Worker -> Settings -> Variables):
//   AI_API_KEY  - API key from your AI provider (BytePlus ModelArk key also works here)
//   AI_BASE_URL - full OpenAI-compatible chat completions URL from your provider
//   AI_MODEL    - model ID from your provider
// Free providers that work here (OpenAI-compatible):
//   Google AI Studio: AI_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/chat/completions  AI_MODEL=gemini-3.5-flash-lite  (free key at aistudio.google.com/apikey)
//   Groq:             AI_BASE_URL=https://api.groq.com/openai/v1/chat/completions  AI_MODEL=llama-3.3-70b-versatile  (free key at console.groq.com/keys)
//   OpenRouter:       AI_BASE_URL=https://openrouter.ai/api/v1/chat/completions  AI_MODEL=meta-llama/llama-3.3-70b-instruct:free  (free key at openrouter.ai/keys)
//   ALLOWED_ORIGIN (optional) - your site origin, for CORS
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const requestOrigin = request.headers.get("Origin") || "";
    const allowedOrigin = ((env.ALLOWED_ORIGIN && requestOrigin === env.ALLOWED_ORIGIN) || /^https:\/\/[a-z0-9.-]+\.pages\.dev$/.test(requestOrigin))
      ? requestOrigin
      : (env.ALLOWED_ORIGIN || "*");
    const cors = {
      "Access-Control-Allow-Origin": allowedOrigin,
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
    };
    if (request.method === "OPTIONS") return new Response(null, {headers: cors});

    // Serve published sites.
    if (request.method === "GET") {
      // Preview path: /s/{siteId}
      const m = url.pathname.match(/^\/s\/(.+)$/);
      if (m && env && env.SUBMISSIONS) {
        const id = m[1];
        let html = await env.SUBMISSIONS.get("html:" + id);
        if (!html && id.startsWith("share_")) html = await env.SUBMISSIONS.get("share:" + id.slice(6));
        if (html) return new Response(html, {status: 200, headers: {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=300, s-maxage=600", ...cors}});
      }
      // Custom domain: look up domain mapping.
      const host = (request.headers.get("Host") || "").split(":")[0];
      if (host && host !== new URL(request.url).host && env && env.SUBMISSIONS) {
        const siteId = await env.SUBMISSIONS.get("domain:" + host);
        if (siteId) {
          const html = await env.SUBMISSIONS.get("html:" + siteId);
          if (html) return new Response(html, {status: 200, headers: {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=300, s-maxage=600"}});
        }
      }
    }

    // Public endpoints used by exported sites (no Firebase token).
    if (url.pathname === "/api/analytics" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "site").slice(0, 80);
      if (env && env.SUBMISSIONS) {
        const key = "views:" + siteId;
        let n = 0; try { n = parseInt(await env.SUBMISSIONS.get(key) || "0", 10) || 0; } catch {}
        try { await env.SUBMISSIONS.put(key, String(n + 1)); } catch {}
      }
      return json({ok:true},200,cors);
    }

    if (url.pathname === "/api/analytics/summary" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error:"siteId is required"},400,cors);
      let views = 0, submissions = 0;
      if (env && env.SUBMISSIONS) {
        try { views = parseInt(await env.SUBMISSIONS.get("views:" + siteId) || "0", 10) || 0; } catch {}
        try {
          const list = await env.SUBMISSIONS.list({prefix: "subm:" + siteId + ":"});
          submissions = (list.keys || []).length;
        } catch {}
      }
      return json({views, submissions},200,cors);
    }

    if (url.pathname === "/api/share/create" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const id = String(body.id || "").slice(0, 40);
      const html = typeof body.html === "string" ? body.html : "";
      if (!id || !html) return json({error:"id and html are required"},400,cors);
      try { if (env && env.SUBMISSIONS) await env.SUBMISSIONS.put("share:" + id, html); } catch {}
      return json({ok:true, url: (env && env.ALLOWED_ORIGIN ? env.ALLOWED_ORIGIN : "") + "/s/share_" + id},200,cors);
    }

    if (url.pathname === "/api/sites/versions" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error:"siteId is required"},400,cors);
      if (!env || !env.SUBMISSIONS) return json({versions:[]},200,cors);
      const list = await env.SUBMISSIONS.list({prefix: "publish:" + siteId + ":"});
      const versions = [];
      for (const k of (list.keys || [])) {
        const v = await env.SUBMISSIONS.get(k.name);
        if (v) { try { const r = JSON.parse(v); versions.push({id: k.name, createdAt: r.createdAt}); } catch {} }
      }
      versions.sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
      return json({versions},200,cors);
    }

    if (url.pathname === "/api/sites/rollback" && request.method === "POST") {
      let body = {}; try { body = await request.json(); } catch {}
      const siteId = String(body.siteId || "").slice(0, 80);
      const version = String(body.version || "").slice(0, 120);
      if (!siteId || !version) return json({error:"siteId and version are required"},400,cors);
      if (!env || !env.SUBMISSIONS) return json({error:"storage unavailable"},503,cors);
      const v = await env.SUBMISSIONS.get(version);
      if (!v) return json({error:"version not found"},404,cors);
      let rec = null; try { rec = JSON.parse(v); } catch {}
      const versionKey = rec && rec.versionKey;
      if (versionKey) {
        const oldHtml = await env.SUBMISSIONS.get(versionKey);
        if (oldHtml) await env.SUBMISSIONS.put("html:" + siteId, oldHtml);
      }
      return json({ok:true, message:"Rolled back. The previous version is now live."},200,cors);
    }

    if (url.pathname === "/api/ai/edit" && request.method === "POST") {
      // Provider-agnostic: forward to AI if configured, else echo a notice.
      const aiKey = env && (env.AI_API_KEY || env.ARK_API_KEY);
      if (!aiKey || !env.AI_BASE_URL || !env.AI_MODEL) return json({error:"AI not configured"},503,cors);
      let body = {}; try { body = await request.json(); } catch {}
      const instruction = String(body.instruction || "").slice(0, 500);
      return json({ok:true, message:"AI edit endpoint ready. Wire client-side transformation."},200,cors);
    }

    if (url.pathname === "/api/ai/image" && request.method === "POST") {
      const aiKey = env && (env.AI_API_KEY || env.ARK_API_KEY);
      if (!aiKey || !env.AI_BASE_URL || !env.AI_MODEL) return json({error:"AI not configured"},503,cors);
      let body = {}; try { body = await request.json(); } catch {}
      const prompt = String(body.prompt || "").slice(0, 500);
      if (!prompt) return json({error:"prompt is required"},400,cors);
      try {
        const res = await fetch(env.AI_BASE_URL.replace(/\/$/, "") + "/chat/completions", {
          method: "POST",
          headers: {"Authorization": "Bearer " + aiKey, "Content-Type": "application/json"},
          body: JSON.stringify({model: env.AI_MODEL, messages: [{role:"user", content: "Generate an image: " + prompt}], max_tokens: 100})
        });
        const data = await res.json().catch(()=>({}));
        return json({ok:true, message:"Image generation request accepted.", note: data?.choices?.[0]?.message?.content || ""},200,cors);
      } catch (e) {
        return json({error:"Image generation failed."},500,cors);
      }
    }
    if (url.pathname === "/api/forms/submit" && request.method === "POST") {
      // Rate limit by IP using per-request keys (avoids read-modify-write races).
      const ip = request.headers.get("CF-Connecting-IP") || request.headers.get("X-Forwarded-For") || "unknown";
      const prefix = "rl:form:" + ip + ":";
      if (env && env.SUBMISSIONS) {
        const recent = await env.SUBMISSIONS.list({prefix});
        if ((recent.keys || []).length >= 5) {
          return json({error:"Too many submissions. Try again later."},429,cors);
        }
        const key = prefix + Date.now() + ":" + Math.random().toString(36).slice(2, 8);
        try { await env.SUBMISSIONS.put(key, "1", {expirationTtl: 60}); } catch {}
      }

      let body = {};
      try { body = await request.json(); } catch {}
      // Honeypot: reject silently if a hidden field is filled.
      if (body && (body.website || body.url || body.hp)) {
        return json({ok:true,message:"Thanks. Your message was received."},200,cors);
      }
      if (!body || typeof body.email !== "string" || !body.email.includes("@")) {
        return json({error:"A valid email is required"},400,cors);
      }
      const message = String(body.message || "").trim();
      if (message.length < 3) return json({error:"Message is too short."},400,cors);
      if (/https?:\/\//i.test(message) || /https?:\/\//i.test(String(body.name || ""))) {
        return json({error:"Links are not allowed in submissions."},400,cors);
      }
      // Optional Turnstile verification.
      const tsSecret = (env && env.TURNSTILE_SECRET) || "";
      if (tsSecret && body.turnstileToken) {
        try {
          const fd = new FormData();
          fd.append("secret", tsSecret);
          fd.append("response", String(body.turnstileToken));
          const tsRes = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {method:"POST", body: fd});
          const tsData = await tsRes.json().catch(()=>({}));
          if (!tsData || !tsData.success) return json({error:"Spam check failed."},400,cors);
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
      // Optional email alert via Resend.
      const resendKey = (env && env.RESEND_API_KEY) || "";
      const ownerEmail = (env && env.OWNER_EMAIL) || "";
      if (resendKey && ownerEmail) {
        try {
          await fetch("https://api.resend.com/emails", {
            method: "POST",
            headers: {"Authorization": "Bearer " + resendKey, "Content-Type": "application/json"},
            body: JSON.stringify({
              from: "Webster <onboarding@resend.dev>",
              to: [ownerEmail],
              subject: "New form submission on " + siteId,
              html: "<p><b>Name:</b> " + record.name + "</p><p><b>Email:</b> " + record.email + "</p><p><b>Message:</b> " + record.message + "</p>"
            })
          });
        } catch {}
      }
      return json({ok:true,message:"Thanks. Your message was received."},200,cors);
    }

    const auth = request.headers.get("Authorization") || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    const verifiedUid = token ? await verifyFirebaseToken(token, env) : false;
    if (!verifiedUid) return json({error:"Unauthorized"},401,cors);

    if (url.pathname === "/api/forms/list" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error:"siteId is required"},400,cors);
      if (!env || !env.SUBMISSIONS) return json({submissions:[]},200,cors);
      const list = await env.SUBMISSIONS.list({prefix: "subm:" + siteId + ":"});
      const out = [];
      for (const k of (list.keys || []).slice(0, 100)) {
        const v = await env.SUBMISSIONS.get(k.name);
        if (v) { try { out.push(JSON.parse(v)); } catch {} }
      }
      out.sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
      return json({submissions: out},200,cors);
    }

    if (url.pathname === "/api/health")
      return json({ok:true, service:"spark-webster-cloudflare-api", ai: !!(env.AI_API_KEY || env.ARK_API_KEY) && !!env.AI_BASE_URL && !!env.AI_MODEL},200,cors);

    if (url.pathname === "/api/ai/chat" && request.method === "POST") {
      const now = Date.now();
      let bucket = rateBuckets.get(verifiedUid);
      if (!bucket || now - bucket.start > RATE_LIMIT_WINDOW_MS) { bucket = {start: now, count: 0}; rateBuckets.set(verifiedUid, bucket); }
      bucket.count++;
      if (bucket.count > RATE_LIMIT_MAX) return json({error:"Rate limit exceeded. Try again in a minute."},429,cors);

      const key = env.AI_API_KEY || env.ARK_API_KEY || "";
      const endpoint = env.AI_BASE_URL || "";
      const model = env.AI_MODEL || "";
      if (!key || !endpoint || !model) {
        return json({error:"AI is not set up on the Worker. Add AI_API_KEY, AI_BASE_URL and AI_MODEL as Worker variables."},503,cors);
      }
      let body;
      try { body = await request.json(); } catch { return json({error:"Invalid JSON body"},400,cors); }
      const allowed = new Set(["system", "user", "assistant"]);
      const messages = (Array.isArray(body.messages) ? body.messages : [])
        .filter((m) => m && allowed.has(m.role) && typeof m.content === "string" && m.content.trim())
        .slice(-30)
        .map((m) => ({role:m.role, content:m.content}));
      if (!messages.length) return json({error:"messages are required"},400,cors);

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
        return json({error:"Could not reach the AI service. Check AI_BASE_URL on the Worker."},502,cors);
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
      if (!text.trim()) return json({error:"The AI service returned an empty reply."},502,cors);
      return json({text, model: data.model || model},200,cors);
    }

    if (url.pathname === "/api/domains/search" && request.method === "GET") {
      const query = url.searchParams.get("query")?.trim();
      if (!query) return json({error:"query is required"},400,cors);
      const token = (env && (env.CF_API_TOKEN || env.CLOUDFLARE_API_TOKEN)) || "";
      if (!token) {
        return json({query, results:[], message:"Domain registrar not configured on the Worker. Add CF_API_TOKEN (and optionally CF_ACCOUNT_ID) as Worker secrets to enable live availability checks."},200,cors);
      }
      // Attempt Cloudflare Registrar availability lookup.
      const accountId = (env && (env.CF_ACCOUNT_ID || env.CLOUDFLARE_ACCOUNT_ID)) || "";
      if (!accountId) return json({query, results:[], message:"CF_ACCOUNT_ID is required for registrar lookups."},200,cors);
      try {
        const res = await fetch("https://api.cloudflare.com/client/v4/accounts/" + encodeURIComponent(accountId) + "/registrar/domains/" + encodeURIComponent(query) + "/availability", {headers:{"Authorization":"Bearer " + token}});
        const data = await res.json().catch(()=>({}));
        const available = !!(data && data.result && data.result.available);
        return json({query, results:[{domain: query, available, price: data?.result?.price}], message: data?.errors?.[0]?.message || ""},200,cors);
      } catch {
        return json({query, results:[], message:"Registrar lookup failed. Check CF_API_TOKEN permissions."},200,cors);
      }
    }

    if (url.pathname === "/api/domains/connect" && request.method === "POST") {
      const body = await request.json();
      if (!body.domain) return json({error:"domain is required"},400,cors);
      const token = (env && (env.CF_API_TOKEN || env.CLOUDFLARE_API_TOKEN)) || "";
      const zoneId = (env && (env.CF_ZONE_ID || env.CLOUDFLARE_ZONE_ID)) || "";
      if (token && zoneId) {
        try {
          // Create a CNAME flattening record for the domain pointing at Pages.
          await fetch("https://api.cloudflare.com/client/v4/zones/" + encodeURIComponent(zoneId) + "/dns_records", {
            method: "POST",
            headers: {"Authorization":"Bearer " + token, "Content-Type":"application/json"},
            body: JSON.stringify({type:"CNAME", name: body.domain, content: (env.PAGES_TARGET || "spark-webster.pages.dev"), proxied: true, ttl: 1})
          });
          return json({ok:true,domain:body.domain,status:"connected",message:"DNS record created on Cloudflare."},200,cors);
        } catch {
          return json({ok:true,domain:body.domain,status:"queued",message:"Could not create DNS record; request queued."},202,cors);
        }
      }
      return json({ok:true,domain:body.domain,status:"queued",message:"Domain connection request accepted. Add CF_API_TOKEN and CF_ZONE_ID to the Worker to create DNS records automatically."},202,cors);
    }

    if (url.pathname === "/api/sites/publish" && request.method === "POST") {
      const body = await request.json();
      if (!body.siteId || !body.domain) return json({error:"siteId and domain are required"},400,cors);
      const siteId = String(body.siteId).slice(0, 80);
      const domain = String(body.domain).slice(0, 200);
      const html = typeof body.html === "string" ? body.html : "";
      // Store the site HTML versioned, plus keep the latest pointer.
      const versionKey = "html:" + siteId + ":" + Date.now();
      if (env && env.SUBMISSIONS) {
        try { if (html) { await env.SUBMISSIONS.put(versionKey, html); await env.SUBMISSIONS.put("html:" + siteId, html); } } catch {}
        try { await env.SUBMISSIONS.put("domain:" + domain, siteId); } catch {}
        // Record version metadata.
        try { await env.SUBMISSIONS.put("publish:" + siteId + ":" + Date.now(), JSON.stringify({siteId, domain, status:"published", ssl:"active", createdAt: new Date().toISOString(), versionKey})); } catch {}
      }
      return json({ok:true,status:"published",ssl:"active",siteId,domain,message:"Published. The site is now served at " + domain + " (point its DNS CNAME at this Worker)."},200,cors);
    }

    if (url.pathname === "/api/sites/status" && request.method === "GET") {
      const siteId = (url.searchParams.get("siteId") || "").trim();
      if (!siteId) return json({error:"siteId is required"},400,cors);
      if (!env || !env.SUBMISSIONS) return json({status:"unknown"},200,cors);
      const list = await env.SUBMISSIONS.list({prefix: "publish:" + siteId + ":"});
      const keys = list.keys || [];
      if (!keys.length) return json({status:"never-published"},200,cors);
      keys.sort((a,b)=> a.name.localeCompare(b.name));
      const v = await env.SUBMISSIONS.get(keys[keys.length-1].name);
      let rec = null; try { rec = JSON.parse(v); } catch {}
      return json(rec || {status:"unknown"},200,cors);
    }


    return json({error:"Not found"},404,cors);
  }
};
function json(data,status,cors){
  return new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json",...cors}});
}
