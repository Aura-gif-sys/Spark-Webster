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
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cors = {
      "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN || "*",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
    };
    if (request.method === "OPTIONS") return new Response(null, {headers: cors});

    const auth = request.headers.get("Authorization") || "";
    if (!auth.startsWith("Bearer ")) return json({error:"Unauthorized"},401,cors);

    if (url.pathname === "/api/health")
      return json({ok:true, service:"spark-webster-cloudflare-api", ai: !!(env.AI_API_KEY || env.ARK_API_KEY) && !!env.AI_BASE_URL && !!env.AI_MODEL},200,cors);

    if (url.pathname === "/api/ai/chat" && request.method === "POST") {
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

      const payload = {model, messages, stream:false};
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
      return json({query, results:[], message:"Connect a domain registrar/Cloudflare Registrar integration before claiming availability."},200,cors);
    }

    if (url.pathname === "/api/domains/connect" && request.method === "POST") {
      const body = await request.json();
      if (!body.domain) return json({error:"domain is required"},400,cors);
      return json({ok:true,domain:body.domain,message:"Domain connection request accepted."},200,cors);
    }

    if (url.pathname === "/api/sites/publish" && request.method === "POST") {
      const body = await request.json();
      if (!body.siteId || !body.domain) return json({error:"siteId and domain are required"},400,cors);
      return json({ok:true,status:"queued",siteId:body.siteId,domain:body.domain,message:"Publishing pipeline accepted."},202,cors);
    }

    return json({error:"Not found"},404,cors);
  }
};
function json(data,status,cors){
  return new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json",...cors}});
}
