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
      return json({ok:true, service:"spark-webster-cloudflare-api"},200,cors);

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
