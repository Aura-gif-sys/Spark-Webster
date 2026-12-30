# Spark Webster Studio — rebuilt architecture

Single app entry: `index.html` (static file, no build step).

Firebase project: `spark-webster`

Firebase:
- Authentication: Google, GitHub, Microsoft, Email
- Firestore: users, sites, pages, domains, customers, documents, invoices, sales, expenses, products, tasks, projects

`index.html` contains:
- Sign-in screen with Google, GitHub, Microsoft and Email, built on Firebase SDK 11.10.0. The old demo profile cards are removed; every sign-in is a real Firebase account.
- Workspace views: AI Chat, Website Builder, Domain Gateway, Firestore Mapping, Compliance.
- Design and motion layer: dark glass panels, aurora and grid background, film grain, cursor halo, scroll progress bar, animated view changes, and smooth (Lenis-style) wheel scrolling inside every scroll panel. Motion turns off when the system asks for reduced motion.
- AI Chat: clean message bubbles. Replies come from a real AI model through the Worker. The chat keeps a short history for follow-up questions. If AI is not set up, the chat says so and links to the Worker URL field.
- Website Builder: edit six blocks, change theme and color, preview, view source, export a standalone HTML file, and send a Publish request through the Worker. The preview is an iframe of the exact exported HTML, so it shows the same styles, reveal animations, and smooth scroll as the downloaded file. "Synthesize Blocks" asks the Worker's AI model for the site copy (brand name, hero, features, pricing, products, footer) as JSON, then writes it into the blocks with the theme and color you picked. If AI is not set up, it shows an error instead of sample content.
- Domain Gateway: saves the Cloudflare Worker URL, checks a domain name through the Worker (no fake prices), saves a chosen name to the user profile, and sends an authenticated connection request (Firebase ID token) to the Worker. If no signed-in user or Worker URL exists, the page says so instead of showing fake results.
- Exported sites: pure-CSS responsive template (no Tailwind CDN), Space Grotesk and Plus Jakarta Sans type, glass cards, scroll reveal, and smooth scroll through Lenis from a CDN with a safe fallback.

Cloudflare:
- A Cloudflare Worker (`cloudflare-worker.js`) is the secure backend boundary. Routes: `/api/health`, `/api/ai/chat`, `/api/domains/search`, `/api/domains/connect`, `/api/sites/publish`.
- Never put a Cloudflare API token or an AI API key in the HTML.
- Worker secrets should hold privileged Cloudflare credentials and the AI key.
- The Worker is responsible for authenticated domain, DNS, publishing and AI calls.

AI setup (Worker -> Settings -> Variables):
- `AI_API_KEY`: your AI provider's API key (a BytePlus ModelArk key also works).
- `AI_BASE_URL`: the full OpenAI-compatible chat completions URL from your provider's docs.
- `AI_MODEL`: the model ID from your provider.
- `ALLOWED_ORIGIN` (optional): your site origin, for CORS.

The Worker sends `{messages, temperature, max_tokens}` to `AI_BASE_URL` with `Authorization: Bearer AI_API_KEY`, and returns `{text}`. The key never goes to the browser. To use AI, the user must sign in and save the Worker URL in Domain Gateway. `/api/health` reports `ai: true` when all three AI settings exist.

The included Worker intentionally does not fake registrar availability, DNS changes, or publishing success. Those are the production integrations to complete with your Cloudflare/registrar account. Its `Authorization: Bearer` header is not verified yet; add Firebase ID token verification in the Worker before production use.

Free AI providers (no credit card): the Worker is provider-agnostic. Recommended: Google AI Studio.
- `AI_API_KEY`: key from aistudio.google.com/apikey
- `AI_BASE_URL`: https://generativelanguage.googleapis.com/v1beta/openai/chat/completions
- `AI_MODEL`: gemini-3.5-flash-lite
Other free options: Groq (api.groq.com/openai/v1/chat/completions, model llama-3.3-70b-versatile, key at console.groq.com/keys) and OpenRouter (openrouter.ai/api/v1/chat/completions, a model ending in :free, key at openrouter.ai/keys).

What is still not connected: the Cloudflare/registrar calls inside the Worker. AI chat and "Synthesize Blocks" work as soon as the Worker has the three AI settings.
