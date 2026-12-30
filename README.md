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
- AI Chat: clean message bubbles. The reply is a clearly marked demo reply because no AI service is connected yet.
- Website Builder: edit six sample blocks, change theme and color, preview, view source, export a standalone HTML file, and send a Publish request through the Worker. The preview is an iframe of the exact exported HTML, so it shows the same styles, reveal animations, and smooth scroll as the downloaded file. The "Synthesize Blocks" button uses built-in sample content. No AI service is connected yet.
- Domain Gateway: saves the Cloudflare Worker URL, checks a domain name through the Worker (no fake prices), saves a chosen name to the user profile, and sends an authenticated connection request (Firebase ID token) to the Worker. If no signed-in user or Worker URL exists, the page says so instead of showing fake results.
- Exported sites: pure-CSS responsive template (no Tailwind CDN), Space Grotesk and Plus Jakarta Sans type, glass cards, scroll reveal, and smooth scroll through Lenis from a CDN with a safe fallback.

Cloudflare:
- A Cloudflare Worker (`cloudflare-worker.js`) is the secure backend boundary. Expected routes: `/api/health`, `/api/domains/search`, `/api/domains/connect`, `/api/sites/publish`.
- Never put a Cloudflare API token in the HTML.
- Worker secrets should hold privileged Cloudflare credentials.
- The Worker is responsible for authenticated domain, DNS and publishing operations.

The included Worker intentionally does not fake registrar availability, DNS changes, or publishing success. Those are the production integrations to complete with your Cloudflare/registrar account. Its `Authorization: Bearer` header is not verified yet; add Firebase ID token verification in the Worker before production use.

What is still not connected: a real AI model (chat and "Synthesize Blocks" use sample content) and the Cloudflare/registrar calls inside the Worker.
