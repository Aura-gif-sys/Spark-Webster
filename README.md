# Spark Webster Studio — rebuilt architecture

Single app entry: `index.html` (static file, no build step).

Firebase project: `spark-webster`

Firebase:
- Authentication: Google, GitHub, Microsoft, Email
- Firestore: users, sites, pages, domains, customers, documents, invoices, sales, expenses, products, tasks, projects

`index.html` contains:
- Sign-in screen with Google, GitHub, Microsoft and Email, built on Firebase SDK 11.10.0.
- Workspace views: AI Chat, Website Builder, Domain Gateway, Firestore Mapping, Compliance.
- Website Builder: edit sample blocks, change theme and color, preview, view source, export a standalone HTML file. The "Synthesize Blocks" button uses built-in sample content. No AI service is connected yet.
- Domain Gateway: saves the Cloudflare Worker URL and sends authenticated requests (Firebase ID token) to the Worker.

Cloudflare:
- A Cloudflare Worker (`cloudflare-worker.js`) is the secure backend boundary.
- Never put a Cloudflare API token in the HTML.
- Worker secrets should hold privileged Cloudflare credentials.
- The Worker is responsible for authenticated domain, DNS and publishing operations.

The included Worker intentionally does not fake registrar availability, DNS changes, or publishing success. Those are the production integrations to complete with your Cloudflare/registrar account. Its `Authorization: Bearer` header is not verified yet; add Firebase ID token verification in the Worker before production use.
