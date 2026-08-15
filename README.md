# Spark Webster Studio — rebuilt architecture

Firebase project: `spark-webster`

Firebase:
- Authentication: Google, GitHub, Microsoft, Email
- Firestore: users, sites, pages, domains, customers, documents, invoices, sales, expenses, products, tasks, projects

Cloudflare:
- A Cloudflare Worker is the secure backend boundary.
- Never put a Cloudflare API token in the HTML.
- Worker secrets should hold privileged Cloudflare credentials.
- The Worker is responsible for authenticated domain, DNS and publishing operations.

The included Worker intentionally does not fake registrar availability, DNS changes, or publishing success. Those are the production integrations to complete with your Cloudflare/registrar account.
