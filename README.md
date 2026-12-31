# Webster

Webster is an AI website builder. The front end is one static file, `index.html`. The backend is a Cloudflare Worker, `cloudflare-worker.js`.

- App: https://spark-webster.pages.dev
- Worker: https://spark-webster.sparkx.workers.dev
- Firebase project: `spark-webster`

## Stack

- Front end: static `index.html` with Firebase SDK 11.10.0. There is no build step.
- Sign-in: Firebase Authentication with Google, GitHub, Microsoft, and Email.
- Data: Firestore for workspace records, Worker KV for site data, R2 for images, and the Cache API for published sites.
- Hosting: Cloudflare Pages for the app and Cloudflare Workers for the API.
- Cron: one trigger each minute for schedules and one trigger every 6 hours for uptime checks.

`index.html` contains the sign-in screen, the workspace views, and the design and motion layer. Motion turns off when the system asks for reduced motion.

## App features

### Builder and publishing

- Edit site blocks, theme, and color. Preview the exact exported HTML, view the source, and export a standalone file.
- Ask the AI to write site blocks with "Synthesize Blocks".
- Use autosave with a status badge, restore a saved draft, rename a site, and keep a stable site id when the name changes.
- Add and remove extra pages. A/B tests and redirects apply to the home page; extra pages keep working.
- Run the pre-publish checklist for page title, meta description, and image alt text. You can fix the items, go live anyway, or cancel.
- Redirect old paths, schedule a future publish, check site uptime, edit SEO fields, preview on a phone, find broken links, create share links, and restore past versions.
- Export clean HTML with pure CSS, responsive layout, and reveal animations.

### Forms inbox

- Each published site can show a form. Submissions go to the Worker.
- The inbox has Inbox and Spam tabs and delivery badges: Sent, Failed, and Not sent.
- You can resend a submission, mark it as spam or not spam, and delete it.
- The Worker can send a webhook and an email notification when a form is submitted.

### A/B tests

- Start an A/B test with 2 to 4 named variants. Stop the test when you are done.
- A cookie picks the variant for each visitor. The Worker counts views and form sends for each variant.

### Team

- Site roles are owner, editor, and viewer. Owners and editors can write. Viewers can read only.
- Owners can invite people by email. An invite link expires after 7 days.
- The first signed-in user to touch an unowned site record claims it. Other users cannot take it over.

### Backup and restore

- Download a JSON backup of a site.
- Restore a backup to replace the site draft, pages, redirects, A/B variants, schedule, and published HTML.
- A restore keeps A/B variants only when they are 2 to 4 named strings.

### Domains

- Search for a domain through the Cloudflare Registrar API. The Worker never makes up prices.
- Connect a custom domain. The Worker adds a CNAME record and a Worker route, then maps the domain to the site.
- Show domain status: mapped or not, DNS record details, live check, and the last connection result.
- Buy a domain through the Cloudflare Registrar API. A purchase needs the exact domain name as confirmation, and it charges the Cloudflare account.

### System status

- Admins can see the last cron run for each job and the most recent errors.
- A failed cron job and Worker errors can send an alert email when Resend is set up.

### AI chat

- Chat keeps a short history for follow-up questions.
- Replies come from a real AI model through the Worker. If AI is not set up, the app says so and links to the Worker URL field.
- The Worker also supports AI page edits, image alt text, and image generation.

## Security and ownership

- Every Worker API call needs a Firebase ID token, including `/api/health`. Without a token, the Worker returns 401.
- The Worker checks the Firebase token signature with Google's public keys.
- KV records such as `owner:site:<siteId>` hold the owner. Team roles live in `team:<siteId>`.
- Published sites use a cache with a generation key. A publish or restore bumps the key, so visitors see the new site.
- The Worker does not fake registrar checks, DNS changes, email delivery, or publish success. A failed third-party call returns an error or a failed status.

## Worker API

All routes are under the Worker origin and need a Firebase ID token.

- Health and AI: `GET /api/health`, `POST /api/ai/chat`, `POST /api/ai/edit`, `POST /api/ai/alttext`, `POST /api/ai/image`, `POST /api/import/url`.
- Sites: `POST /api/sites/publish`, `GET /api/sites/status`, `GET|POST|DELETE /api/sites/draft`, `GET /api/sites/list`, `POST /api/sites/rename`, `GET /api/sites/backup`, `POST /api/sites/restore`, `GET /api/sites/version`, `GET /api/sites/versions`, `POST /api/sites/rollback`, `GET|POST|DELETE /api/sites/schedule`, `GET|POST|DELETE /api/sites/ab`, `POST /api/share/create`.
- Pages: `GET|POST|DELETE /api/pages`, `GET /api/page`.
- Forms: `POST /api/forms/submit`, `GET /api/forms/list`, `POST /api/forms/resend`, `POST /api/forms/spam`, `DELETE /api/forms`.
- Analytics, uptime, redirects, and images: `POST /api/analytics`, `GET /api/analytics/summary`, `GET /api/uptime/check`, `GET|POST|DELETE /api/redirects`, `POST /api/images/upload`.
- Team: `GET|DELETE /api/team`, `POST /api/team/invite`, `POST /api/team/accept`.
- Domains: `GET /api/domains/search`, `POST /api/domains/connect`, `GET /api/domains/status`, `POST /api/domains/buy`, `GET /api/domains/order`.
- Admin: `GET /api/admin/status`.

## Worker secrets and variables

Set secrets with `npx wrangler secret put NAME`. Put plain variables in `wrangler.toml` under `[vars]` or in the Cloudflare dashboard. Never put a token or key in `index.html` or commit it to Git.

### Secrets

| Name | Used for | Notes |
|---|---|---|
| `AI_API_KEY` | AI chat, edits, block synthesis, alt text, and images | Provider API key. |
| `AI_BASE_URL` | AI requests | Full OpenAI-compatible chat completions URL. |
| `AI_MODEL` | AI requests | Model ID from the provider. |
| `ALLOWED_ORIGIN` | CORS and team invite links | Use `https://spark-webster.pages.dev`. |
| `CF_API_TOKEN` | Domains | Needs DNS edit and Workers Routes edit for custom domains. Needs Registrar access for domain search and purchase. One combined token works for both. |
| `RESEND_API_KEY` | Email | Sends team invites, form notifications, and alert emails. |

### Variables

| Name | Used for | Notes |
|---|---|---|
| `CF_ACCOUNT_ID` | Domain search and purchase | Cloudflare account id. |
| `CF_ZONE_ID` | Domain connect and status | Zone that holds the custom domain. One Worker uses one zone. |
| `WORKER_TARGET` | Domain connect | Optional. Default: `spark-webster.sparkx.workers.dev`. |
| `WORKER_NAME` | Domain connect | Optional. Default: `spark-webster`. |
| `RESEND_FROM` | Email sender | Optional. Default: `Webster <onboarding@resend.dev>`. Verify a domain in Resend to send to other people. |
| `NOTIFY_EMAIL` or `OWNER_EMAIL` | Form submission notifications | Owner email address. |
| `ALERT_EMAIL` | Cron and error alerts | Falls back to `NOTIFY_EMAIL` or `OWNER_EMAIL`. |
| `ADMIN_UIDS` or `ADMIN_EMAILS` | System status | Comma-separated Firebase UIDs or sign-in emails. At least one is needed for `/api/admin/status`. |

The Worker also accepts the names `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ZONE_ID`, and `CLOUDFLARE_ACCOUNT_ID` as fallbacks.

Domain purchase also needs a billing profile and a default registrant contact in the Cloudflare account. Custom domains must be in the zone set by `CF_ZONE_ID`.

## AI setup

The Worker sends `{messages, temperature, max_tokens}` to `AI_BASE_URL` with `Authorization: Bearer AI_API_KEY` and returns `{text}`. `/api/health` reports `ai: true` when `AI_API_KEY`, `AI_BASE_URL`, and `AI_MODEL` are set.

Free AI providers with no credit card:

- Google AI Studio: `https://generativelanguage.googleapis.com/v1beta/openai/chat/completions`, model `gemini-3.5-flash-lite`, key from https://aistudio.google.com/apikey
- Groq: `https://api.groq.com/openai/v1/chat/completions`, model `llama-3.3-70b-versatile`, key from https://console.groq.com/keys
- OpenRouter: `https://openrouter.ai/api/v1/chat/completions`, pick a model ending in `:free`, key from https://openrouter.ai/keys

## Tests and deploy

Run the Worker tests from the `spark-webster` folder:

```bash
node --test tests/worker.test.mjs tests/features.test.mjs
```

The GitHub workflow in `.github/workflows/deploy.yml` runs both test files and checks the inline scripts. On a push to `main`, it deploys Pages and the Worker. Pull requests run tests only. The workflow needs the `CLOUDFLARE_API_TOKEN` GitHub secret.

Manual deploy:

```bash
npx wrangler deploy
npx wrangler pages deploy . --project-name spark-webster --branch main
```

## Current limits

- Email delivery stays off until `RESEND_API_KEY` is set. With the default sender, Resend only sends to the Resend account owner. Verify a domain for other recipients.
- Domain search and purchase stay off until `CF_API_TOKEN` has Registrar permission.
- A custom domain works only when its zone is in Cloudflare and matches `CF_ZONE_ID`. For an existing site on the zone root, use a subdomain.
- Tests use mocks. They do not call Cloudflare, Resend, or a real AI provider.
