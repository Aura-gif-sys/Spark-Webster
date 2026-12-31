# Spark Webster

Spark Webster is a hosted website builder and management platform. It helps teams design, publish, and maintain websites with built-in AI assistance, forms, analytics, domains, and collaboration tools.

Live app: https://spark-webster.pages.dev

## What it does

- Build and preview websites with editable blocks, themes, and responsive layouts.
- Publish sites and manage updates, versions, redirects, and scheduled releases.
- Collect form submissions and review them in an inbox.
- Run A/B tests and track basic analytics.
- Connect custom domains and check domain status.
- Invite team members with role-based access.
- Back up and restore site data.
- Use AI for chat, content edits, image generation, and image alt text.
- Run system health and status checks for administrators.

## Getting started

Spark Webster is a hosted service. To run your own deployment, configure the required cloud services and secrets in your hosting provider, then deploy the app and its API.

Required services include:

- A Firebase project for authentication and user data.
- A Cloudflare account for hosting, storage, and domain features.
- An AI provider for AI features.
- An email provider for notifications and alerts.

Keep all secrets in your hosting provider's secret store. Do not place secrets in client files or commit them to source control.

## Security

Spark Webster uses authenticated API access, role-based permissions, and per-user data ownership. Each request is verified before data is read or changed.

## Support

For questions, setup help, or business inquiries, contact speedke675@gmail.com.

## Rights

Copyright 2026 Spark Webster. All rights reserved.

This project and its documentation are provided for authorized use only. Copying, redistribution, or reuse of the implementation, design, or documentation is not permitted without written permission.