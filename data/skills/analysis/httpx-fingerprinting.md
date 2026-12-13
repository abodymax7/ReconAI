---
name: HTTPX results & technology fingerprinting
description: Interpreting httpx output — status codes, titles, tech stacks, CDN/WAF, redirects, content-length clusters — to profile each live service.
triggers: httpx, webserver, cdn
tools: httpx, nuclei-analysis
always: false
source: ReconAI original
---

Each httpx row gives: final URL, status, title, technologies, server, content length, IP/A records, CNAME,
CDN and redirect location. Use them together.

Status codes:
- **200** with a meaningful title → real app; check if it is a default page (nginx/Apache/IIS welcome, "It works",
  cloud default pages) — those mean an unconfigured or decommissioned vhost.
- **301/302** → follow where it goes: to an SSO/login host (protected app), to another domain (possible
  third-party or acquisition), to `/login` (auth surface), or back to the main site (alias).
- **401** → authentication required (Basic/NTLM/Bearer); the service and its realm are still useful info.
- **403** → something exists but is forbidden: WAF, IP allow-list, or directory without index. High-value
  if the host name suggests internal tooling; plan path discovery rather than ignoring it.
- **404** on the root → API-only or virtual-host specific services; combined with a SaaS CNAME → takeover check.
- **5xx** → broken backend or misrouted host; error pages may leak framework/stack details.

Content-length clustering: many hosts with identical length/title → wildcard, parking, or a shared front
door; treat them as one. An outlier length among siblings deserves a look.

Technology: httpx `-td` uses Wappalyzer-style fingerprints. Treat it as **firm** for well-known products
(WordPress, Jenkins, Grafana, Spring Boot error pages) and **tentative** for generic libraries.
Use nuclei-analysis `tech` templates to confirm and get versions. Versions matter only when confirmed.

CDN/WAF fields: CDN (Cloudflare, Akamai, Fastly, CloudFront) changes how to read results — block pages,
cached responses, identical lengths. An origin host without CDN while siblings have one is notable.

Build a one-line profile per important service:
`host — status, title, stack (+version), auth, CDN/WAF, notable signals → priority & next action`.

Next steps: identified product → nuclei-analysis with `tags=<product>` (+`panels`, `exposures`); login/SSO → note
the auth model for testing; 403 internal tools → nuclei-analysis `misconfig`/`exposures`; app pages → katana crawl.
