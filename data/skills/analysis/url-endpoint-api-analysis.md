---
name: URL, endpoint & API analysis
description: Classifying crawled/archived/JS/API-doc URLs into endpoints, parameters and API surfaces, and spotting the interesting ones.
triggers: /api/, /v1/, /v2/, swagger, openapi, api-docs, graphql, rest
tools: katana, gospider, apidocs, jsendpoints, waybackurls, gau
always: false
source: ReconAI original (absorbs the earlier "API & JavaScript endpoint analysis" skill); URL triage categories informed by awarexone/Agentic-Bug-Hunter web2-recon (MIT) and mukul975/Anthropic-Cybersecurity-Skills API inventory (Apache-2.0)
---

Normalise first: collapse URLs that differ only by parameter values or numeric IDs into templates
(`/users/{id}/orders?page=`), drop static assets, and group by host. Count templates, not raw URLs.

Classify endpoints:
- **API**: `/api/`, `/v1/..`, `/rest/`, `/graphql`, JSON responses, apidocs output. Note the version scheme;
  older versions next to newer ones are legacy candidates.
- **Auth & identity**: login, register, reset, oauth, callback, sso, saml, token, mfa — map the flow.
- **Object access**: paths or params carrying IDs, UUIDs, emails, usernames → authorization (IDOR) candidates.
- **Data movement**: export, download, report, backup, upload, import, attachment, file → file-handling and
  data-exposure candidates.
- **Server-side fetch / redirect**: url, uri, redirect, next, return, callback, dest, webhook, proxy, image
  parameters → SSRF/open-redirect/CRLF candidates.
- **Admin / internal / debug**: admin, internal, manage, debug, actuator, status, metrics, console.
- **Search & rendering**: q, search, query, message, template, preview, render → injection/XSS candidates.

ReconAI tags (idor, ssrf, redirect, lfi, sqli, xss, admin, api, debug, exposure…) are heuristic hints from names;
confirm with context before relying on them.

API documentation (apidocs output): each documented route with its method and parameters is a precise
test target. Compare documented routes with routes seen in crawls/JS: documented-but-unlinked routes,
admin-tagged operations, and DELETE/PUT/PATCH methods deserve attention. A spec that documents internal or
deprecated operations is itself a disclosure.

Hidden routes from JS (jsendpoints) that never appear in crawls are often the most interesting: they are real
client calls the UI doesn't expose prominently.

Next steps: API without docs → apidocs on the base (it probes common spec paths); dynamic endpoint with no
visible params → arjun; JS-heavy app with few crawled URLs → katana with JS parsing / jsendpoints on its bundles;
promising templates → feed precise URLs into the test plan.
