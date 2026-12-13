---
name: Real-world — secrets in JavaScript and config files
description: Hard-coded credentials (OAuth client secrets, API keys, tokens) in frontend JS or env/config files — how they were found, validated read-only, and judged by triagers.
triggers: client_secret, client_id, api_key, apikey, secret, token, bearer, oauth, env.js, app.js, grant_type, datadog, algolia, hardcoded
tools: secretfinder, jsendpoints
always: false
kind: real-world
classes: information-disclosure, hardcoded-credentials, sensitive-data-exposure
related: 
source: Public disclosures Mars 2307933, DoD 2312609, Semrush 1218754, 1Password 2923061, Reddit 2353237
---

## Pattern
The frontend embeds a credential that should only exist server-side. Typical locations:
- the main bundle (`app.js`, `main.<hash>.js`);
- runtime config (`/env.js`, `/config.js`, `window.__ENV__`);
- source maps;
- internal dashboard bundles that leak through 404/error pages (Semrush listed JS assets on a 404 page).

## Case studies
- **OAuth client secret in JavaScript (anonymized case)**:
  - `app.js` on `accessibility.<domain>` contained `client_id`, `client_secret` and `grant_type: "client_credentials"`.
  - POST to `/oauth/token` returned a Bearer token with `expires_in` 1209600 (14 days).
  - `GET /globalinfo?_format=json` with that token returned internal info.
  - Decoding the JWT showed `scopes: ["authenticated", …]` and the expiry.
  - The password grant was also enabled: a 401 with `invalid_credentials` proved the grant exists, without
    brute forcing.
  - A second client_id in `/env.js` returned `invalid_client` and was reported as such (honest).
  - Outcome: valid and retested as still present, but the host was a CNAME to a vendor's SaaS. The program
    treated it as third-party, later decommissioned it, and closed it as informational and resolved.
  - Lesson: check CNAME ownership before claiming the root cause is the program's code.
- **Mars #2307933**: Datadog API and application keys in a JS file. Proven with a PoC "without exploiting it
  further"; critical, resolved.
- **DoD #2312609**: credentials in JS gave Docker Hub and SonarQube access; critical. Logging into third-party
  accounts goes beyond what most programs want, so prefer the lightest proof.
- **Semrush #1218754**: an internal API token returned internal statistics; medium.
- **1Password #2923061**: an Algolia search-only key was Not Applicable. Public-by-design keys aren't
  vulnerabilities.

## How to test (tools and manual steps)
1. Analysis already ran secretfinder/jsendpoints. Testing adds:
   - ffuf files mode on asset paths for `env.js`, `config.js`, `.map`;
   - nuclei `vulnerabilities` with `tags=exposure,token` on the JS host.
2. Classify the secret (see the Analysis skill "SecretFinder triage"):
   - server secret (client_secret, AWS secret, Datadog app key, DB password);
   - public key (pk_, Algolia search, Maps with referrer restriction);
   - placeholder.
3. Read-only validation in manual_checks, with exact commands:
   - OAuth: token request → decode the JWT (scopes, expiry) → ONE GET to a documented read endpoint.
   - SaaS API keys: the provider's identity or validation endpoint (e.g. Datadog `/api/v1/validate`).
   - Never write, never list customer data in bulk, never log into dashboards.
4. Check the host's ownership (CNAME → vendor?) and the scope table before reporting.

## Report angle
Root cause (credential in frontend) + demonstrated token or read + lifetime and regenerability + who controls
the asset. Fix: move the exchange to the backend, rotate the secret, revoke tokens.
