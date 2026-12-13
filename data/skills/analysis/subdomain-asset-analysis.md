---
name: Subdomain & asset relationship analysis
description: Reading subfinder/assetfinder output — naming patterns, environments, ownership, wildcard noise and which assets matter.
triggers: subdomain, cname
tools: subfinder, assetfinder
always: false
source: ReconAI original; asset taxonomy and priority ideas informed by elementalsouls/Claude-OSINT (MIT) and mukul975/Anthropic-Cybersecurity-Skills subdomain enumeration (Apache-2.0)
---

What the output is: passive lists of hostnames from certificate transparency, DNS datasets and APIs. Being
listed proves the name existed at some point, not that it is alive or in scope.

Read it in this order:
1. **Group by function** using name tokens: `api, gw, gateway` (APIs) · `auth, sso, login, id, oauth, okta, adfs`
   (identity) · `admin, manage, console, cp, portal` (management) · `dev, stg, staging, uat, qa, test, sandbox,
   preprod, beta, demo` (non-production) · `jenkins, gitlab, jira, grafana, kibana, sonar, nexus, vault, argo`
   (internal tooling) · `vpn, remote, citrix, owa, mail, autodiscover` (remote access) · `cdn, static, assets,
   img, media` (usually static, low value) · `shop, pay, billing, checkout` (money flows).
2. **Find environment pairs**: `app` vs `app-dev` / `dev.app`. Non-production twins often run older code,
   debug settings or weaker auth; they are worth probing if in scope.
3. **Spot patterns**: numbered hosts (`api1..api9`), regional hosts (`eu-`, `us-`), customer/tenant hosts
   (`acme.example.com`) — test one representative, note the pattern, don't treat each as unique.
4. **Ownership**: CNAMEs to SaaS (`*.zendesk.com`, `*.myshopify.com`, `*.azurewebsites.net`, `*.cloudfront.net`,
   `*.herokuapp.com`, `*.github.io`) mean the content is third-party hosted — interesting for takeover checks,
   rarely for application bugs unless the program owns that tenant.
5. **Noise**: wildcard DNS (everything resolves to one IP/page), auto-generated names (hashes, long random
   labels), and mail/infra records with no web service. Flag them and move on.

Decide next steps:
- new names without httpx results → recon request `httpx` (cheap) on the in-scope ones;
- many names but few live → check for non-default ports only on high-value names (httpx `ports`);
- a new apex/root discovered (different registrable domain) → only pursue if it is in the program scope;
- names hinting at takeover (`cname-3rdparty`, 404 on a SaaS CNAME) → `subzy` and nuclei-analysis `takeovers`;
- internal-tooling names that are live → nuclei-analysis `panels` + `tech`.

Report the asset picture as groups with counts and the 3-5 most interesting hosts with reasons.
