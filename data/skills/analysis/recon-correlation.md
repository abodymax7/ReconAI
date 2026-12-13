---
name: Recon correlation
description: Connecting results across tools (subdomains → live hosts → URLs → JS → parameters → findings) into a single picture.
triggers:
tools:
always: true
source: ReconAI original; asset-graph and corroboration ideas adapted from elementalsouls/Claude-OSINT osint-methodology (MIT)
---

Think of the data as a graph: **root → subdomain → live service → endpoint → parameter → finding**, with
technology, CDN/WAF, CNAME and source-tool as attributes. Correlate along these edges.

Join keys and what they reveal:
- **Host**: subdomain (subfinder/assetfinder) ⇄ live result (httpx) ⇄ URLs (katana, gospider, gau,
  waybackurls) ⇄ findings. A subdomain with no live result may be internal-only, dead, or on a non-default
  port — not necessarily unimportant. A live host with no URLs means the crawl never reached it.
- **Path/endpoint**: the same path seen by a crawler (alive now) and only in archives (historical) tells you
  whether an endpoint still exists. Paths from JS (jsendpoints) that never appear in crawls are hidden/unlinked
  routes — high value.
- **Parameter**: one parameter name appearing across many endpoints (e.g. `redirect`, `id`, `file`) suggests a
  shared backend handler; test one representative endpoint first.
- **Technology**: the same stack/version across several hosts (httpx tech, nuclei-analysis tech templates,
  retirejs libraries) means one confirmed issue may apply to all of them; one host on an older version than
  its siblings is a priority target.
- **Ownership**: CNAMEs and IPs shared across hosts reveal which assets sit on the same infrastructure,
  which are third-party SaaS (usually out of scope for impact), and which are self-hosted.
- **Time**: archived URLs with old API versions (`/v1/`) next to live `/v2/` suggest legacy endpoints may still
  answer.

Correlation patterns worth calling out explicitly:
- JS bundle references `api.example.com/internal/...` + that host is live + httpx shows 401/403 → an
  authenticated API surface whose routes you already know.
- SecretFinder key in JS + the key's service is actually used by the app (endpoint calls it) → more likely a
  real, active credential than a stale string.
- Exposed panel (nuclei-analysis) + default/old version (httpx/tech) + no WAF → strong candidate.
- CORS reflection on an endpoint that returns user data and uses cookies → real impact; on a static or
  public endpoint → informational.
- GraphQL introspection + mutations touching users/roles → plan authorization-focused manual checks.
- A dev/staging hostname serving the same app as production, but with debug output or older libraries.

Write correlations as short, cited statements ("api-dev.example.com runs the same Next.js build as app.example.com
but exposes /_next/data with debug=true (katana, nuclei-analysis)"), each with a confidence level.
