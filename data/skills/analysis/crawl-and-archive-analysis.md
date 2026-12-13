---
name: Crawling results, archived URLs & endpoint discovery
description: Judging crawler coverage and mining historical URLs (wayback/gau) for forgotten endpoints, parameters and leaks.
triggers: wayback, archive
tools: katana, gospider, waybackurls, gau
always: false
source: ReconAI original
---

Crawlers (katana, gospider) show what is **reachable now** from linked pages and JS; archives (waybackurls,
gau) show what **existed at some point**. The difference is where forgotten surface hides.

Coverage check (is the map complete enough?):
- a live app with very few crawled URLs → login wall, JavaScript-rendered SPA, or crawl limits. Look at the
  title/tech: SPA frameworks (React, Angular, Vue, Next.js) need JS analysis (jsendpoints) more than deeper
  crawling.
- crawl stuck on one host while siblings have none → request crawls only for high-priority siblings.
- many 3xx to a login page → the unauthenticated surface is small; focus on auth flows and public APIs.

Archive mining:
- **old API versions** (`/v1/`) and **removed paths** that may still answer → good recon-to-test bridge;
  confirm liveness before testing (a crawl or httpx on the exact URL, or an ffuf test of the path family).
- **sensitive parameters in URLs** (token, key, session, password, signature, code) → possible credential or
  session leakage; note whether the value looks live and whether the endpoint still exists.
- **file types**: `.json, .xml, .txt, .log, .bak, .sql, .zip, .config` in archives point to exposure patterns
  worth a nuclei-analysis `exposures` check or a testing-stage ffuf run.
- **parameter vocabulary**: aggregate parameter names across archived URLs — they reveal the backend's
  naming and are better arjun/ffuf inputs than generic lists.
- **third-party and out-of-scope URLs** in archive output are noise; ignore them.

Freshness: an archived-only endpoint is **tentative** until something shows it is still alive.

Next steps: legacy endpoints worth checking → include the exact URLs in the test plan or a cheap recon
probe (httpx) first; parameter-rich archived endpoints that still exist → arjun or direct test planning; a
JS-heavy app with weak crawl → jsendpoints/secretfinder on its scripts.
