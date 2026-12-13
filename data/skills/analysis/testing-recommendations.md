---
name: Testing recommendations (from evidence to test plan)
description: Turning correlated findings into a focused, evidence-backed test plan for the Testing stage.
triggers:
tools:
always: true
source: ReconAI original; standalone-vs-chain and kill-signal ideas adapted from awarexone/Agentic-Bug-Hunter triage-validation (MIT)
---

Each planned test must answer: **what** is tested, **why** (the specific evidence), **where** (target, endpoint,
parameters), **with what** (tool + options) and **what a positive result looks like**.

Evidence → hypothesis → testing tool:
| Evidence from analysis | Hypothesis | Testing tool |
|---|---|---|
| Parameter value reflected in the page (crawl, arjun, dalfox-ready URL) | reflected XSS | dalfox on that URL |
| Numeric/ID, sort, filter or search params; SQL errors; DB-backed listing | SQL injection | sqlmap on 1-3 URLs, params set |
| Redirect/callback/next/url params; user input in Location/headers | CRLF / header injection, open redirect | crlfuzz; nuclei (testing) dast |
| Detected product + version (httpx, nuclei-analysis tech) | known CVEs for that product | nuclei testing profile: cves + tags=<product> |
| Exposed admin panel of a known product | default credentials | nuclei testing profile: default_logins (+tags) |
| PHP/ASP/Java app, backup/config naming, API base returning JSON | hidden files, backups, routes | ffuf (files/dirs mode, fitting wordlist) |
| URLs with several parameters | generic injection classes | nuclei testing profile: dast_templates + dast |

Plan quality rules:
- one hypothesis per test; smallest target set that proves it; highest expected value first;
- prefer narrow nuclei tags (`tags=jira`, `tags=wordpress,cve`) over broad profiles;
- when a WAF was detected on the host, say so and prefer fewer, more meaningful payload tests;
- do not plan tests against assets you rated low priority unless they are cheap and related to a lead.

Know which outcomes will not stand alone (so tests are planned with the chain in mind):
- open redirect alone → valuable only with an OAuth/redirect_uri or token-leak chain;
- CORS wildcard without credentials → informational; reflected origin with credentials on user data → real;
- GraphQL introspection alone → low; combined with authorization flaws on queries/mutations → high;
- nuclei `info` matches (tech/version detection) → evidence for planning, not findings;
- SQL error strings without data extraction → a lead, not proof;
- subdomain takeover candidate → needs fingerprint + dangling CNAME + claimable service.

After results return, re-rank: a confirmed issue raises the priority of related assets (same stack,
same parameter, same backend); repeated negatives on a hypothesis should retire it, not repeat it.
