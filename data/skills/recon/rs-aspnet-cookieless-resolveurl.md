---
name: ASP.NET WebForms sites: cookieless-session path segment reflection (ResolveUrl)
description: Select when httpx shows ASP.NET (X-AspNet-Version, __VIEWSTATE, .aspx pages).
triggers: asp.net, .aspx, x-aspnet-version, viewstate, webforms, iis
tools: httpx, katana, wafw00f, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 3166582
disclosed: 2026-01-12
vuln: Reflected XSS via (Z(...)) cookieless path segment echoed by Control.ResolveUrl
tech: ASP.NET WebForms (.aspx) sites, often behind a WAF
related: 
source: https://hackerone.com/reports/3166582 (U.S. Dept of Defense, disclosed 2026-01-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3166582 — https://hackerone.com/reports/3166582
- Program: U.S. Dept of Defense · disclosed 2026-01-12 · severity: medium
- Vulnerability: Reflected XSS via (Z(...)) cookieless path segment echoed by Control.ResolveUrl
- Target type: ASP.NET WebForms (.aspx) sites, often behind a WAF
- Recon tools named by the researcher: none named — several sibling DoD reports used the same payload pattern

## How the researcher got there (recon → finding)
Placing a crafted `(Z(...))` segment before an `.aspx` path made ASP.NET's cookieless-session handling feed it to ResolveUrl, which reflected it into attributes; print`` instead of alert bypassed the WAF.

## Select this skill when
- ASP.NET WebForms with app-relative links (`~/` resolved)
- many .aspx pages

## Run the same methodology (ReconAI tools, in order)
1. httpx
2. katana — .aspx pages
3. wafw00f
4. nuclei-analysis tech profile

## Look for in the results
- pages whose links/script srcs include the request path
- framework version headers

## Hand-off and boundaries
Testing (dalfox/manual) checks the reflection; recon lists candidate .aspx pages.
