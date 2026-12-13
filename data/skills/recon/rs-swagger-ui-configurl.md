---
name: Exposed Swagger UI accepting an external configUrl/url parameter
description: Select when an API host serves Swagger UI pages.
triggers: swagger, swagger-ui, api-docs, openapi, configurl, swagger/index.html
tools: httpx, apidocs, ffuf-exposure, retirejs
always: false
kind: real-world
report: HackerOne report 3124103
disclosed: 2026-01-12
vuln: Swagger UI injection via configUrl (XSS / UI manipulation)
tech: Public Swagger UI pages (swagger-ui, /swagger/index.html, /api-docs) on API hosts
related: 
source: https://hackerone.com/reports/3124103 (U.S. Dept of Defense, disclosed 2026-01-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3124103 — https://hackerone.com/reports/3124103
- Program: U.S. Dept of Defense · disclosed 2026-01-12 · severity: medium
- Vulnerability: Swagger UI injection via configUrl (XSS / UI manipulation)
- Target type: Public Swagger UI pages (swagger-ui, /swagger/index.html, /api-docs) on API hosts
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
A public Swagger UI page loaded its configuration from the `configUrl` query parameter, so a URL pointing to attacker-hosted JSON changed what the UI rendered; older Swagger UI versions turn this into XSS.

## Select this skill when
- apidocs/ffuf-exposure find swagger-ui pages
- retirejs reports old swagger-ui bundles

## Run the same methodology (ReconAI tools, in order)
1. httpx
2. apidocs — Swagger UI and spec locations
3. ffuf-exposure (`custom/exposure-files.txt`) — swagger/index.html, api-docs
4. retirejs on the swagger-ui JS — version

## Look for in the results
- Swagger UI version (old 3.x builds are known-vulnerable)
- `configUrl`/`url` honoured from the query string
- unauthenticated routes listed in the spec (feed them to analysis)

## Hand-off and boundaries
A harmless external JSON is enough to show the behaviour; leave XSS proof to the hunter.
