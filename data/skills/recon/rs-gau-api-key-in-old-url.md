---
name: API keys in historical URLs found with gau
description: Select when the app's API accepts keys/tokens in query strings.
triggers: api_key=, apikey=, token=, gau, wayback, api/v1
tools: gau, waybackurls
always: false
kind: real-world
report: HackerOne report 3098717
disclosed: 2025-05-13
vuln: User API key leaked in an archived URL
tech: SaaS apps that accept API keys as query parameters
related: 
source: https://hackerone.com/reports/3098717 (WakaTime, disclosed 2025-05-13); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3098717 — https://hackerone.com/reports/3098717
- Program: WakaTime · disclosed 2025-05-13 · severity: none
- Vulnerability: User API key leaked in an archived URL
- Target type: SaaS apps that accept API keys as query parameters
- Recon tools named by the researcher: gau (GetAllUrls)

## How the researcher got there (recon → finding)
Running gau on the domain surfaced an old URL with an API key in it; the key still turned a 401 endpoint into 200.

## Select this skill when
- APIs documented with ?api_key=
- browser extensions/plugins calling the API

## Run the same methodology (ReconAI tools, in order)
1. gau + waybackurls (ReconAI tags credential-like parameters as `sensitive-param`)
2. analysis: list keys, the endpoints they belong to

## Look for in the results
- `sensitive-param` URLs
- key formats specific to the product

## Hand-off and boundaries
One read-only validation call at most, with approval.
