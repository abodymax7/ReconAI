---
name: Laravel debug mode / Ignition exposed
description: Select when httpx/nuclei-analysis detect Laravel (laravel_session cookie, Ignition pages).
triggers: laravel, ignition, _ignition, whoops, laravel_session, php
tools: httpx, ffuf-exposure, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 2765259
disclosed: 2025-02-23
vuln: Debug mode with Ignition (CVE-2021-3129 path)
tech: Laravel PHP apps (Ignition error pages)
related: 
source: https://hackerone.com/reports/2765259 (MTN Group, disclosed 2025-02-23); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 2765259 — https://hackerone.com/reports/2765259
- Program: MTN Group · disclosed 2025-02-23 · severity: medium
- Vulnerability: Debug mode with Ignition (CVE-2021-3129 path)
- Target type: Laravel PHP apps (Ignition error pages)
- Recon tools named by the researcher: Burp Suite (to replay requests)

## How the researcher got there (recon → finding)
An error page revealed Laravel debug mode with Ignition; `_ignition/execute-solution` on that version is the RCE path of CVE-2021-3129.

## Select this skill when
- laravel_session/XSRF-TOKEN cookies
- stack-trace pages

## Run the same methodology (ReconAI tools, in order)
1. httpx
2. ffuf-exposure (`custom/platform-endpoints.txt`) — _ignition/health-check, telescope
3. nuclei-analysis (exposures, misconfig)

## Look for in the results
- Ignition version
- debug pages with env vars

## Hand-off and boundaries
Do not trigger exploit chains; report debug exposure + version.
