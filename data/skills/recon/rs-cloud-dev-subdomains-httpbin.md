---
name: Developer subdomains running debug/echo services (go-httpbin)
description: Select when a wildcard scope contains developer/sandbox subdomains and httpx titles or responses reveal echo/test services (httpbin, request bins, demo apps).
triggers: httpbin, go-httpbin, /cookies/set, /redirect-to, /anything, dev, sandbox, echo
tools: subfinder, assetfinder, httpx, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 3966599
disclosed: 2026-10-16
vuln: Cookie tossing across a parent domain and open redirect via an exposed go-httpbin
tech: Large wildcard developer domains (*.aws.dev style), test/echo utilities left online
related: 
source: https://hackerone.com/reports/3966599 (AWS VDP, disclosed 2026-10-16); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3966599 — https://hackerone.com/reports/3966599
- Program: AWS VDP · disclosed 2026-10-16 · severity: medium
- Vulnerability: Cookie tossing across a parent domain and open redirect via an exposed go-httpbin
- Target type: Large wildcard developer domains (*.aws.dev style), test/echo utilities left online
- Recon tools named by the researcher: none named — hosts in the *.aws.dev wildcard scope, httpbin endpoints tested with curl

## How the researcher got there (recon → finding)
An unauthenticated go-httpbin instance under *.aws.dev let anyone set cookies with an arbitrary Domain (including the parent domain) through `/cookies/set`, which were then sent to unrelated sibling apps and even triggered their WAF (per-user DoS); `/redirect-to` was an open redirect.

## Select this skill when
- wildcard scope with many dev/test subdomains
- httpx title 'httpbin', 'go-httpbin', JSON echo of request headers

## Run the same methodology (ReconAI tools, in order)
1. subfinder + assetfinder on the wildcard root
2. httpx — titles, tech, status
3. nuclei-analysis (tech, panels, misconfig) on interesting hosts
4. analysis: for echo services list `/cookies/set`, `/redirect-to`, `/anything` behaviour

## Look for in the results
- httpbin-style endpoints on a shared parent domain
- cookie Domain attributes set to the parent domain
- open redirect endpoints on trusted hostnames

## Hand-off and boundaries
Demonstrate on your own browser only; do not plant cookies for others.
