---
name: Certificate search for internal domains reachable through exposed proxies
description: Select when certificate data reveals internal domain names and the org runs cloud proxies/ingress.
triggers: proxy, ingress, internal, certificate, censys, x-forwarded-host
tools: subfinder, httpx
always: false
kind: real-world
report: HackerOne report 2967634
disclosed: 2025-02-24
vuln: Exposed proxy routing to internal domains
tech: Cloud-hosted proxies/ingress on high ports; internal domain names in certificates
related: 
source: https://hackerone.com/reports/2967634 (Reddit, disclosed 2025-02-24); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 2967634 — https://hackerone.com/reports/2967634
- Program: Reddit · disclosed 2025-02-24 · severity: high
- Vulnerability: Exposed proxy routing to internal domains
- Target type: Cloud-hosted proxies/ingress on high ports; internal domain names in certificates
- Recon tools named by the researcher: Censys certificate search; GitHub code search

## How the researcher got there (recon → finding)
An internal domain seen in certificates (Censys) and GitHub was reachable by sending `Host: <internal>` to an exposed proxy on a cloud IP and high port.

## Select this skill when
- subfinder sources include crt.sh results with internal-looking names
- IPs/ports in scope

## Run the same methodology (ReconAI tools, in order)
1. subfinder — certificate-based names
2. httpx on IPs/ports in scope — default proxy responses

## Look for in the results
- internal names (dev, corp, int) in certificates
- proxies answering differently per Host header

## Hand-off and boundaries
Censys requires your account (not installed). Host-header routing tests are manual.
