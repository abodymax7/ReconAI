---
name: Subdomain takeover: CNAME to a CDN/service where the name is unclaimed
description: Select when the program accepts takeovers and enumeration yields many subdomains.
triggers: cname, fastly, takeover, heroku, github.io, azurewebsites, unknown domain
tools: subfinder, assetfinder, httpx, subzy, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 2899858
disclosed: 2025-07-03
vuln: Subdomain takeover via an unregistered Fastly service
tech: Domains with CNAMEs to CDNs/SaaS (Fastly, Heroku, GitHub Pages, Azure, S3)
related: 
source: https://hackerone.com/reports/2899858 (Mozilla, disclosed 2025-07-03); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 2899858 — https://hackerone.com/reports/2899858
- Program: Mozilla · disclosed 2025-07-03 · severity: medium
- Vulnerability: Subdomain takeover via an unregistered Fastly service
- Target type: Domains with CNAMEs to CDNs/SaaS (Fastly, Heroku, GitHub Pages, Azure, S3)
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
A firefox.com subdomain was a CNAME to a host served by Fastly but not configured there; claiming it on Fastly gave control of the subdomain.

## Select this skill when
- wildcard scopes
- program policy mentions takeovers

## Run the same methodology (ReconAI tools, in order)
1. subfinder + assetfinder
2. httpx — error pages ('unknown domain', 'no such app')
3. subzy — takeover fingerprints
4. nuclei-analysis takeovers profile

## Look for in the results
- service error fingerprints
- CNAME targets of deprovisioned services

## Hand-off and boundaries
Never claim the service unless the program allows a PoC; report the fingerprint.
