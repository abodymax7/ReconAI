---
name: Wayback Machine URLs carrying tokens with embedded personal data
description: Select when the app sends emailed links with tokens in the URL path or query.
triggers: wayback, confirm_email, token=, invite, share, archive.org
tools: waybackurls, gau
always: false
kind: real-world
report: HackerOne report 3210022
disclosed: 2025-08-23
vuln: PII exposure: email embedded in confirmation tokens archived publicly
tech: Web apps sending token links (confirm, invite, share, download) that get archived
related: 
source: https://hackerone.com/reports/3210022 (Omise, disclosed 2025-08-23); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3210022 — https://hackerone.com/reports/3210022
- Program: Omise · disclosed 2025-08-23 · severity: medium
- Vulnerability: PII exposure: email embedded in confirmation tokens archived publicly
- Target type: Web apps sending token links (confirm, invite, share, download) that get archived
- Recon tools named by the researcher: Wayback Machine (archive.org)

## How the researcher got there (recon → finding)
Email-confirmation URLs of the dashboard were archived on the Wayback Machine; the token was Base64 and contained the user's email address.

## Select this skill when
- paths like /confirm, /verify, /invite, /share, /download/<token>

## Run the same methodology (ReconAI tools, in order)
1. waybackurls + gau — historical URLs (ReconAI tags credential-like params as `sensitive-param`)
2. analysis: decode tokens offline (Base64/JWT) to see what they carry

## Look for in the results
- `sensitive-param` tagged URLs
- Base64/JWT tokens decoding to emails or IDs
- still-valid share/download links

## Hand-off and boundaries
Do not use tokens to act as users; decoding is enough.
