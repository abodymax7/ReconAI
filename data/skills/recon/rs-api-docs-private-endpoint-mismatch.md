---
name: Public API documentation: call documented private endpoints without credentials
description: Select when the target publishes API documentation or SDKs that separate public and private (signed) endpoints.
triggers: api documentation, api/, sdk, postprivate, hmac, signature, github.com, openapi
tools: apidocs, httpx, corscheck
always: false
kind: real-world
report: HackerOne report 3676308
disclosed: 2026-05-20
vuln: Private API endpoint returning data without authentication (and ACAO *)
tech: Public REST APIs with official documentation/SDKs on GitHub (fintech, exchanges, SaaS)
related: 
source: https://hackerone.com/reports/3676308 (CoinMate, disclosed 2026-05-20); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3676308 — https://hackerone.com/reports/3676308
- Program: CoinMate · disclosed 2026-05-20 · severity: medium
- Vulnerability: Private API endpoint returning data without authentication (and ACAO *)
- Target type: Public REST APIs with official documentation/SDKs on GitHub (fintech, exchanges, SaaS)
- Recon tools named by the researcher: none named — the official API doc and the official client libraries on GitHub

## How the researcher got there (recon → finding)
The official doc marked `bitcoinWithdrawalFees` as a USER OPERATION and all three SDKs signed the call, yet a plain POST/GET returned live data; every other private endpoint correctly answered 'Invalid request'. CORS was `*`.

## Select this skill when
- docs list public vs private/authenticated endpoints
- SDKs on GitHub show which calls are signed

## Run the same methodology (ReconAI tools, in order)
1. apidocs on the API host
2. httpx on documented API paths (GET/POST without auth) — compare status/body
3. corscheck on endpoints that answer without auth

## Look for in the results
- a private endpoint answering like a public one
- inconsistent error messages between private endpoints

## Hand-off and boundaries
Only call read operations; never call withdrawal/order endpoints.
