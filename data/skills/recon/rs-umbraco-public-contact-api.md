---
name: Umbraco multi-brand sites: public ContactApi endpoints on every locale path
description: Select when the site runs Umbraco (paths /umbraco/, Umbraco/Api/*) and has contact/support forms per locale.
triggers: umbraco, /umbraco/, contactapi, asp.net, recaptcha, siteid, locale
tools: httpx, katana, jsendpoints, ffuf-exposure, corscheck
always: false
kind: real-world
report: HackerOne report 3729501
disclosed: 2026-08-27
vuln: Pre-auth stored XSS into the back-office via ContactApi (captcha not validated, no rate limit, tenant pivot)
tech: Umbraco CMS (ASP.NET) serving many brands/locales from one install
related: 
source: https://hackerone.com/reports/3729501 (Essity, disclosed 2026-08-27); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3729501 — https://hackerone.com/reports/3729501
- Program: Essity · disclosed 2026-08-27 · severity: critical
- Vulnerability: Pre-auth stored XSS into the back-office via ContactApi (captcha not validated, no rate limit, tenant pivot)
- Target type: Umbraco CMS (ASP.NET) serving many brands/locales from one install
- Recon tools named by the researcher: none named — endpoints taken from the contact page's JavaScript; requests with curl

## How the researcher got there (recon → finding)
Contact forms on every locale path posted to `/Umbraco/Api/ContactApi/SavePersonalContactExtended/` and `SaveAttachment`. The server ignored an empty reCAPTCHA, needed no cookies, returned `ACAO: *`, accepted HTML in 12+ fields and any SiteId (a CountryPicker endpoint listed sibling brands). Stored payloads would run when staff opened the ticket.

## Select this skill when
- httpx/nuclei-analysis show Umbraco or ASP.NET with /umbraco/
- many locale paths (/de, /at, /cz …) on one host

## Run the same methodology (ReconAI tools, in order)
1. httpx
2. katana — contact/support pages per locale
3. jsendpoints on those pages — Umbraco API routes, parameter names, SiteId
4. ffuf-exposure (`custom/platform-endpoints.txt`) — umbraco routes
5. corscheck on the API routes

## Look for in the results
- Umbraco/Api/* routes callable without cookies
- SiteId/CultureId parameters (tenant switch)
- client-side-only captcha
- attachment upload endpoints returning stored file names

## Hand-off and boundaries
Stored/blind XSS proof needs the hunter's approval and inert, marked payloads; never flood ticket queues.
