---
name: SPA shell leaking its backend API base → Swagger → injectable search API
description: Select when a single-page app loads data from a different API host (inline config like window.baseApiUrl/env.js) or Swagger is reachable on the API host.
triggers: angular, baseapiurl, window., swagger, azurewebsites, spa, searchtext, api/
tools: httpx, katana, jsendpoints, apidocs, corscheck
always: false
kind: real-world
report: HackerOne report 3778282
disclosed: 2026-08-27
vuln: Unauthenticated boolean/time-based SQL injection in an API search parameter
tech: Angular/React SPA front-end with a separate backend (Azure App Service, IIS, ASP.NET), Swagger exposed
related: 
source: https://hackerone.com/reports/3778282 (Essity, disclosed 2026-08-27); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3778282 — https://hackerone.com/reports/3778282
- Program: Essity · disclosed 2026-08-27 · severity: critical
- Vulnerability: Unauthenticated boolean/time-based SQL injection in an API search parameter
- Target type: Angular/React SPA front-end with a separate backend (Azure App Service, IIS, ASP.NET), Swagger exposed
- Recon tools named by the researcher: none named — read the inline `<script>` of the Angular shell (`window.baseApiUrl`), then Swagger at the API root

## How the researcher got there (recon → finding)
The in-scope Angular shell contained `window.baseApiUrl = '<backend>api'`. The backend exposed Swagger UI at its root and the spec (`/swagger/v2/swagger.json`) with 3 GET routes; `searchText` on `/api/WDMProduct` was concatenated into SQL.

## Select this skill when
- SPA markers (ng-version, root div, bundles) and inline config objects
- API host on azurewebsites.net/cloudapp/other cloud domain

## Run the same methodology (ReconAI tools, in order)
1. httpx — SPA + backend hosts
2. katana + jsendpoints on the SPA — inline config, API base, routes
3. apidocs on the API host — swagger.json/openapi
4. corscheck on API routes — `*` CORS means any site can call it

## Look for in the results
- API base URLs in inline scripts/env.js
- Swagger specs listing unauthenticated GET routes with search/filter params
- quote-induced 500s noted in recon

## Hand-off and boundaries
Hand the parameterised routes to analysis → Testing (sqlmap with params=<one>).
