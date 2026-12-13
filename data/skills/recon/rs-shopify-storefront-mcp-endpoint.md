---
name: Platform-documented hidden endpoints bypassing a site gate (Shopify UCP/MCP)
description: Select when the target runs on a hosted platform (Shopify, BigCommerce, Wix, Squarespace) and part of it is gated (password page, 'coming soon', geo block).
triggers: shopify, myshopify, cdn.shopify.com, /password, storefront, products.json, mcp
tools: httpx, ffuf-exposure, apidocs
always: false
kind: real-world
report: HackerOne report 4062639
disclosed: 2026-11-12
vuln: Access-control bypass: catalog readable through a documented API endpoint while the storefront is password-protected
tech: Shopify storefronts (or any SaaS-hosted site with platform-wide documented endpoints)
related: 
source: https://hackerone.com/reports/4062639 (Shopify, disclosed 2026-11-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 4062639 — https://hackerone.com/reports/4062639
- Program: Shopify · disclosed 2026-11-12 · severity: none (informative)
- Vulnerability: Access-control bypass: catalog readable through a documented API endpoint while the storefront is password-protected
- Target type: Shopify storefronts (or any SaaS-hosted site with platform-wide documented endpoints)
- Recon tools named by the researcher: none named — endpoint taken from Shopify's own documentation (`/api/ucp/mcp`)

## How the researcher got there (recon → finding)
A store had storefront password protection on, so product pages redirected to `/password`. The platform documents a Storefront Catalog MCP endpoint (`POST /api/ucp/mcp`, JSON-RPC `tools/call`). Calling `search_catalog`, `lookup_catalog` and `get_product` there returned the full catalogue without the password.

## Select this skill when
- httpx/nuclei-analysis identify Shopify (cdn.shopify.com, `x-shopid`, myshopify.com) or another hosted commerce/CMS platform
- the site shows a password/maintenance gate or hides sections from anonymous visitors

## Run the same methodology (ReconAI tools, in order)
1. httpx on the hosts — platform fingerprint and redirects to `/password`
2. ffuf-exposure with `custom/platform-endpoints.txt` on the gated host — `/products.json`, `/collections.json`, `/api/ucp/mcp`, `/cart.js`
3. apidocs on the host — any exposed API description
4. compare: content denied on HTML pages vs returned by platform endpoints

## Look for in the results
- 200/JSON from platform endpoints while HTML pages redirect to the gate
- JSON-RPC style endpoints (`jsonrpc`, `tools/list`) on the same origin
- pagination fields that allow full enumeration

## Hand-off and boundaries
Report the gate-vs-endpoint mismatch to analysis with request/response pairs. Only read catalogue data (no orders, no customer data, no state changes).
