---
name: Internal app API: data routes open beside an authenticated webhook (FastAPI)
description: Select when an API host (often an internal tool or chatbot) exposes JSON routes, FastAPI/OpenAPI docs or a /health route, and has dev/staging twins.
triggers: fastapi, uvicorn, openapi.json, /docs, /api/sessions, chatbot, bot framework, azure, /api/health, llm
tools: subfinder, httpx, apidocs, ffuf-exposure, corscheck
always: false
kind: real-world
report: HackerOne report 4020767
disclosed: 2026-09-18
vuln: Unauthenticated read/write/delete of private chat histories; WAF bypass with duplicate Content-Type
tech: Python/FastAPI (or similar) API behind an Azure Application Gateway WAF; chatbot / AI assistant apps; dev instance
related: 
source: https://hackerone.com/reports/4020767 (Essity, disclosed 2026-09-18); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 4020767 — https://hackerone.com/reports/4020767
- Program: Essity · disclosed 2026-09-18 · severity: critical
- Vulnerability: Unauthenticated read/write/delete of private chat histories; WAF bypass with duplicate Content-Type
- Target type: Python/FastAPI (or similar) API behind an Azure Application Gateway WAF; chatbot / AI assistant apps; dev instance
- Recon tools named by the researcher: none named — the report lists the full 7-route API surface and tests each route without credentials

## How the researcher got there (recon → finding)
An internal Teams chatbot had one authenticated route (the Bot Framework webhook, 401) and six data routes without any authentication: list sessions, read history, delete, chat, feedback, health. Session IDs were Teams user IDs. A WAF rule blocking `session_id` in JSON was bypassed by sending two Content-Type headers. The dev instance had the same API.

## Select this skill when
- httpx shows JSON APIs, `server: uvicorn`, FastAPI docs, `/api/health`
- hosts named app/api/bot/chat/assistant/dev/staging

## Run the same methodology (ReconAI tools, in order)
1. subfinder on the root — find app/api/dev/staging hosts
2. httpx — titles, servers, JSON responses
3. apidocs on API hosts — `/openapi.json`, `/docs`, `/redoc`, swagger
4. ffuf-exposure with `custom/platform-endpoints.txt` — health/status/version/docs routes
5. corscheck on JSON routes — wildcard/reflective CORS

## Look for in the results
- a route table where only some routes return 401
- list endpoints returning identifiers of other users
- identical APIs on dev/staging hosts
- WAF 403 only on specific body keys (bypass candidates to test manually)

## Hand-off and boundaries
Only GET listings/counts in recon. Never read others' conversations or write/delete — the original reporter had to disclose an accidental overstep by autonomous agents.
