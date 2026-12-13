---
name: ASP.NET trace.axd enabled
description: Select when the host runs ASP.NET (any .aspx/.axd, X-AspNet-Version).
triggers: asp.net, trace.axd, elmah.axd, .aspx, iis
tools: httpx, ffuf-exposure, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 2928785
disclosed: 2026-01-12
vuln: Debug information disclosure (session IDs, physical paths) via trace.axd
tech: ASP.NET applications with tracing enabled
related: 
source: https://hackerone.com/reports/2928785 (U.S. Dept of Defense, disclosed 2026-01-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 2928785 — https://hackerone.com/reports/2928785
- Program: U.S. Dept of Defense · disclosed 2026-01-12 · severity: high
- Vulnerability: Debug information disclosure (session IDs, physical paths) via trace.axd
- Target type: ASP.NET applications with tracing enabled
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
`trace.axd` was enabled on a public URL and listed recent requests with session IDs and physical paths.

## Select this skill when
- ASP.NET detected

## Run the same methodology (ReconAI tools, in order)
1. httpx
2. ffuf-exposure (`custom/exposure-files.txt`) — trace.axd, elmah.axd
3. nuclei-analysis (exposures, misconfig)

## Look for in the results
- request lists with cookies/session IDs
- elmah error logs

## Hand-off and boundaries
Do not reuse session IDs.
