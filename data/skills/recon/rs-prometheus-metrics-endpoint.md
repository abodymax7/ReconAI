---
name: Public /metrics endpoints (Prometheus exporters)
description: Select when service subdomains (api, fax, internal tools) run Go/Java backends.
triggers: metrics, prometheus, go_gc, process_cpu, /actuator/prometheus
tools: subfinder, httpx, ffuf-exposure, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 1365076
disclosed: 2025-05-30
vuln: Information disclosure via /metrics
tech: Go/Java services exposing Prometheus metrics
related: 
source: https://hackerone.com/reports/1365076 (8x8, disclosed 2025-05-30); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 1365076 — https://hackerone.com/reports/1365076
- Program: 8x8 · disclosed 2025-05-30 · severity: low
- Vulnerability: Information disclosure via /metrics
- Target type: Go/Java services exposing Prometheus metrics
- Recon tools named by the researcher: none named — inspired by an earlier disclosed report on the same subdomain

## How the researcher got there (recon → finding)
Reading Hacktivity, the researcher checked a subdomain mentioned in an older report and found `/metrics` still exposed internal service information.

## Select this skill when
- service hosts with JSON/plain responses
- earlier disclosed reports about the same program

## Run the same methodology (ReconAI tools, in order)
1. subfinder
2. httpx
3. ffuf-exposure (`custom/exposure-files.txt`) — metrics, actuator
4. nuclei-analysis (exposures)

## Look for in the results
- metric names revealing internal hosts, versions, routes, user counts

## Hand-off and boundaries
Low alone; use it to map internals.
