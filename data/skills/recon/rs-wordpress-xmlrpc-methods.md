---
name: WordPress XML-RPC enabled (pingback, multicall)
description: Select when any WordPress site.
triggers: wordpress, xmlrpc.php, pingback, system.multicall
tools: wpprobe
always: false
kind: real-world
report: HackerOne report 3255910
disclosed: 2025-10-10
vuln: XML-RPC exposed with pingback.ping and system.multicall
tech: WordPress sites
related: 
source: https://hackerone.com/reports/3255910 (Tucows VDP, disclosed 2025-10-10); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3255910 — https://hackerone.com/reports/3255910
- Program: Tucows VDP · disclosed 2025-10-10 · severity: none
- Vulnerability: XML-RPC exposed with pingback.ping and system.multicall
- Target type: WordPress sites
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
A POST of `system.listMethods` to xmlrpc.php listed pingback.ping and system.multicall. Severity was none — on its own this is usually informative.

## Select this skill when
- WordPress confirmed

## Run the same methodology (ReconAI tools, in order)
1. wpprobe — xmlrpc method list

## Look for in the results
- pingback.ping (SSRF/DDoS reflector)
- multicall

## Hand-off and boundaries
Low value alone; mention only if chained (e.g. pingback SSRF to internal hosts, tested with approval).
