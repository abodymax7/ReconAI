---
name: WordPress wp-content/debug.log left public
description: Select when any WordPress site (cheap, high-yield check).
triggers: wordpress, debug.log, wp_debug, wp-content, php warning, azurewebsites
tools: httpx, wpprobe, ffuf-exposure
always: false
kind: real-world
report: HackerOne report 3318295
disclosed: 2026-01-12
vuln: Information disclosure: PHP warnings with server paths and plugin details
tech: WordPress on Azure App Service/Linux with WP_DEBUG_LOG enabled
related: 
source: https://hackerone.com/reports/3318295 (U.S. Dept of Defense, disclosed 2026-01-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3318295 — https://hackerone.com/reports/3318295
- Program: U.S. Dept of Defense · disclosed 2026-01-12 · severity: low
- Vulnerability: Information disclosure: PHP warnings with server paths and plugin details
- Target type: WordPress on Azure App Service/Linux with WP_DEBUG_LOG enabled
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
`/wp-content/debug.log` was readable and contained PHP warnings/deprecations revealing `/home/site/wwwroot/` and the wp-optimize plugin internals — useful for fingerprinting and for spotting vulnerable plugins.

## Select this skill when
- WordPress confirmed
- hosts on azurewebsites.net/us (App Service)

## Run the same methodology (ReconAI tools, in order)
1. httpx
2. wpprobe — public debug.log check
3. ffuf-exposure (`custom/exposure-files.txt`) — other log names

## Look for in the results
- paths, plugin names/versions, DB errors, tokens or emails in log lines

## Hand-off and boundaries
Quote only path/plugin lines; redact anything personal.
