---
name: WordPress version fingerprint → version-specific REST batch endpoint
description: Select when a WordPress site's exact core version can be read (generator tag, feed, readme) and its REST index includes batch/v1.
triggers: wordpress, wp-json, batch/v1, generator, wordpress 7, readme.html, feed
tools: httpx, wpprobe, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 3873072
disclosed: 2026-07-21
vuln: Unauthenticated blind SQL injection through /wp-json/batch/v1 route-dispatch confusion
tech: WordPress 7.0 sites (core version taken from public metadata)
related: 
source: https://hackerone.com/reports/3873072 (Essity, disclosed 2026-07-21); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3873072 — https://hackerone.com/reports/3873072
- Program: Essity · disclosed 2026-07-21 · severity: critical
- Vulnerability: Unauthenticated blind SQL injection through /wp-json/batch/v1 route-dispatch confusion
- Target type: WordPress 7.0 sites (core version taken from public metadata)
- Recon tools named by the researcher: none named — 'version fingerprinting from public metadata', then requests to /wp-json/batch/v1

## How the researcher got there (recon → finding)
Step one was reading the WordPress core version from public metadata (7.0, an affected version). The batch endpoint then allowed a nested batch whose broken sub-path desynchronised route dispatch, so a string reached `author__not_in` and the SQL query unsanitised; a benign value and a SLEEP timing check confirmed it.

## Select this skill when
- wpprobe reports a WordPress version and 'rest batch endpoint'
- core version newer than your advisory knowledge — check the advisories

## Run the same methodology (ReconAI tools, in order)
1. httpx — WordPress
2. wpprobe — version (generator/feed), REST namespaces incl. batch/v1
3. nuclei-analysis tech profile — corroborate version
4. analysis: map the version to core advisories; plan only a non-destructive structural check

## Look for in the results
- exact core version
- batch/v1 present
- same site on staging hosts with the same version

## Hand-off and boundaries
Testing (timing oracle) belongs to the Testing stage with sqlmap/manual checks and approval.
