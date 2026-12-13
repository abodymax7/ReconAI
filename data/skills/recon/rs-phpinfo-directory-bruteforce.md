---
name: phpinfo files found by small directory brute force
description: Select when httpx shows PHP or default server pages (XAMPP dashboard, Apache defaults).
triggers: php, phpinfo, xampp, dashboard, apache, windows
tools: httpx, ffuf-exposure
always: false
kind: real-world
report: HackerOne report 2610478
disclosed: 2025-02-20
vuln: Unauthenticated phpinfo() exposure
tech: PHP/XAMPP-style servers (/dashboard/ default pages) on infrastructure hosts
related: 
source: https://hackerone.com/reports/2610478 (MTN Group, disclosed 2025-02-20); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 2610478 — https://hackerone.com/reports/2610478
- Program: MTN Group · disclosed 2025-02-20 · severity: medium
- Vulnerability: Unauthenticated phpinfo() exposure
- Target type: PHP/XAMPP-style servers (/dashboard/ default pages) on infrastructure hosts
- Recon tools named by the researcher: Burp Suite Intruder (directory brute force)

## How the researcher got there (recon → finding)
Directory brute forcing on an infrastructure host found `/dashboard/phpinfo.php` (XAMPP default), exposing OS, PHP config and environment.

## Select this skill when
- default install pages
- PHP on Windows

## Run the same methodology (ReconAI tools, in order)
1. httpx
2. ffuf-exposure (`custom/exposure-files.txt`) — phpinfo/info/test files

## Look for in the results
- phpinfo with env vars, paths, disabled functions

## Hand-off and boundaries
Burp Intruder's role is covered by ffuf (installed).
