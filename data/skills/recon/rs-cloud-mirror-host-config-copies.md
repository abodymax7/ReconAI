---
name: Cloud-platform mirror hosts of official sites with config-file copies
description: Select when the organisation hosts sites on a cloud platform (azurewebsites, cloudapp, herokuapp, netlify) where default hostnames mirror the official site.
triggers: azurewebsites, wp-config, wordpress, app service, mirror, staging
tools: subfinder, httpx, ffuf-exposure, wpprobe
always: false
kind: real-world
report: HackerOne report 3328408
disclosed: 2026-01-12
vuln: Exposed copy of wp-config.php with DB credentials on an azurewebsites.us mirror
tech: WordPress sites deployed on Azure App Service (*.azurewebsites.us/.net) with a custom domain
related: 
source: https://hackerone.com/reports/3328408 (U.S. Dept of Defense, disclosed 2026-01-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3328408 — https://hackerone.com/reports/3328408
- Program: U.S. Dept of Defense · disclosed 2026-01-12 · severity: high
- Vulnerability: Exposed copy of wp-config.php with DB credentials on an azurewebsites.us mirror
- Target type: WordPress sites deployed on Azure App Service (*.azurewebsites.us/.net) with a custom domain
- Recon tools named by the researcher: none named — the researcher noticed official sites have identical copies on azurewebsites.us

## How the researcher got there (recon → finding)
An official National Guard site existed as an exact copy on a `*.azurewebsites.us` hostname. On that mirror a copy of `wp-config.php` (backup name) was downloadable with the MySQL password and keys.

## Select this skill when
- certificate/DNS data show platform default hostnames
- same title/content on a platform hostname and the official domain

## Run the same methodology (ReconAI tools, in order)
1. subfinder — platform hostnames related to the org
2. httpx — titles to pair mirrors with official sites
3. wpprobe — WordPress surface on the mirror
4. ffuf-exposure (`custom/exposure-files.txt`) — wp-config copies/backups

## Look for in the results
- wp-config.php.bak/~/.old/.txt copies
- mirror hosts missing protections the main domain has

## Hand-off and boundaries
Confirm the file exists and contains credentials (redacted); never connect to the database.
