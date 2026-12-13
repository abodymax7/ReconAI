---
name: Directory listing on a brand site exposing backups and DB credentials
description: Select when a brand/marketing site (often PHP on shared hosting) shows 'Index of' pages or open folders.
triggers: index of, directory listing, backup, .zip, admin.php, php, parent directory
tools: httpx, ffuf-exposure, nuclei-analysis, katana
always: false
kind: real-world
report: HackerOne report 3584078
disclosed: 2026-06-10
vuln: Directory listing exposing full site backup (69 MB), DB credentials and internal documents
tech: Small brand/marketing sites on shared hosting (PHP, admin.php)
related: 
source: https://hackerone.com/reports/3584078 (Essity, disclosed 2026-06-10); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3584078 — https://hackerone.com/reports/3584078
- Program: Essity · disclosed 2026-06-10 · severity: critical
- Vulnerability: Directory listing exposing full site backup (69 MB), DB credentials and internal documents
- Target type: Small brand/marketing sites on shared hosting (PHP, admin.php)
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
The web root had directory listing enabled, exposing the whole structure: database credentials, a 69 MB website backup, internal documents and an admin.php.

## Select this skill when
- httpx title 'Index of /'
- country/brand microsites of a large company
- PHP stack

## Run the same methodology (ReconAI tools, in order)
1. httpx — titles
2. nuclei-analysis (exposures, misconfig) — directory listing, backups
3. ffuf-exposure (`custom/exposure-files.txt`) — backups/, uploads/, files/, *.zip/*.sql
4. katana — follow listings one level

## Look for in the results
- listings containing .sql/.zip/.bak/config files
- file sizes indicating full backups
- credentials in config copies

## Hand-off and boundaries
Record names/sizes; open config files only to confirm presence of credentials (redact), never use them.
