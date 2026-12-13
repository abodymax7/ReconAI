---
name: Debug dump files (debug.txt) containing database connection arrays
description: Select when a PHP application shows signs of debugging leftovers (verbose errors, test files, phpinfo).
triggers: debug.txt, debug, print_r, php, dbname, passwd
tools: httpx, ffuf-exposure, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 3019290
disclosed: 2026-01-12
vuln: Plaintext DB credentials in a public debug.txt
tech: PHP applications (print_r dumps of config arrays)
related: 
source: https://hackerone.com/reports/3019290 (U.S. Dept of Defense, disclosed 2026-01-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3019290 — https://hackerone.com/reports/3019290
- Program: U.S. Dept of Defense · disclosed 2026-01-12 · severity: high
- Vulnerability: Plaintext DB credentials in a public debug.txt
- Target type: PHP applications (print_r dumps of config arrays)
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
A `debug.txt` in the web root contained a `print_r` dump of the DB config — user, password, database name and server.

## Select this skill when
- PHP stack, verbose errors, older apps

## Run the same methodology (ReconAI tools, in order)
1. httpx
2. ffuf-exposure (`custom/exposure-files.txt`) — debug/test/log files
3. nuclei-analysis (exposures)

## Look for in the results
- array dumps with `[passwd]`, `[dbname]`, connection strings

## Hand-off and boundaries
Redact credentials in notes; do not use them.
