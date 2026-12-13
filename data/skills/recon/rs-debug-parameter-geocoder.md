---
name: Debug parameters on public APIs (format=jsonv2&debug=2)
description: Select when crawl/archives show API endpoints with format/output parameters (e.g. Nominatim).
triggers: format=jsonv2, nominatim, debug=, search?, geocod
tools: katana, gau, arjun
always: false
kind: real-world
report: HackerOne report 3066992
disclosed: 2026-01-12
vuln: Debug output disclosure via a debug query parameter
tech: Public search/geocoding APIs (Nominatim-style `format=jsonv2`)
related: 
source: https://hackerone.com/reports/3066992 (U.S. Dept of Defense, disclosed 2026-01-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3066992 — https://hackerone.com/reports/3066992
- Program: U.S. Dept of Defense · disclosed 2026-01-12 · severity: low
- Vulnerability: Debug output disclosure via a debug query parameter
- Target type: Public search/geocoding APIs (Nominatim-style `format=jsonv2`)
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
Adding `debug=2` to a public search API request (`format=jsonv2`) returned internal debug output.

## Select this skill when
- endpoints with `format=json`/`jsonv2`
- open-source search services

## Run the same methodology (ReconAI tools, in order)
1. katana + gau — parameterised API URLs
2. arjun on them — hidden params like debug, test, verbose, trace

## Look for in the results
- debug/verbose/trace parameters that change responses
- SQL, paths or timings in debug output

## Hand-off and boundaries
Read-only requests.
