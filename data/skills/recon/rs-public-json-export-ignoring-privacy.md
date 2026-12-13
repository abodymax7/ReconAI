---
name: Public listing pages with machine-readable variants (.json/.csv) that skip privacy filters
description: Select when profile/listing pages have alternative formats (`.json`, `.csv`, `?format=json`, `/export`) or archived URLs show them.
triggers: .json, export, csv, donors, patrons, income, public profile, open source
tools: katana, gau, waybackurls
always: false
kind: real-world
report: HackerOne report 3878586
disclosed: 2026-08-01
vuln: Unauthenticated export disclosing donors who opted out of public listing
tech: Open-source community/donation/profile platforms with per-user public pages and JSON variants
related: 
source: https://hackerone.com/reports/3878586 (Liberapay, disclosed 2026-08-01); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3878586 — https://hackerone.com/reports/3878586
- Program: Liberapay · disclosed 2026-08-01 · severity: medium
- Vulnerability: Unauthenticated export disclosing donors who opted out of public listing
- Target type: Open-source community/donation/profile platforms with per-user public pages and JSON variants
- Recon tools named by the researcher: none named — source review; reproduced with `GET /<team>/income/payments.json` without cookies

## How the researcher got there (recon → finding)
The public patron list on the profile page applied several privacy checks, but the `income/payments.json` export only checked one frozen flag, so anonymous requests revealed donors (identity, amount, date) who had opted out.

## Select this skill when
- site has public profile/team pages with lists of people
- crawl or archives show `.json`/`.csv` variants of HTML pages

## Run the same methodology (ReconAI tools, in order)
1. katana — page structure and alternative-format links
2. gau + waybackurls — historical `.json`, `.csv`, `/export` URLs
3. analysis: pair each HTML list with its machine-readable variant and compare who is shown

## Look for in the results
- people present in the JSON but hidden on the HTML page
- fields (emails, amounts) only in exports

## Hand-off and boundaries
Compare counts on public data you are allowed to see; don't harvest personal data.
