---
name: Organisation/staff GitHub profiles with repos leaking internal data
description: Select when the target links to GitHub orgs/profiles or staff publish code publicly.
triggers: github.com, github, repository, gist
tools: extlinks
always: false
kind: real-world
report: HackerOne report 2937622
disclosed: 2025-05-31
vuln: Public repos reproducing private vulnerability reports
tech: Organisations with shared/staff GitHub accounts
related: 
source: https://hackerone.com/reports/2937622 (HackerOne, disclosed 2025-05-31); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 2937622 — https://hackerone.com/reports/2937622
- Program: HackerOne · disclosed 2025-05-31 · severity: medium
- Vulnerability: Public repos reproducing private vulnerability reports
- Target type: Organisations with shared/staff GitHub accounts
- Recon tools named by the researcher: none named — manual GitHub review

## How the researcher got there (recon → finding)
A shared triage-team GitHub profile had dozens of fresh public repos with exploit scripts for private programs.

## Select this skill when
- GitHub links on the site
- known org names

## Run the same methodology (ReconAI tools, in order)
1. extlinks — GitHub links from the site
2. manual (hunter): review org/profile repos and commits

## Look for in the results
- repos named after internal projects
- secrets, internal hostnames in commits

## Hand-off and boundaries
Outside ReconAI's host scope; suggested as manual OSINT.
