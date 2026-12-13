---
name: Official repositories/pages linking to retired GitHub usernames
description: Select when the target's pages or docs link to GitHub/GitLab/npm accounts or repositories.
triggers: github.com, github, readme, repository, open source, docs
tools: katana, extlinks
always: false
kind: real-world
report: HackerOne report 3478646
disclosed: 2026-08-03
vuln: Repository hijack via re-registration of a retired GitHub username linked from an official repo
tech: Organizations with public GitHub orgs, docs and READMEs linking to other GitHub accounts
related: 
source: https://hackerone.com/reports/3478646 (AWS VDP, disclosed 2026-08-03); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3478646 — https://hackerone.com/reports/3478646
- Program: AWS VDP · disclosed 2026-08-03 · severity: low
- Vulnerability: Repository hijack via re-registration of a retired GitHub username linked from an official repo
- Target type: Organizations with public GitHub orgs, docs and READMEs linking to other GitHub accounts
- Recon tools named by the researcher: none named — manual check of a link that returned 404, then the username was registered

## How the researcher got there (recon → finding)
An official repository linked to a GitHub user that returned 404. The username was retired/unclaimed, so the researcher registered it and created the referenced repository, making the official link serve attacker content.

## Select this skill when
- crawl shows outbound links to github.com/gitlab.com/npmjs.com
- documentation or developer portals

## Run the same methodology (ReconAI tools, in order)
1. katana on docs/developer pages
2. extlinks on those pages — status of every linked code-host account/package

## Look for in the results
- `dead code-host link` findings (404 on an account/org/package linked from an official page)
- install instructions pointing to missing packages (dependency confusion style)

## Hand-off and boundaries
Never register the name yourself unless the program explicitly allows a PoC; report the dead link.
