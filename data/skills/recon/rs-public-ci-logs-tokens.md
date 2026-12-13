---
name: Public CI/task logs leaking deployment tokens
description: Select when the organisation runs public CI dashboards or task logs on in-scope hosts.
triggers: taskcluster, live.log, ci, jenkins, build log, artifacts, netlify
tools: katana, gau, secretfinder
always: false
kind: real-world
report: HackerOne report 2915647
disclosed: 2025-05-13
vuln: Netlify auth token in a public Taskcluster live.log
tech: Projects with public CI (Taskcluster, Jenkins, GitHub Actions logs, Travis)
related: 
source: https://hackerone.com/reports/2915647 (Mozilla, disclosed 2025-05-13); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 2915647 — https://hackerone.com/reports/2915647
- Program: Mozilla · disclosed 2025-05-13 · severity: critical
- Vulnerability: Netlify auth token in a public Taskcluster live.log
- Target type: Projects with public CI (Taskcluster, Jenkins, GitHub Actions logs, Travis)
- Recon tools named by the researcher: none named — searched the public log for `auth:`

## How the researcher got there (recon → finding)
A public task log (`.../logs/public/logs/live.log`) contained a Netlify token with owner rights over an SRE account.

## Select this skill when
- CI hosts in scope (ci., tc., jenkins.)
- artifact/log URLs in crawl or archives

## Run the same methodology (ReconAI tools, in order)
1. katana + gau — log/artifact URLs on CI hosts
2. secretfinder on the log URLs (text files) — tokens

## Look for in the results
- tokens next to `auth:`, `TOKEN=`, `Authorization`
- deploy keys, cloud keys

## Hand-off and boundaries
Validate with a read-only identity call only if approved; never deploy.
