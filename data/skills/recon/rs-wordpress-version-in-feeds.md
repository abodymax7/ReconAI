---
name: WordPress core version in feeds/XML
description: Select when any WordPress site — as a fingerprint step, not a finding.
triggers: wordpress, feed, generator, ?v=, rss
tools: wpprobe, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 3198394
disclosed: 2025-06-13
vuln: CMS version disclosure in an XML feed
tech: WordPress marketing sites
related: 
source: https://hackerone.com/reports/3198394 (Hemi Labs VDP, disclosed 2025-06-13); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3198394 — https://hackerone.com/reports/3198394
- Program: Hemi Labs VDP · disclosed 2025-06-13 · severity: none
- Vulnerability: CMS version disclosure in an XML feed
- Target type: WordPress marketing sites
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
The feed's generator tag revealed the exact WordPress version. Reported alone it has no severity; its value is choosing version-specific checks.

## Select this skill when
- WordPress confirmed

## Run the same methodology (ReconAI tools, in order)
1. wpprobe — version from generator/feed

## Look for in the results
- exact version vs current release and advisories

## Hand-off and boundaries
Use the version to select other skills (e.g. batch endpoint); don't report it alone.
