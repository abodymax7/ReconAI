---
name: WordPress SEO author sitemaps listing users
description: Select when a WordPress site has SEO sitemaps.
triggers: wordpress, author-sitemap.xml, sitemap, yoast, rank math
tools: wpprobe, katana
always: false
kind: real-world
report: HackerOne report 2981756
disclosed: 2025-02-12
vuln: User and email disclosure via author-sitemap.xml
tech: WordPress with Yoast/RankMath sitemaps
related: 
source: https://hackerone.com/reports/2981756 (Autodesk, disclosed 2025-02-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 2981756 — https://hackerone.com/reports/2981756
- Program: Autodesk · disclosed 2025-02-12 · severity: critical
- Vulnerability: User and email disclosure via author-sitemap.xml
- Target type: WordPress with Yoast/RankMath sitemaps
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
`author-sitemap.xml` was enabled and listed authors whose slugs/names exposed usernames and emails.

## Select this skill when
- Yoast/RankMath detected
- sitemap_index.xml exists

## Run the same methodology (ReconAI tools, in order)
1. wpprobe — author sitemaps
2. katana — sitemap index

## Look for in the results
- email-like slugs
- admin usernames

## Hand-off and boundaries
Emails count; usernames alone usually don't.
