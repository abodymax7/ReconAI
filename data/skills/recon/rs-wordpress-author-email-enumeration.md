---
name: WordPress author enumeration exposing emails as display names
description: Select when a WordPress site has many registered users (loyalty, membership, community, forum, contest) and author archives or the REST users route respond.
triggers: wordpress, wp-json, /author/, ?author=, loyalty, members, registered users, wp-content
tools: httpx, wpprobe, katana
always: false
kind: real-world
report: HackerOne report 3840113
disclosed: 2026-11-10
vuln: Mass PII exposure (emails) via sequential author IDs, REST users, author RSS
tech: WordPress loyalty/membership/community sites with many registered users
related: 
source: https://hackerone.com/reports/3840113 (Essity, disclosed 2026-11-10); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3840113 — https://hackerone.com/reports/3840113
- Program: Essity · disclosed 2026-11-10 · severity: critical
- Vulnerability: Mass PII exposure (emails) via sequential author IDs, REST users, author RSS
- Target type: WordPress loyalty/membership/community sites with many registered users
- Recon tools named by the researcher: none named — curl requests against `/?author=N`, `/wp-json/wp/v2/users/<id>`, robots.txt

## How the researcher got there (recon → finding)
The loyalty site resolved `/?author=N` for every user up to 123,109 (404 after). The `<title>` of almost every author page contained the user's email because emails were used as display names; the REST users route and author RSS leaked the same. A 250-ID sample (98.4% emails) gave the scale; robots.txt and missing noindex showed the pages were indexable.

## Select this skill when
- WordPress confirmed and the site has user accounts (members area, loyalty points, forum, comments by members)
- wpprobe reports REST users listing, author archives or an author sitemap

## Run the same methodology (ReconAI tools, in order)
1. httpx — confirm WordPress
2. wpprobe (authors 3-5) — REST users, `?author=1..N` titles, author sitemaps, email-like display names
3. katana — find author/profile URL patterns and robots.txt/noindex
4. analysis: estimate the ID range with a few binary-search requests and a small spread sample (≤ a few hundred), never mass-collect

## Look for in the results
- display names or slugs that are email addresses
- highest valid author ID (scale)
- no `noindex` on author pages, no `Disallow: /author/`
- staging copies sharing the same users

## Hand-off and boundaries
Store counts and domains only, not addresses. Username-only enumeration is usually rejected; emails/PII at scale is the finding.
