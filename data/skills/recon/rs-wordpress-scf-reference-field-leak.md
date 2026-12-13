---
name: WordPress custom-field plugins leaking private/draft posts to anonymous visitors
description: Select when a WordPress site uses ACF/SCF (acf namespace in REST, acf scripts, front-end acf_form) and shows related-post widgets or exposes ACF data in REST.
triggers: wordpress, acf, secure custom fields, scf, acf_form, relationship, post_object, wp-json/acf
tools: httpx, wpprobe, katana
always: false
kind: real-world
report: HackerOne report 4152553
disclosed: 2026-11-05
vuln: Unauthenticated disclosure of private, draft and password-protected post content
tech: WordPress sites using ACF/Secure Custom Fields reference fields (post object, relationship) on public pages or REST
related: 
source: https://hackerone.com/reports/4152553 (WordPress (Secure Custom Fields), disclosed 2026-11-05); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 4152553 — https://hackerone.com/reports/4152553
- Program: WordPress (Secure Custom Fields) · disclosed 2026-11-05 · severity: high
- Vulnerability: Unauthenticated disclosure of private, draft and password-protected post content
- Target type: WordPress sites using ACF/Secure Custom Fields reference fields (post object, relationship) on public pages or REST
- Recon tools named by the researcher: none named — code review of the plugin plus requests to the public site

## How the researcher got there (recon → finding)
Reference fields resolved stored post IDs with `post_status=any` and no read check, so the referenced draft/private/password-protected posts (body and even the post password) were returned to anonymous callers through the field output, while core WordPress returned 404/401 for the same posts.

## Select this skill when
- wpprobe lists an `acf` namespace or `advanced-custom-fields`/`secure-custom-fields` plugin slug
- public pages render related posts or front-end forms built with ACF

## Run the same methodology (ReconAI tools, in order)
1. httpx — WordPress
2. wpprobe — plugin slug + version, REST namespaces, routes containing `acf`
3. katana — pages with front-end forms or related-content blocks
4. analysis: compare plugin version with the patched releases named in advisories; note REST routes returning ACF fields

## Look for in the results
- ACF/SCF version below the fixed release
- REST responses with `acf` objects containing post IDs not visible elsewhere
- front-end `acf_form` pages (nonces printed to anonymous users)

## Hand-off and boundaries
Read-only comparison of what core vs plugin returns; do not submit forms or guess passwords.
