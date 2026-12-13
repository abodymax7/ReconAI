---
name: Front-end forms printing nonces that unlock nopriv AJAX search of drafts
description: Select when a public page on a WordPress site contains a front-end submission/edit form with post pickers.
triggers: wordpress, acf_form, admin-ajax.php, acf/fields, post_object, relationship, nonce, front-end submission
tools: httpx, wpprobe, katana, jsendpoints
always: false
kind: real-world
report: HackerOne report 3893632
disclosed: 2026-09-28
vuln: Unauthenticated disclosure of draft/private/pending post titles and IDs
tech: WordPress sites with front-end submission/editing forms (acf_form) and post_object/relationship fields
related: 
source: https://hackerone.com/reports/3893632 (WordPress (Secure Custom Fields), disclosed 2026-09-28); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3893632 — https://hackerone.com/reports/3893632
- Program: WordPress (Secure Custom Fields) · disclosed 2026-09-28 · severity: medium
- Vulnerability: Unauthenticated disclosure of draft/private/pending post titles and IDs
- Target type: WordPress sites with front-end submission/editing forms (acf_form) and post_object/relationship fields
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
The plugin registered unauthenticated AJAX query handlers for post-picker fields with `post_status` defaulting to any. The per-field nonce was printed on public pages with the form, and anonymous nonces are shared, so any visitor could search non-public post titles via admin-ajax with a keyword.

## Select this skill when
- WordPress pages with 'submit a post', job/event submission, directory listing forms
- page source includes `acf.data`, `acf/fields/*/query` or similar nonces

## Run the same methodology (ReconAI tools, in order)
1. httpx
2. wpprobe — plugin versions
3. katana — find pages with front-end forms
4. jsendpoints on those pages — AJAX action names and parameters

## Look for in the results
- AJAX actions with `query`/`search` in the name
- nonces visible to logged-out visitors
- plugin version vs fixed version

## Hand-off and boundaries
Hand action names/nonce locations to analysis; searching drafts is a manual, minimal check.
