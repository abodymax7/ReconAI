---
name: WordPress public AJAX actions revealed by block/plugin scripts in page source
description: Select when a WordPress page embeds front-end form or block scripts that print `ajaxUrl`, `action` and `nonce` values for anonymous visitors.
triggers: wordpress, admin-ajax.php, ajaxurl, wp_ajax, nonce, gutenberg, form block, wp-block
tools: httpx, wpprobe, katana, jsendpoints
always: false
kind: real-world
report: HackerOne report 3460138
disclosed: 2026-11-08
vuln: Unauthenticated AJAX action (nopriv) abused as an open email relay
tech: WordPress sites using block/plugin front-end forms (Gutenberg Form block, contact/form plugins)
related: 
source: https://hackerone.com/reports/3460138 (WordPress (Gutenberg), disclosed 2026-11-08); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3460138 — https://hackerone.com/reports/3460138
- Program: WordPress (Gutenberg) · disclosed 2026-11-08 · severity: n/a
- Vulnerability: Unauthenticated AJAX action (nopriv) abused as an open email relay
- Target type: WordPress sites using block/plugin front-end forms (Gutenberg Form block, contact/form plugins)
- Recon tools named by the researcher: none named — read the form view script/inline config in the page HTML

## How the researcher got there (recon → finding)
The experimental Form block printed `nonce`, `ajaxUrl` and the AJAX `action` into a public script tag. The handler was registered for unauthenticated users (`wp_ajax_nopriv_...`) and trusted a client-supplied `formAction`, so anyone could make the site send email to arbitrary recipients.

## Select this skill when
- WordPress with front-end forms, newsletter, contact or search blocks
- page source contains `admin-ajax.php`, `ajaxurl`, `_ajax_nonce`, `wp_localize_script` objects

## Run the same methodology (ReconAI tools, in order)
1. httpx — WordPress fingerprint
2. wpprobe — plugin slugs/versions from source, REST namespaces
3. katana + jsendpoints on pages with forms — collect inline config objects and AJAX action names
4. analysis: list nopriv-looking actions with the parameters they take (from the JS)

## Look for in the results
- AJAX action names and nonces exposed to anonymous visitors
- parameters that name recipients, URLs, files or post IDs
- plugin/block versions matching known advisories

## Hand-off and boundaries
Recon gives the action list. Sending email or submitting forms is a test the hunter decides on; never relay real messages.
