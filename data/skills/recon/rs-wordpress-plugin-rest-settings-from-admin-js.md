---
name: Plugin REST routes discovered in the REST index and plugin admin JavaScript
description: Select when the REST index lists plugin namespaces with settings/config/export routes (wpprobe 'plugin rest route').
triggers: wordpress, jet-elements, jet-woo, crocoblock, elementor, plugin-settings, wp-json
tools: httpx, wpprobe, jsendpoints
always: false
kind: real-world
report: HackerOne report 3839914
disclosed: 2026-07-06
vuln: Unauthenticated modification of plugin settings (Crocoblock/Jet plugins)
tech: WordPress + Elementor + Crocoblock Jet plugins (jet-elements, jet-woo-builder)
related: 
source: https://hackerone.com/reports/3839914 (Essity, disclosed 2026-07-06); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3839914 — https://hackerone.com/reports/3839914
- Program: Essity · disclosed 2026-07-06 · severity: medium
- Vulnerability: Unauthenticated modification of plugin settings (Crocoblock/Jet plugins)
- Target type: WordPress + Elementor + Crocoblock Jet plugins (jet-elements, jet-woo-builder)
- Recon tools named by the researcher: none named — REST namespaces and the plugin's own `jet-elements-admin.js` showed the request format

## How the researcher got there (recon → finding)
Three Jet plugins registered `POST /wp-json/<plugin>-api/v1/plugin-settings` without a permission callback. The plugin's admin JS showed the exact request format; a malformed body returned a parse error (proof the route processes input) and `{}` returned 'Settings have been saved'.

## Select this skill when
- wpprobe lists namespaces like `jet-*`, or routes containing settings/options/export
- Elementor/Crocoblock plugins in page source

## Run the same methodology (ReconAI tools, in order)
1. httpx
2. wpprobe — REST namespaces and settings-like routes
3. jsendpoints on plugin admin JS URLs found in source — request format

## Look for in the results
- settings/config routes in non-core namespaces
- routes returning 200/400 (processing) instead of 401 without auth

## Hand-off and boundaries
Recon lists the routes; checking whether they accept writes changes state — leave to the hunter's explicit decision (a malformed-body 400 is the safest signal).
