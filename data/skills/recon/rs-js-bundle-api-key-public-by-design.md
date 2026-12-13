---
name: API keys in documentation-site JS bundles (and when they are public by design)
description: Select when the target has developer docs/static sites with bundled JS.
triggers: docusaurus, algolia, main.js, apikey, developer, docs, assets/js
tools: katana, jsendpoints, secretfinder
always: false
kind: real-world
report: HackerOne report 2923061
disclosed: 2025-07-18
vuln: API key in a public JS bundle — closed as not applicable (public search key)
tech: Docusaurus/static documentation sites with Algolia search
related: 
source: https://hackerone.com/reports/2923061 (1Password, disclosed 2025-07-18); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 2923061 — https://hackerone.com/reports/2923061
- Program: 1Password · disclosed 2025-07-18 · severity: none
- Vulnerability: API key in a public JS bundle — closed as not applicable (public search key)
- Target type: Docusaurus/static documentation sites with Algolia search
- Recon tools named by the researcher: none named — direct read of assets/js/main.<hash>.js

## How the researcher got there (recon → finding)
A key was found in the docs site's main bundle; the program closed it as N/A because it was a search-only Algolia key designed to be public.

## Select this skill when
- docs/developer subdomains
- static site generators (Docusaurus, Gatsby, Next export)

## Run the same methodology (ReconAI tools, in order)
1. katana — JS bundles
2. secretfinder — keys
3. jsendpoints — APIs the bundle calls

## Look for in the results
- keys by type: Algolia search/Maps browser keys are public; admin/write keys are not

## Hand-off and boundaries
Classify keys before reporting (see Analysis skill 'SecretFinder triage').
