---
name: Broken social media links in site footers
description: Select when a public site links to social profiles (footer/header).
triggers: facebook.com, twitter.com, instagram.com, linkedin.com, footer, social
tools: katana, extlinks
always: false
kind: real-world
report: HackerOne report 3119034
disclosed: 2025-05-30
vuln: Facebook username takeover via a deleted account linked from the footer
tech: Corporate/brand sites with social icons
related: 
source: https://hackerone.com/reports/3119034 (Omise (Opn), disclosed 2025-05-30); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3119034 — https://hackerone.com/reports/3119034
- Program: Omise (Opn) · disclosed 2025-05-30 · severity: low
- Vulnerability: Facebook username takeover via a deleted account linked from the footer
- Target type: Corporate/brand sites with social icons
- Recon tools named by the researcher: none named (an online username checker was used)

## How the researcher got there (recon → finding)
The footer Facebook icon pointed to a deleted account whose username was available, so anyone could register it and impersonate the brand.

## Select this skill when
- brand/marketing sites, regional sites

## Run the same methodology (ReconAI tools, in order)
1. katana — main pages
2. extlinks — social links to verify

## Look for in the results
- social profiles that no longer exist
- renamed brands with old handles

## Hand-off and boundaries
Verify availability; never register the handle without program permission.
