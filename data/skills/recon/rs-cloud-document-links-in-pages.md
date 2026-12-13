---
name: Public pages linking to editable cloud spreadsheets/drives
description: Select when the site links to shared documents (forms, schedules, rosters).
triggers: docs.google.com, spreadsheets, drive.google.com, onedrive, sharepoint
tools: katana, extlinks
always: false
kind: real-world
report: HackerOne report 2682079
disclosed: 2025-02-12
vuln: Publicly editable Google Spreadsheet with personal data
tech: Sites of organisations using Google Workspace/OneDrive for public notices
related: 
source: https://hackerone.com/reports/2682079 (U.S. Dept of Defense, disclosed 2025-02-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 2682079 — https://hackerone.com/reports/2682079
- Program: U.S. Dept of Defense · disclosed 2025-02-12 · severity: medium
- Vulnerability: Publicly editable Google Spreadsheet with personal data
- Target type: Sites of organisations using Google Workspace/OneDrive for public notices
- Recon tools named by the researcher: none named — searched the page for 'spreadsheets'

## How the researcher got there (recon → finding)
A page linked to a Google Sheet that anyone could edit, containing student leave data.

## Select this skill when
- schools, units, community sites with linked sheets/drives

## Run the same methodology (ReconAI tools, in order)
1. katana
2. extlinks — shared document links

## Look for in the results
- edit-access links
- personal data in shared docs

## Hand-off and boundaries
Open read-only; never edit.
