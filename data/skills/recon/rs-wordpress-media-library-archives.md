---
name: WordPress media library listing premium plugin ZIPs and backups
description: Select when a WordPress site exposes the REST media route (default) — check application-type uploads.
triggers: wordpress, wp-content/uploads, wp-json/wp/v2/media, .zip, revslider, elementor, media
tools: httpx, wpprobe, ffuf-exposure
always: false
kind: real-world
report: HackerOne report 3839889
disclosed: 2026-07-06
vuln: Premium plugin packages with license keys publicly downloadable from wp-content/uploads
tech: WordPress sites where admins uploaded plugin ZIPs/backups through the media library
related: 
source: https://hackerone.com/reports/3839889 (Essity, disclosed 2026-07-06); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3839889 — https://hackerone.com/reports/3839889
- Program: Essity · disclosed 2026-07-06 · severity: medium
- Vulnerability: Premium plugin packages with license keys publicly downloadable from wp-content/uploads
- Target type: WordPress sites where admins uploaded plugin ZIPs/backups through the media library
- Recon tools named by the researcher: none named — `curl /wp-json/wp/v2/media?per_page=100&media_type=application`

## How the researcher got there (recon → finding)
Querying the REST media route filtered to `media_type=application` listed 29 ZIP archives in `/wp-content/uploads/YYYY/MM/` — premium plugins (Slider Revolution, ACF Pro, Ultimate Elementor, Wordfence) with embedded license tokens, downloadable without authentication.

## Select this skill when
- any WordPress site (cheap check)
- wpprobe flags 'media library application files'

## Run the same methodology (ReconAI tools, in order)
1. httpx
2. wpprobe — media library application files (zip/sql/bak/csv)
3. ffuf-exposure (`custom/exposure-files.txt`) — directory listing of uploads/backups folders

## Look for in the results
- ZIP/SQL/backup files in uploads
- plugin names + versions inside file names (also reveals outdated plugins)
- directory listing on /wp-content/uploads/

## Hand-off and boundaries
Note file names and sizes; do not download licensed packages or extract keys beyond confirming the file type.
