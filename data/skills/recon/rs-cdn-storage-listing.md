---
name: CDN hostname returning raw object-storage listings
description: Select when the site serves assets from cdn./static./media./assets. hosts or S3/GCS URLs.
triggers: cdn, listbucketresult, s3, amazonaws, cloudfront, storage, etag, assets
tools: subfinder, httpx, extlinks, ffuf-exposure
always: false
kind: real-world
report: HackerOne report 3346375
disclosed: 2026-01-12
vuln: Public bucket listing (keys, sizes, dates, ETags) behind a CDN URL
tech: Static asset CDNs backed by S3/compatible storage
related: 
source: https://hackerone.com/reports/3346375 (U.S. Dept of Defense, disclosed 2026-01-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3346375 — https://hackerone.com/reports/3346375
- Program: U.S. Dept of Defense · disclosed 2026-01-12 · severity: low
- Vulnerability: Public bucket listing (keys, sizes, dates, ETags) behind a CDN URL
- Target type: Static asset CDNs backed by S3/compatible storage
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
A CDN URL's root returned an XML `ListBucketResult` with every object key, size, LastModified and ETag, although objects themselves were access-controlled — a map of internal content and activity.

## Select this skill when
- asset hosts (cdn, static, media, files) found by subfinder/crawl
- S3/GCS/Azure links in page source

## Run the same methodology (ReconAI tools, in order)
1. subfinder — cdn/static/media hosts
2. httpx — root response of asset hosts (XML?)
3. extlinks on main pages — linked buckets and whether they list

## Look for in the results
- `<ListBucketResult>` / `<EnumerationResults>` at roots
- object keys revealing internal names, backups, exports

## Hand-off and boundaries
Listing proves the issue; do not download objects except to confirm one is public.
