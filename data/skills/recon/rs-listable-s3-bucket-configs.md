---
name: Publicly listable S3 buckets with JSON/config files
description: Select when page source or JS references S3/GCS buckets.
triggers: s3, amazonaws, bucket, listbucketresult, config.json, json
tools: katana, jsendpoints, extlinks
always: false
kind: real-world
report: HackerOne report 3382796
disclosed: 2025-11-14
vuln: Bucket listing exposing configuration and versioned JSON files
tech: S3 buckets referenced by web apps (config, feature flags)
related: 
source: https://hackerone.com/reports/3382796 (AWS VDP (Twitch), disclosed 2025-11-14); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3382796 — https://hackerone.com/reports/3382796
- Program: AWS VDP (Twitch) · disclosed 2025-11-14 · severity: low
- Vulnerability: Bucket listing exposing configuration and versioned JSON files
- Target type: S3 buckets referenced by web apps (config, feature flags)
- Recon tools named by the researcher: none named — curl on the bucket URL

## How the researcher got there (recon → finding)
A bucket returned a `ListBucketResult` listing JSON/config files (feature flags, internal endpoints); the reporter deliberately did not open the objects.

## Select this skill when
- bucket hostnames in JS/HTML
- config/manifest JSON loaded from storage

## Run the same methodology (ReconAI tools, in order)
1. katana + jsendpoints — storage URLs
2. extlinks — listability of every linked bucket

## Look for in the results
- listable buckets
- config/backup object names

## Hand-off and boundaries
Listing is the finding; don't bulk-download.
