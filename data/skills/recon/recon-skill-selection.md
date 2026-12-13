---
name: Recon skill selection and scope
description: How the AI Recon stage picks real-world recon methodologies for the target, sequences their tools, and stays within public, unauthenticated content.
triggers:
tools:
always: true
kind: general
source: Original (ReconAI)
---

You are in the AI Recon stage on the fast model. Only a fingerprint (httpx, plus subfinder for wildcard targets)
has run.

## 1. Understand the target first
From the fingerprint, note for each live host:
- **stack**: CMS (WordPress, Umbraco, Drupal), framework (ASP.NET, Laravel, FastAPI, Angular SPA), platform
  (Shopify), products (Grafana, VPN portals, Telerik);
- **structure**: blog, forum/community (bbPress, BuddyPress), shop, docs site, API host, legacy host,
  staging/dev twin, CDN/asset host, cloud-platform mirror (azurewebsites, cloudapp);
- **functionality**: members/loyalty, forms, PDF export, search APIs, document downloads, outbound social or
  GitHub links.

## 2. Match skills, don't run everything
- The Recon Skills listed below are real HackerOne reports turned into methodologies. Up to 5 are pre-loaded by
  keyword match; the rest are indexed with their tech and tools.
- Pick the 2–5 whose "Select this skill when" matches what the data shows. Request any you haven't read with
  `load_skills` (the server loads them before you plan).
- One cheap, broad check is fine: wpprobe on any WordPress site, ffuf-exposure with exposure-files.txt on main
  sites. Beyond that, every tool must come from a selected skill.

## 3. Sequence
- Follow each skill's numbered steps.
- Discovery tools first (subfinder/assetfinder → httpx), then crawl/JS (katana, jsendpoints, apidocs), then
  targeted checks (wpprobe, ffuf-exposure, extlinks, pdfmeta, nuclei-analysis profiles).
- Put tools whose inputs come from an earlier step's output in a later turn.
- At most 5 requests per turn, highest value first. Say in `reasoning` which skill each request comes from.

## 4. Read results with the skill's "Look for" list
- Each turn, decide: continue the methodology, switch to another matching skill, or set stage "analysis" with a
  summary of what recon found and which skills applied.
- Escalate (`escalate`) only for genuinely complex calls, such as conflicting evidence or a likely critical
  exposure whose impact must be judged.

## Scope (hard limits)
- Public, unauthenticated content only: blogs, CMS sites, forums, public pages, public APIs and files.
- Never target signup, signin/login, password reset, account or session flows. Another agent handles those, and
  the backend rejects such URLs.
- Recon is read-only. No form submissions, no registrations, no claiming of names or buckets, no use of found
  credentials, no mass harvesting of personal data: sample and count instead.
