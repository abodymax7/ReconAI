---
name: Real-world — path traversal, LFI and SSRF
description: File-read and server-side request flaws from disclosed reports (Grafana plugin traversal, download-url SSRF to cloud metadata) and the minimal proof each needs.
triggers: file=, path=, url=, download, include, traversal, ../, %2f, grafana, metadata, 169.254.169.254, fetch, proxy, webhook, import
tools: nuclei
always: false
kind: real-world
classes: path-traversal, lfi, ssrf
related: nuclei-vulnerability-testing
source: Public disclosures MTN 1427086, DoD 1639364, GitLab 827052, DoD 1624140, Shopify 341876, Snapchat 530974
---

## Case studies
- **MTN #1427086**: Grafana 8.x `/public/plugins/mysql/` + `..%2F` chain gave an unauthenticated file read
  (CVE-2021-43798 class). Critical. Proof by reading config files. A nuclei CVE template with `tags=grafana`
  finds exactly this.
- **DoD #1639364**: a `filePathDownload` parameter; traversal worked only when starting from a valid directory
  prefix. Keep the legitimate prefix when testing.
- **GitLab #827052**: traversal in a markdown image path copied server files when an issue was moved. Indirect
  sinks exist.
- **DoD #1624140**: `/api/v1/download-url?url=http://169.254.169.254/latest/meta-data/` returned the metadata
  listing. $1,000. The report went further and pulled role credentials; the listing alone was enough.
- **Shopify #341876**: SSRF to GCP metadata, then a token, then kube-env, then cluster credentials. Critical.
  This shows the escalation path to *describe*, not to execute.
- **Snapchat #530974**: DNS rebinding bypassed SSRF filters.

## How to test
1. Candidates: parameters named `file`, `path`, `page`, `template`, `download`, `url`, `uri`, `src`, `dest`,
   `callback`, `webhook`, `feed`, `import`; known products with traversal CVEs (Grafana, Confluence,
   Fortinet, Citrix).
2. nuclei:
   - `cves` with tags for the identified product;
   - `dast_templates` + `dast` on parameterised URLs (LFI, redirect, SSTI);
   - SSRF templates need `oob` (only if the hunter allows it).
3. Manual checks:
   - LFI: one benign file, e.g. the app's own config or `/etc/hostname`. Show that the encoded variants matter.
   - SSRF: first an external canary you control (if allowed), then `http://169.254.169.254/latest/meta-data/`
     (AWS) or `metadata.google.internal` with its header (GCP) — the **listing only**. Never fetch credentials.

## Severity
Unauthenticated arbitrary file read: critical/high. SSRF reaching metadata: high/critical. Blind SSRF with only
a DNS callback: low to medium.
