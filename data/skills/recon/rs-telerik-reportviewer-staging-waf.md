---
name: Staging subdomains with Telerik handlers behind an F5 ASM WAF
description: Select when enumeration shows staging/test subdomains of ASP.NET apps or page source references Telerik handlers.
triggers: telerik, .axd, reportviewer, asp.net, staging, f5, big-ip, webresource.axd
tools: subfinder, httpx, wafw00f, ffuf-exposure, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 3135626
disclosed: 2026-01-12
vuln: Reflected XSS in Telerik.ReportViewer.axd with an F5 BIG-IP ASM bypass
tech: ASP.NET WebForms apps using Telerik UI/Reporting; staging subdomains; F5 BIG-IP ASM
related: 
source: https://hackerone.com/reports/3135626 (U.S. Dept of Defense, disclosed 2026-01-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3135626 — https://hackerone.com/reports/3135626
- Program: U.S. Dept of Defense · disclosed 2026-01-12 · severity: medium
- Vulnerability: Reflected XSS in Telerik.ReportViewer.axd with an F5 BIG-IP ASM bypass
- Target type: ASP.NET WebForms apps using Telerik UI/Reporting; staging subdomains; F5 BIG-IP ASM
- Recon tools named by the researcher: none named (BrowserStack used only to confirm the Safari-only event fired)

## How the researcher got there (recon → finding)
On a staging subdomain the `Telerik.ReportViewer.axd` handler reflected input. The F5 ASM blocked common event handlers, but fuzzing found a Safari-specific handler on `<audio>` that it did not filter, plus an obfuscated eval construction.

## Select this skill when
- hostnames with staging/stage/test/uat
- page source with `Telerik.Web.UI`, `.axd` handlers
- wafw00f: F5 BIG-IP

## Run the same methodology (ReconAI tools, in order)
1. subfinder — staging hosts
2. httpx — ASP.NET/IIS fingerprint
3. wafw00f — WAF vendor
4. ffuf-exposure (`custom/platform-endpoints.txt`) — Telerik/.axd handlers
5. nuclei-analysis (tech, panels) — Telerik versions

## Look for in the results
- Telerik handler paths and versions
- staging hosts with weaker hardening than production
- WAF vendor to inform payload choice

## Hand-off and boundaries
Hand handler + parameters to Testing (dalfox) with the WAF noted.
