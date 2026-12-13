---
name: Legacy internet-facing CGI tools on old hostnames
description: Select when enumeration finds old-looking hosts (numbered server names, legacy ERP/LANSA, cgi-bin paths).
triggers: cgi-bin, perl, .cgi, lansaweb, legacy, toolbox, ping, traceroute
tools: subfinder, httpx, katana, ffuf-exposure, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 3793533
disclosed: 2026-06-23
vuln: Reflected XSS in a legacy Perl 'Network Toolbox' CGI; internal info in page source
tech: Legacy hosts (cgi-bin, Perl, LANSA/old ERP web front-ends) on corporate domains
related: 
source: https://hackerone.com/reports/3793533 (Essity, disclosed 2026-06-23); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3793533 — https://hackerone.com/reports/3793533
- Program: Essity · disclosed 2026-06-23 · severity: high
- Vulnerability: Reflected XSS in a legacy Perl 'Network Toolbox' CGI; internal info in page source
- Target type: Legacy hosts (cgi-bin, Perl, LANSA/old ERP web front-ends) on corporate domains
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
A legacy CGI network toolbox (`?action=Run_Cmd&ip=...&packet_size=...`) echoed a non-integer `packet_size` raw into an `<h3>` error, giving reflected XSS without auth or CSP. The page source also leaked internal hosts, a management IP and an SNMP community string.

## Select this skill when
- hostnames like s000xxxx, legacy, old, intranet mirrors
- httpx shows Apache/old IIS with `/cgi-bin/`

## Run the same methodology (ReconAI tools, in order)
1. subfinder on the root
2. httpx — titles, servers
3. katana — cgi-bin scripts and their parameters
4. ffuf-exposure (`custom/platform-endpoints.txt`) — `cgi-bin/`
5. nuclei-analysis (panels, exposures)

## Look for in the results
- CGI scripts with diagnostic functions (ping, nslookup)
- error messages echoing parameters
- internal IPs, hostnames, community strings in HTML comments/source

## Hand-off and boundaries
Do not run diagnostic commands against third parties; reflection checks only.
