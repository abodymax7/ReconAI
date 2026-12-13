---
name: Edge VPN portals: fingerprint the product version, then known pre-auth CVEs
description: Select when enumeration finds vpn./remote./portal. hosts or httpx titles of GlobalProtect/Fortinet portals.
triggers: global-protect, globalprotect, getconfig.esp, ssl-vpn, fortigate, pan-os, vpn
tools: subfinder, httpx, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 3238607
disclosed: 2026-01-12
vuln: Reflected XSS in an SSL-VPN config endpoint (CVE-2025-0133)
tech: Internet-facing SSL VPN portals (Palo Alto GlobalProtect getconfig.esp; FortiGate)
related: 
source: https://hackerone.com/reports/3238607 (U.S. Dept of Defense, disclosed 2026-01-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3238607 — https://hackerone.com/reports/3238607
- Program: U.S. Dept of Defense · disclosed 2026-01-12 · severity: medium
- Vulnerability: Reflected XSS in an SSL-VPN config endpoint (CVE-2025-0133)
- Target type: Internet-facing SSL VPN portals (Palo Alto GlobalProtect getconfig.esp; FortiGate)
- Recon tools named by the researcher: none named — several DoD reports found the same endpoint (`/ssl-vpn/getconfig.esp?user=`)

## How the researcher got there (recon → finding)
VPN portals were identified across DoD hosts, and the version (via `app-version` and known paths) matched CVE-2025-0133, where the `user` parameter of `getconfig.esp` is reflected unencoded.

## Select this skill when
- hosts named vpn/remote/sslvpn/gp
- httpx titles 'GlobalProtect Portal', 'FortiGate'

## Run the same methodology (ReconAI tools, in order)
1. subfinder
2. httpx — titles/servers
3. nuclei-analysis (tech, panels) — product + version

## Look for in the results
- product/version strings
- pre-auth endpoints listed in advisories for that version

## Hand-off and boundaries
This agent does not test login flows; it only records the product/version and the pre-auth endpoint for the hunter.
