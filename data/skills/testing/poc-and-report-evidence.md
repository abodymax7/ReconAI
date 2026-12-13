---
name: PoC and report evidence
description: Structuring a confirmed finding into a reproducible, triage-ready PoC — sections, controls, markers, and the follow-up questions triagers ask.
triggers: confirmed, poc, report, triage, reproduce, finding
tools:
always: false
kind: general
source: Original (ReconAI); structure distilled from well-received HackerOne reports
---

Use this when a finding is confirmed and you write the final summary and manual steps.

## Sections that worked in the provided reports
1. **Summary**: class, asset, parameter or path, auth required (none?), one-line impact.
2. **Affected asset and discovery vector**: how the endpoint was found.
   - `window.baseApiUrl` in the Angular shell; Swagger at `/index.html`.
   - Subdomain enumeration → `accessibility.<domain>`.
   - JS file path.
   Discovery also justifies scope.
3. **Steps to reproduce**: copy-pasteable curl, one step per request, each followed by its response (status,
   size, the relevant snippet).
   - Baseline first, then positive, then negative control.
   - Use a fixed User-Agent and the program's research header.
4. **Proof of impact**: the minimal read-only demonstration (token → one protected read; DB name and version;
   one table name; count of rows exposed).
5. **Scale or affected users**: sampling method and estimate.
6. **Severity reasoning**: CVSS vector with per-metric justification.
7. **Remediation**: concrete fixes (parameterised query; move the OAuth exchange to the backend; noindex plus
   anonymised display names; server-side reCAPTCHA validation).
8. **Notes**:
   - test objects created and their markers;
   - anything left behind;
   - any overstep.

## Pre-empt triager questions
- "Can you show impact?" → include the read operation or validation steps up front.
- "Is it in scope?" → explain the attack path from the in-scope asset. If it's a third-party SaaS, say so.
- "Does it still reproduce?" → retests happen months later (one retest came after 5 weeks). Note exact dates;
  keep the evidence files (fingerprints such as sha256 of exposed files help).
- Related findings on sibling hosts: reference earlier accepted reports in the same program (cite the earlier report number
  as a precedent).

## Evidence hygiene
- Redact live secrets in anything except the program report itself; show only a prefix of the token.
- Keep screenshots of execution showing `document.domain`, not just `alert(1)`.
- Timestamps in UTC; your IP if the program asks; marker IDs for stored payloads.
