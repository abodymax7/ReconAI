---
name: Search-engine dorks for marked documents on the target's domains
description: Select when the organisation publishes many documents (PDF/DOCX) on its sites.
triggers: pdf, fouo, confidential, internal use, filetype, documents
tools: gau, waybackurls, katana, pdfmeta
always: false
kind: real-world
report: HackerOne report 3291053
disclosed: 2026-01-12
vuln: Exposed FOUO documents including passport data, indexed by Google
tech: Government/enterprise sites publishing PDFs
related: 
source: https://hackerone.com/reports/3291053 (U.S. Dept of Defense, disclosed 2026-01-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3291053 — https://hackerone.com/reports/3291053
- Program: U.S. Dept of Defense · disclosed 2026-01-12 · severity: medium
- Vulnerability: Exposed FOUO documents including passport data, indexed by Google
- Target type: Government/enterprise sites publishing PDFs
- Recon tools named by the researcher: Google dork `intitle:FOUO filetype:pdf` (search engine, no tool)

## How the researcher got there (recon → finding)
A Google query for FOUO-marked PDFs led, on the second results page, to a government-hosted file containing a person's passport pages.

## Select this skill when
- sites with /documents/, /files/, /uploads/ PDFs

## Run the same methodology (ReconAI tools, in order)
1. gau + waybackurls — historical document URLs (pdf, docx, xlsx)
2. katana — current document links
3. pdfmeta — titles/authors/markings of PDFs
4. manual (hunter): search-engine dorks with site: and markings

## Look for in the results
- document titles/markings like FOUO, internal, confidential, draft
- personal data in metadata

## Hand-off and boundaries
ReconAI has no search-engine API; dorks are suggested in manual_checks. Do not redistribute documents.
