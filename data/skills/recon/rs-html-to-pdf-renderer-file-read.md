---
name: Public HTML-to-PDF service → renderer fingerprint (ABCpdf file read)
description: Select when a public site offers PDF generation/export (product sheets, reports, 'print to PDF') or exposes .asmx/JSON services that return PDFs.
triggers: pdf, .asmx, pdfservice, abcpdf, wkhtmltopdf, generate pdf, download pdf, print
tools: httpx, katana, jsendpoints, pdfmeta, nuclei-analysis
always: false
kind: real-world
report: HackerOne report 4191812
disclosed: 2026-11-18
vuln: Unauthenticated local file read via server-side HTML-to-PDF rendering (file:// in rendered HTML)
tech: ASP.NET / IIS site (.asmx web services) with a public 'download as PDF' feature
related: 
source: https://hackerone.com/reports/4191812 (Essity, disclosed 2026-11-18); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 4191812 — https://hackerone.com/reports/4191812
- Program: Essity · disclosed 2026-11-18 · severity: high
- Vulnerability: Unauthenticated local file read via server-side HTML-to-PDF rendering (file:// in rendered HTML)
- Target type: ASP.NET / IIS site (.asmx web services) with a public 'download as PDF' feature
- Recon tools named by the researcher: none named — the discovery came from the site's own PDF export endpoint and the metadata of the PDF it returned (Producer: ABCpdf)

## How the researcher got there (recon → finding)
The researcher found a public JSON web service (`/api/services/spa/PdfService.asmx/...PdfDoc`) used by the shop front-end to build product PDFs from fields in the request. The PDF it returned named its generator (ABCpdf with an old Gecko engine). Knowing the renderer, they placed an iframe pointing to a `file:///` URL inside one of the HTML fields; the renderer embedded local files and directory listings in the PDF.

## Select this skill when
- httpx/nuclei-analysis show ASP.NET/IIS, or crawl results contain `.asmx`, `/PdfService`, `pdf=`, `export`, `print` endpoints
- the site serves generated PDFs (download buttons, product sheets, invoices of public data)
- pdfmeta reports a server-side HTML renderer (ABCpdf, wkhtmltopdf, PhantomJS, headless Chrome, DOMPDF)

## Run the same methodology (ReconAI tools, in order)
1. httpx on the roots — confirm stack (ASP.NET, IIS) and live hosts
2. katana (depth 2-3) and jsendpoints on the live site — collect `.asmx`, `/api/services/`, `pdf`, `export`, `print` endpoints and the JS that calls them
3. pdfmeta on PDF URLs found by the crawl (or on pages with PDF links) — identify Producer/Creator
4. nuclei-analysis (tech, exposures) on the host — version/stack confirmation
5. hand the endpoint + renderer name to analysis; the request shape comes from the JS that calls the service

## Look for in the results
- PDF Producer/Creator naming an HTML engine and its version (old engines = file:// and SSRF risk)
- JSON/SOAP endpoints that accept HTML or rich-text fields that end up in the PDF
- WSDL/`?op=` listings on `.asmx` services revealing other methods
- generated PDFs that embed user-supplied text verbatim

## Hand-off and boundaries
Recon ends at: endpoint, accepted fields, renderer name/version. Proving file read (file:// in an iframe, read one harmless file such as win.ini) is a manual test for the hunter; never read secrets.
