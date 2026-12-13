---
name: Application error logs in the web root containing SQL INSERTs with PII
description: Select when the site has order/registration/payment features built in-house and shows log-like files in crawl data.
triggers: error_log, error log, .log, order, insert into, logs
tools: httpx, katana, ffuf-exposure
always: false
kind: real-world
report: HackerOne report 3242830
disclosed: 2026-01-12
vuln: Cleartext PII in a public ORDER_ERROR_LOG
tech: Custom e-commerce/order apps on education/government sites
related: 
source: https://hackerone.com/reports/3242830 (U.S. Dept of Defense, disclosed 2026-01-12); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3242830 — https://hackerone.com/reports/3242830
- Program: U.S. Dept of Defense · disclosed 2026-01-12 · severity: high
- Vulnerability: Cleartext PII in a public ORDER_ERROR_LOG
- Target type: Custom e-commerce/order apps on education/government sites
- Recon tools named by the researcher: none named

## How the researcher got there (recon → finding)
An `ORDER_ERROR_LOG` file was publicly readable and contained complete failed SQL INSERT statements with customers' names, emails, phones, addresses and amounts.

## Select this skill when
- custom order/booking modules
- crawl/archive URLs with log, err, trace in names

## Run the same methodology (ReconAI tools, in order)
1. httpx
2. katana + archive URLs — log-looking names
3. ffuf-exposure (`custom/exposure-files.txt`) — error logs

## Look for in the results
- `INSERT INTO` lines, emails, phone numbers in logs
- log rotation names (.1, .old)

## Hand-off and boundaries
Count records; never copy personal data into findings.
