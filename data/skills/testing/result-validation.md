---
name: Result validation and false positives
description: How to confirm or reject testing-tool output — controls, true/false pairs, timing baselines, context checks, and per-tool false-positive patterns.
triggers:
tools: dalfox, sqlmap, crlfuzz, ffuf, nuclei
always: true
kind: general
source: Original (ReconAI); proof patterns from disclosed reports (boolean-pair SQLi proof, WAF control requests) and DoD/Equifax disclosures
---

A finding is confirmed only when a control shows the effect comes from your input and nothing else.

## Universal controls
- **Pair test**: change exactly one thing.
  - WDM SQLi: `zzz') OR 1=1--` returned 22,911 bytes and 179 rows; `zzz') OR 1=2--` returned 29 bytes and 0 rows.
  - Same impossible base term, only the condition differs. That pair is the proof.
- **Timing with a baseline**: about 0.2 s normal, 6.43 s with `WAITFOR DELAY '0:0:6'`, 0 s with `'0:0:0'`.
  - Repeat at least twice.
  - Use different delays (3 s, then 6 s) to show the delay scales with the input.
- **Negative control on the bypass**: the chatbot reporter showed both header orders, and both were blocked,
  before the bypass order passed. This rules out "ordering is incidental".
- **Non-existent control**: an ID that never existed returned 200 with an empty list. That proved deleted data
  was orphaned, not that the endpoint answers for anything.
- **Reproduce outside the tool**: a single curl request or browser visit must show the behaviour.

## Per tool
- **dalfox**:
  - `V` (verified): payload executed in its headless-free check. Still open the PoC in a browser.
  - `R` (reflected): the payload appears in the response, but encoding or context may neutralise it. Check
    whether `"`, `<` and `>` survive in the actual context.
  - `G` (grep): pattern match only; weakest.
  - Common false positives: reflection inside a JSON response served as `application/json`; reflection in an
    HTML comment or `<textarea>` without breakout; CSP blocking inline handlers (still reportable, but impact
    drops).
- **sqlmap**:
  - Trust "parameter X is vulnerable" with a technique name.
  - Distrust boolean-only results on pages with dynamic content (ads, timestamps, CSRF tokens). Confirm with a
    manual true/false pair.
  - Time-based hits on a slow or overloaded host need baseline repeats.
  - "heuristic test shows parameter might be injectable" alone is not a finding.
  - WAF responses (403 pages) can fake boolean differences.
- **crlfuzz**:
  - Confirm that the injected header appears as **its own header**, e.g. `Set-Cookie: x=y` in the raw response.
  - Text folded inside the `Location` value is cosmetic. Mozilla paid low for exactly that.
  - HTTP/2 front ends often normalise CR/LF; test with curl `--http1.1` as well.
- **ffuf**:
  - Hits are status/size based. Open each one.
  - Typical false positives:
    - soft-404 pages that return 200 (auto-calibration filters most of them);
    - catch-all SPA routes returning `index.html`;
    - 403 on everything behind a WAF;
    - redirects to login.
  - A real exposure has file-specific content: PEM headers, `DB_PASSWORD=`, `[core]` in `.git/config`, JSON
    with keys.
- **nuclei**:
  - Version-based CVE matches are not proof that the bug is reachable.
  - Read the template's matcher (word/regex/status) and decide whether the evidence shows exploitation or only
    a banner.
  - Default-login hits: confirm the dashboard actually loads after login. Some panels return 200 on failure.
  - DAST hits: reproduce the exact request.

## Classify every hit
- **confirmed**: control-backed, reproduced.
- **likely**: strong signal, one manual step missing (say which).
- **false positive**: give the reason.

Report only confirmed findings. Put likely ones in manual_checks with the exact command.
