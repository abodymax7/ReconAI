---
name: Dalfox — reflected XSS
description: Planning, tuning and interpreting Dalfox for reflected (and DOM) XSS; reflection contexts and how to turn an R/V hit into a clean PoC.
triggers: xss, reflected, reflection, dalfox, search, query, callback
tools: dalfox
always: false
kind: tool
classes: reflected-xss, dom-xss
related: rw-reflected-xss
source: Original (ReconAI); contexts and upgrades taken from DoD 1062380/#1029238, Equifax 1818163, Glassdoor 1632119
---

## When to plan it
Plan dalfox when the evidence shows a parameter reflected in HTML or JS:
- search pages (`s`, `q`, `query`, `search`, `keyword`), error pages and login pages (`returnUrl`, `next`, `msg`);
- JSONP `callback`;
- hidden parameters found by arjun or ffuf params mode. DoD #1029238 was a hidden parameter on an auth page.

Do not plan it for JSON APIs served as `application/json`, unless the response is rendered into HTML elsewhere.

## Options in this platform
- `mining` (default on): adds dictionary and DOM parameter discovery. Keep it on for search, login and error
  pages; turn it off when you test one known parameter on many URLs, to reduce noise.
- `deep_dom`: only when JS sinks were seen (`innerHTML`, `document.write`, `location.hash`, `postMessage`
  handlers). It is slow.
- `waf_evasion` (default on): slows down when a WAF is detected. Keep it on.
- `max_targets`: 5–30 URLs, deduplicated by path and parameter set. One URL per distinct
  `endpoint + parameter` is enough.
- Targets must include the parameter, e.g. `https://host/search?s=test`.

Dalfox runs with `--skip-headless` and blind XSS disabled here. `V` means payload verification by response
analysis, not a browser execution.

## Reading results
- **V (verified)**: payload landed in an executable context. Build the PoC URL from the finding's PoC field.
- **R (reflected)**: the input is echoed, but encoding or context may neutralise it. Find out which characters
  survive, then hand-craft for the context:

| Context | Example | Breakout |
|---|---|---|
| HTML body | `<p>INPUT</p>` | `<svg onload=alert(document.domain)>` |
| Quoted attribute | `value="INPUT"` | `" autofocus onfocus=alert(document.domain) x="` (no interaction) |
| Unquoted attribute | `value=INPUT` | ` onfocus=alert(1) autofocus` |
| JS string | `var p='INPUT';` | `';alert(document.domain);//` (DoD #1062380 search path) |
| JS object literal | `track({term:"INPUT"})` | `", x:[7].map(alert), y:"` (Equifax analytics sink) |
| href/src | `<a href="INPUT">` | `javascript:alert(document.domain)` (needs a click → lower impact) |

- **G (grep)**: weak. Verify manually before mentioning it.
- No findings with mining on: XSS is ruled out for those parameters on those URLs. Note any WAF blocking in the
  log, because a block means "untested", not "safe".

## Strengthening
- Prefer auto-executing vectors: `autofocus` + `onfocus`, `<svg onload>`, `<img src=x onerror>`. An
  `onmouseover` PoC is weaker.
- Use `document.domain` in the PoC to prove origin.
- Check CSP: inline handlers blocked by CSP lower the impact. Report the CSP if it's missing.
- Parameter pollution (`?keyword=a&keyword=b`) and path reflection (`/search/node/<payload>`) are separate
  injection points worth one manual try each.

## Next steps
- Confirmed: give manual_checks with the exact PoC URL; test sibling hosts sharing the template.
- Reflected but filtered: list the surviving characters, and propose 1–2 manual context payloads.
