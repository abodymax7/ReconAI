---
name: Real-world — reflected XSS
description: Reflected XSS as actually found and accepted — attribute, JS-string, analytics-object and hidden-parameter contexts — and how hunters upgraded weak PoCs.
triggers: xss, reflected, search, script, onfocus, onerror, alert, reflection, value=
tools: dalfox
always: false
kind: real-world
classes: reflected-xss
related: dalfox-reflected-xss
source: Public disclosures DoD 1062380, DoD 1029238, Equifax 1818163, Glassdoor 1632119, TikTok 968082
---

## Case studies
- **Search-page reflected XSS (anonymized case)**:
  - `/search?s=` was reflected unescaped into the search input's `value="…"`.
  - First PoC: inject `onmouseover`, which needs a hover.
  - Same-day update: `" autofocus onfocus=alert(document.domain) x="` fires on page load, so no interaction is
    needed. The report explicitly argued this raised the impact.
- **DoD #1062380**: `/search/node/<term>` reflected inside an inline script as a single-quoted string.
  `';alert(…);'` broke out. Medium.
- **DoD #1029238**: a hidden parameter on an authentication page reflected in HTML. `TEST"><script>…` worked.
  Hidden parameters on auth pages are a recurring source.
- **Equifax #1818163**: a unique marker searched on a zero-results page appeared inside
  `Analytics.trackEvent({...})`. The payload closed the string and injected a key whose value ran
  `[7].map(alert)`. CVSS 5.6 (UI:R, S:C). Analytics and tracking calls are common sinks.
- **Glassdoor #1632119**: parameter pollution of `keyword` and `locName` on search results.
- **TikTok #968082**: reflected XSS chained with CSRF for one-click account takeover, which shows impact
  beyond alert.

## How to test
1. Candidates:
   - search, error, login/SSO and zero-results pages;
   - parameters from arjun and ffuf params mode;
   - path segments reflected into the page.
2. dalfox with mining on those URLs (see "Dalfox — reflected XSS"). For one known parameter on many URLs, turn
   mining off.
3. For R hits, manually identify the context with a unique marker and view-source. Craft for the context
   (attribute → autofocus/onfocus; JS string → quote + statement end; object literal → key injection).
4. Try the variants dalfox doesn't cover:
   - duplicate parameters (pollution);
   - path reflection;
   - the same template on sibling hosts.
5. Upgrade the PoC: no interaction; `document.domain`; and if the site has session cookies without HttpOnly,
   or CSRF-able actions, state the concrete chain.

## Report angle
Exact URL PoC, context explanation (before and after markup), browser tested, interaction requirement, CSP
status. Expect medium unless chained.
