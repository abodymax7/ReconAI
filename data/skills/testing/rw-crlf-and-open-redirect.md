---
name: Real-world — CRLF injection and open redirect
description: Header injection and redirect flaws in login/logout/OAuth flows — what earned low vs medium, common filter bypasses, and how to prove real impact.
triggers: redirect, redirect_uri, return_to, returnurl, next, logout, oauth, location, crlf, %0d%0a, set-cookie
tools: crlfuzz, nuclei
always: false
kind: real-world
classes: crlf-injection, open-redirect
related: crlfuzz-crlf-injection
source: Public disclosures Mozilla 2147132, Uber 125984, Expedia 1788006, Semrush 716976, Weblate 223326, Lichess 3099816, WordPress 765227, Uber 206591
---

## Case studies
- **Mozilla #2147132**: `%0d%0a` in `redirect_uri` on the OAuth authorize endpoint. The text folded into the
  `Location` value; no new header was shown. Low, $200.
- **Uber #125984**: `/dashboard/%0d%0a…` produced injected headers, a body and Set-Cookie. A strong proof, but
  a duplicate.
- **Expedia #1788006**: `/?logout=<external URL>`, with a clean before/after pair and a video. Medium.
- **Semrush #716976**: `redirect_to` filter bypassed with a leading `/\`. **Weblate #223326**: `next` with
  triple-slash `///evil`.
- **Lichess #3099816**: the redirect showed a warning page, so low and duplicate. **WordPress #765227**:
  `wp_safe_redirect` blocks external hosts, so severity none.
- **Uber #206591**: an OAuth `state` carrying a redirect led to account takeover. Redirects in OAuth flows can
  leak tokens.

## How to test
1. Candidates from crawl and archive data:
   - login/logout/SSO URLs with `next`, `return_to`, `returnUrl`, `redirect_uri`, `continue`, `dest`;
   - path redirects.
2. crlfuzz on those URLs (≤20). nuclei `dast_templates` + `dast` for redirect templates on parameterised URLs.
3. Manual checks:
   - external host variants: `https://evil.example`, `//evil.example`, `/\evil.example`, `///evil.example`,
     `https:evil.example`, `@evil.example`;
   - confirm the browser actually navigates there (no warning page).
4. Impact upgrades: an OAuth `redirect_uri` that leaks a code or token; a redirect into `javascript:` (XSS);
   CRLF with Set-Cookie (session fixation).

## Severity
Plain redirect: low to medium, depending on the program. In the OAuth token flow: high. CRLF with a header or
cookie proven: medium. Folded into Location only: low.
