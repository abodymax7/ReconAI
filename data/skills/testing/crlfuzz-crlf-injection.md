---
name: CRLFuzz — CRLF injection
description: Where CRLF injection is plausible, how to run crlfuzz on the right URLs, and how to prove a real header/cookie injection rather than a cosmetic one.
triggers: crlf, header injection, response splitting, redirect, location, set-cookie, crlfuzz, %0d%0a
tools: crlfuzz
always: false
kind: tool
classes: crlf-injection, http-response-splitting, open-redirect
related: rw-crlf-and-open-redirect
source: Original (ReconAI); proof standards from Mozilla 2147132 (low) and Uber 125984
---

## When to plan it
CRLF is plausible where user input reaches a response header:
- redirects: `?next=`, `?redirect_uri=`, `?returnTo=`, `/redirect/<path>`, login and logout flows, OAuth authorize;
- language or country switchers that set cookies;
- path-based redirects on nginx (`return 301 $uri` misconfiguration) and older IIS or Java servers.

## Options in this platform
- `max_targets`: ≤20. crlfuzz sends about 50 variants per URL, in both path and query.
- Targets: the exact redirect endpoints with their parameters, plus base URLs of hosts showing path-based
  redirects.

## Reading results
crlfuzz reports a URL when its injected header shows up in the response.
- Confirm with `curl -s -D- -o /dev/null --http1.1 '<poc>'`. A separate header line must appear (e.g.
  `Set-Cookie: crlf=injection` or `X-Injected: 1`).
- **Cosmetic**: the encoded text stays inside the `Location` value. Mozilla #2147132 was paid as low because the
  payload was folded into Location.
- **Strong**: injected `Set-Cookie` (session fixation), or a double CRLF followed by a body. Uber #125984 showed
  headers, body and Set-Cookie, which amounts to XSS via response splitting.
- HTTP/2 front ends often strip CR/LF. A result over HTTP/1.1 only still counts if the origin is reachable that
  way.

## Next steps
- Proven header injection: manual check to set a harmless cookie and show it in the browser's cookie jar.
- No CRLF, but the redirect accepts external hosts: that's an open redirect. Test `//evil.example`,
  `/\evil.example` and `https:evil.example` manually (bypasses from Semrush #716976 and Weblate #223326).
