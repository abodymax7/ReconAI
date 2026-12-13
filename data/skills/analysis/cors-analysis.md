---
name: CORS results analysis
description: Deciding whether a CORS check result is exploitable — origin reflection, credentials, null origin, bypass patterns, data sensitivity.
triggers: cors, access-control-allow-origin
tools: corscheck
always: false
source: ReconAI original; exploitability conditions informed by mukul975/Anthropic-Cybersecurity-Skills testing-cors-misconfiguration (Apache-2.0) and awarexone/Agentic-Bug-Hunter triage-validation (MIT)
---

corscheck sends crafted `Origin` headers and reports when the origin is echoed in
`Access-Control-Allow-Origin` (ACAO), plus whether `Access-Control-Allow-Credentials: true` (ACAC) is set.

Exploitability needs all of these:
1. ACAO reflects an attacker-controllable origin (arbitrary, `null`, or a bypassable pattern);
2. ACAC is `true` (otherwise the browser won't send cookies, so only public data is readable);
3. the endpoint authenticates with **cookies** (not only an Authorization header the attacker can't set);
4. the response contains **sensitive, user-specific data** or enables a sensitive action;
5. the session cookie can be sent cross-site (SameSite=None, or legacy behaviour).

Interpretation:
- arbitrary origin + credentials on a user-data endpoint → potentially high; confirm conditions 3-5;
- `null` origin allowed with credentials → exploitable from sandboxed iframes/data URIs — same bar;
- prefix/suffix bypass (`target.com.evil`, `eviltarget.com`) → regex flaw; impact same as arbitrary reflection;
- insecure `http://` origin trusted on an HTTPS site → needs a network-position attacker; usually low/medium;
- `*` without credentials → informational unless the endpoint exposes non-public data without auth (then the
  real issue is missing authentication, not CORS);
- reflection on static, public or marketing endpoints → informational.

Correlate: which endpoints return user data (JS routes, apidocs, `/me`, `/account`, `/profile`, `/api/user`)?
Run corscheck on those rather than on home pages. If the API uses bearer tokens from JS storage only, CORS
reflection rarely has impact.

Planning: CORS issues are confirmed manually (a small proof page reading a logged-in response). In the test
plan, note them under manual checks with the exact endpoint and required conditions.
