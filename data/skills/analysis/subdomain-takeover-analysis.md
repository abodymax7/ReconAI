---
name: Subdomain takeover analysis
description: Evaluating takeover candidates from Subzy, Nuclei takeover templates and httpx/CNAME signals before treating them as findings.
triggers: takeover, takeover-candidate, cname-3rdparty, nosuchbucket, no such app
tools: subzy, nuclei-analysis
always: false
source: ReconAI original
---

A takeover needs three conditions at the same time:
1. the hostname is in scope and still points (CNAME/ALIAS) to an external service;
2. the resource at that service no longer exists (service-specific "not found" fingerprint);
3. the service lets anyone claim that resource name (some providers verify ownership or block re-registration).

Signals in ReconAI:
- `cname-3rdparty` / `takeover-candidate` tags from httpx data (third-party CNAME + 404);
- Subzy "VULNERABLE" findings (fingerprint matched for a known service);
- nuclei-analysis `takeovers` templates.

Judging:
- fingerprint + dangling CNAME on a known-claimable service (e.g. unclaimed bucket, static site hosts with
  free custom domains) → **firm** candidate; it is confirmed only by the hunter, carefully and with a harmless
  proof following program rules — ReconAI never claims resources.
- fingerprint without CNAME evidence (e.g. a generic 404 page that happens to match) → **tentative**;
- providers that require domain verification or reserve names → usually not exploitable; say so.
- wildcard DNS records pointing to a SaaS → may produce many identical candidates; treat as one pattern.

Impact grows with what the subdomain is trusted for: OAuth redirect URIs, CORS allow-lists, cookie scope
(`.example.com` cookies), CSP sources, links in emails or apps. Check JS/config and CORS results for
references to the host.

Report candidates with: host, CNAME target, service, fingerprint seen, and which trust relationships
make it more impactful. Takeover verification belongs in manual checks, not automated tests.
