---
name: Attack surface prioritisation
description: Ranking assets and endpoints by expected value so recon and testing effort go to the right places.
triggers:
tools:
always: true
source: ReconAI original; endpoint scoring adapted from elementalsouls/Claude-OSINT offensive-osint "endpoint interest score" and asset triage rules (MIT)
---

Rank with evidence, not intuition. Give each candidate an approximate score (0-100) and show the drivers.

Asset-level signals (add up, cap at 100):
- Purpose: auth/SSO/identity (+25), admin/management/console (+25), API/gateway (+20), internal/dev/staging/
  test/uat naming (+15), customer data portals (+15), marketing/static sites (0).
- Exposure: reachable without auth (+10); exposed panel of a known product (+15); debug or verbose errors (+15).
- Technology risk: product/version with known issues or end-of-life libraries (+15); unusual or custom stack
  (+5); fully managed SaaS front (−10, usually not the program's code).
- Input surface: many parameters, upload, export, redirect/callback, search, or GraphQL (+10 each, max +25).
- Protection: no WAF in front (+5); WAF present lowers payload-based testing value but not logic/auth issues.
- Uniqueness: an outlier among siblings (older version, different stack, different status) (+10).

Endpoint-level signals:
- write methods or state-changing actions reachable anonymously (+40);
- GraphQL introspection open (+35);
- CORS reflects arbitrary origin **with** credentials (+25);
- sensitive words in path: admin, internal, debug, export, upload, backup, config, secret, token, user, account,
  invoice, payment (+20);
- stack traces / framework errors in responses (+20);
- API keys or tokens in the URL (+15);
- object identifiers in path or query (`/users/123`, `?id=`) (+10).

Score bands: ≥70 high priority (plan tests now), 40-69 medium (needs one more piece of information or a
cheap test), <40 low (note only).

Demote: assets on third-party SaaS domains, CDN default pages, parked/catch-all hosts, out-of-scope hosts
(never test them), and duplicates of a higher-ranked host (same app, same version).

Output a short ranked list (top 5-10) with score, reason and the next action for each; the rest can be summarised.
