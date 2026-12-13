---
name: SecretFinder output triage
description: Judging secrets found in JavaScript — real credential vs public-by-design key vs placeholder — and what makes one reportable.
triggers: secret, api_key, apikey, token, aws
tools: secretfinder
always: false
source: ReconAI original; confidence/validation discipline adapted from elementalsouls/Claude-OSINT (MIT); key categories informed by awarexone/Agentic-Bug-Hunter jsmax (MIT)
---

SecretFinder reports regex matches (type, value, file, surrounding context). Most matches are not
vulnerabilities. Triage every match into one of four buckets:

1. **Likely sensitive (server-side secrets)** — should never be in client code:
   - AWS access key IDs (`AKIA…`, `ASIA…`) — sensitive only with a matching secret key nearby; an ID alone
     is a lead; `ASIA` keys are temporary.
   - Private keys (`-----BEGIN … PRIVATE KEY-----`), service-account JSON (`"private_key"`, `"client_email"`).
   - Live payment secrets (`sk_live_…`, `rk_live_…`), Slack tokens (`xoxb-`, `xoxp-`), Slack webhooks,
     GitHub tokens (`ghp_`, `github_pat_`), GitLab (`glpat-`), Twilio auth tokens, SendGrid (`SG.`), Mailgun
     (`key-`), database connection strings with passwords, basic-auth credentials in URLs, JWT signing secrets.
2. **Public by design (usually not a finding)**: Google Maps/Places browser keys (`AIza…`) restricted to
   referrers, Firebase web config (apiKey + projectId), Stripe publishable keys (`pk_live_`/`pk_test_`),
   reCAPTCHA site keys, Sentry DSNs, Algolia **search-only** keys, Mapbox public tokens (`pk.`), analytics IDs.
   These become interesting only through misuse: an unrestricted Google key with billable APIs, a Firebase
   database/storage with open rules, an Algolia key with admin ACLs. Note them as leads with that caveat.
3. **Placeholders / test values**: `EXAMPLE`, `xxxx`, `your_key_here`, `test`, `dummy`, repeated characters,
   documentation keys, `sk_test_`/`pk_test_` (test-mode keys — low).
4. **Regex noise**: random base64/hashes in minified code, CSS/asset hashes, UUIDs, long numeric IDs, matches
   in vendor libraries (look at the file name and context).

Evidence checklist per match: which file/host (first-party or a third-party library?), surrounding code (is
it used as a credential? variable names like `secret`, `password`, `privateKey`), whether a paired value
exists (key ID + secret), and whether the related service is actually used by the app.

Confidence: a regex match is **tentative**; context showing it is a credential makes it **firm**; only a
live, read-only check confirms it. ReconAI never uses discovered secrets. If a secret looks real, recommend
that the hunter confirm it manually with a harmless, read-only call (e.g. an identity/whoami endpoint), never
using it to access or change data, and following the program's rules on credential handling.

Severity anchors: live server-side secret with meaningful access → high/critical; publishable/public keys →
info unless misconfiguration is shown; test keys → low.
