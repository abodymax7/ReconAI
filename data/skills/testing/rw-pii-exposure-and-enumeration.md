---
name: Real-world — PII exposure and user enumeration
description: Mass personal-data exposure through enumerable IDs (WordPress authors/REST, sequential APIs) — how scale was measured safely and when enumeration is rejected.
triggers: wordpress, author, wp-json, users, enumeration, email, pii, gdpr, display name, sequential, user id
tools: ffuf, nuclei
always: false
kind: real-world
classes: information-disclosure, pii-exposure, user-enumeration
related: wordpress-testing
source: Public disclosures WP API 138244, MTN 2450685, Showmax 910711, Nextcloud 146093
---

## Case studies
- **WordPress loyalty site (anonymized case)**:
  - `/?author=N`: 200 up to 123109 and 404 at 123110, giving the total count.
  - 98.4% of users had their **email as display name**, exposed via the author page `<title>`,
    `/wp-json/wp/v2/users/<id>` `name`, author RSS and gravatar hashes.
  - No `noindex`, no `Disallow: /author/`, no rate limit.
  - Scale measured by **sampling 250 IDs** across the range and extrapolating to about 121k.
  - Staging shared the database. GDPR framing (EU consumers); remediation list.
  - Triaged in 30 minutes, fixed in 4 days.
- **WP API #138244**: `/wp-json/wp/v2/users?context=edit` unauthenticated returned emails, names and roles of
  all users. A single request was the proof.
- **MTN #2450685**: an admin email via `/wp-json/wp/v2/users/15`. Rejected framing: username disclosure is
  "standard WordPress". A wrong domain in the CORS section also hurt credibility.
- **Showmax #910711, Nextcloud #146093**: username-only enumeration was not accepted.

## How to test
1. WordPress confirmed (Analysis): manual checks for:
   - `/wp-json/wp/v2/users` (paging);
   - `?context=edit`;
   - `/?author=1..5`;
   - `/author/<slug>/feed/`.
   Look at what the `name` field contains (email? full name?).
2. Find the range: binary-search the highest valid ID with a handful of requests.
3. Sample at most a few hundred IDs spread across the range, at the scan rate. Count the share with
   emails or PII; store only domain-level stats, not the addresses.
4. Check indexability (`noindex`, robots.txt) and the staging/mirror hosts.
5. For non-WordPress APIs (`/api/users/<id>`, `/profile/<id>`), use the same approach. Without authentication
   it's mass exposure; with authentication, see "Unauthenticated API access and IDOR".

## Severity
Emails or PII at scale, unauthenticated, are high. Usernames only are low or N/A. Admin email alone is low.
