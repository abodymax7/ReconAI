---
name: Impact and severity
description: Turning a confirmed bug into a defensible impact statement and severity; what triagers accept, what they push back on, and how real reports won the argument.
triggers:
tools:
always: true
kind: general
source: Original (ReconAI); triage outcomes from public disclosures (1Password N/A key, Mozilla low CRLF, AWS VDP informative, Equifax CVSS)
---

Severity follows **demonstrated** impact on **this** asset, not the class name.

## Prove impact, don't assert it
- "Simply identifying exposed keys doesn't constitute a vulnerability… a simple successful read operation…
  should suffice". That was one triager's actual request.
  - The hunter answered with: validity dates, issuer chain, OCSP "good", TLS handshake against the gateway,
    key↔cert modulus match, and sign/verify with the key.
  - It was triaged.
- OAuth client-secret case: the secret was shown to mint a token (`expires_in` 1209600) and read a protected endpoint.
  Decoding the JWT showed scopes and lifetime.
- 1Password: a public Algolia search key was "Not Applicable". Keys designed to be public (Algolia search,
  Google Maps browser keys restricted by referrer, Stripe `pk_`, Firebase config, Sentry DSN) need a
  demonstrated abuse to matter.

## Severity anchors (adjust to the program's taxonomy)
- **Critical**:
  - unauthenticated SQLi with stacked queries or data read;
  - unauthenticated read/write of other users' data;
  - valid production private keys or payment certificates;
  - secrets granting admin or cloud access;
  - pre-auth stored XSS in an admin back-office (scope changed).
- **High**:
  - auth bypass to sensitive data;
  - mass PII exposure (emails at scale), as in a 120k-email author-enumeration case;
  - SSRF to cloud metadata;
  - LFI reading config.
- **Medium**:
  - reflected XSS without interaction requirements on the main app (DoD and Equifax rated medium);
  - IDOR leaking contact details;
  - open redirect in the login/logout flow (Expedia);
  - blind SQLi on low-value data, when the program rates it so.
- **Low/Info**:
  - CRLF without a proven new header or cookie;
  - username enumeration only (Showmax, Nextcloud, WordPress VIP all declined);
  - public-by-design keys;
  - version banners.

## Raise impact legitimately
- **Remove interaction**: `autofocus onfocus` instead of `onmouseover`.
- **Show who is affected**:
  - The chatbot session IDs were Teams user IDs in the `29:` namespace, so each conversation belonged to a
    named employee.
  - In that case the exposed emails belonged to EU consumers, so GDPR applied.
- **Show reach**:
  - CORS `*` plus no cookies means any website can drive the request (ContactApi, WDM);
  - sibling tenants or brands share the bug (SiteId pivot);
  - staging uses the same database.
- **Quantify safely**: sample and extrapolate (250 IDs, 98.4% → about 121k emails). Never mass-collect.
- **Chain**: info leak → credential → access. Each link must be shown, not imagined. In the UA-header SQLi
  report, sqlmap output alone left the impact to inference.

## Keep claims honest
- State what you did **not** verify. Speculative RCE ("if xp_cmdshell is enabled") belongs under "potential"
  and must not set the severity.
- Expired or invalid credentials lower severity; say so. A second client_id returned `invalid_client`
  and was reported as such.
- Use CVSS vectors with a one-line reason per metric when the program uses CVSS. The chatbot report's table is
  a good model.
