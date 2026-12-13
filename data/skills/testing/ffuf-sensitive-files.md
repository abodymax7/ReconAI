---
name: FFuf — sensitive file exposure
description: Information-disclosure testing with ffuf — VCS folders, env/config files, keys and certificates in asset folders, backups, debug endpoints — and how to validate what is found.
triggers: .git, .env, env.js, config, backup, actuator, heapdump, assets, static, .pem, .key, swagger, phpinfo, debug, exposure
tools: ffuf
always: false
kind: tool
classes: information-disclosure, sensitive-data-exposure
related: rw-exposed-keys-and-config-files, rw-secrets-in-javascript
source: Original (ReconAI); targets drawn from public disclosures: LINE 862589, Semrush 1022048, DoD 1624157, AWS VDP 2784712
---

## Where to point it
- **Host roots**: `files` mode with `files/quickhits.txt` covers `.git/config`, `.env`, `.DS_Store`,
  `web.config`, `actuator/*`, `server-status`, `phpinfo.php` and common backups.
- **Asset folders seen in crawl or JS**: `/assets/`, `/static/`, `/public/`, `/config/`, `/uploads/`.
  - One program exposed `/assets/applePay/{dev,stg,prod}/certificate_sandbox_*.key|.pem|merchant_ID.ts`.
  - Fuzz one level under an asset folder with `dirs/common.txt`, then `files` mode with
    `.key,.pem,.p12,.pfx,.crt,.json,.ts,.env,.yml,.config`.
- **Per-service prefixes behind a gateway**: `/<service>/actuator/`. Semrush exposed actuator per microservice;
  LINE had it on a custom path.
- **Environment siblings**: when `/prod/` exists, try `/stg/`, `/staging/`, `/dev/`, `/test/`, `/uat/`.

## Validating content (the hit is not the finding)
| Found | What proves it is real | Next step |
|---|---|---|
| `.git/config` | `[core]` and a remote URL | manual: check whether `.git/HEAD` and objects are fetchable; describe the source-disclosure potential. Don't dump the repo unless the program allows it |
| `.env`, `config.json`, `env.js` | real keys (`DB_PASSWORD`, `client_secret`), not placeholders | go to "Secrets in JavaScript and config"; validate read-only |
| `.key`/`.pem`/`.p12` | PEM headers; the key matches the certificate | manual openssl checks: dates, issuer, `-modulus` match, sign/verify a challenge, OCSP |
| `actuator/env`, `heapdump` | live property values or a heap dump download | report the exposure; don't parse the heap for user tokens beyond proving it contains secrets |
| Swagger/OpenAPI | the spec lists unauthenticated routes | go back to Analysis (apidocs), then test the routes |
| Backups (`.zip`, `.sql`) | file size and type headers | download only to check the type; never extract personal data |

## Pitfalls
- SPAs return `index.html` for every path. Check the content type and size.
- Directory listings make discovery trivial. Report the listing plus the most sensitive file.
- Scope: the asset's max severity in the scope table decides the outcome (AWS VDP closed a credential `.env`
  as informative).
