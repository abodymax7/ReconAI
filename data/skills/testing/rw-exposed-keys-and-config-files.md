---
name: Real-world — exposed keys, certificates and config files
description: Publicly served private keys/certificates, .git, .env and Spring Boot actuator endpoints — real discoveries, the validation that convinced triagers, and scope pitfalls.
triggers: .pem, .key, certificate, private key, applepay, merchant, .git, .env, actuator, heapdump, directory listing, assets
tools: ffuf, nuclei-analysis
always: false
kind: real-world
classes: sensitive-data-exposure, information-disclosure, misconfiguration
related: 
source: Public disclosures DoD 1624157, AWS VDP 2784712, LINE 862589, Semrush 1022048
---

## Case studies
- **Exposed payment-provider keys (anonymized case)**:
  - `/assets/applePay/{dev,prod,stg}/certificate_sandbox_*.key|.pem` plus `merchant_ID.ts` were publicly
    served on an origin host (`origin-nocache.`).
  - The triager answered "keys alone are not a vulnerability; show impact". The hunter replied with seven proof
    files:
    1. `openssl x509 -noout -dates` (validity: dev expired, stg and prod valid until 2026);
    2. issuer and chain (Apple WWDR G3);
    3. OCSP status "good";
    4. a TLS handshake to the Apple Pay gateway with the cert/key;
    5. modulus match between key and cert;
    6. `openssl dgst -sha256 -sign/-verify` on a challenge;
    7. sha256 fingerprints.
  - The hunter also noticed the origin host started returning 403, found the same files on the main `www`
    host, and cited an accepted precedent in the same program (an earlier critical report).
  - The report was triaged and resolved.
- **DoD #1624157**: `.git/config` exposed; the repo was dumped with GitTools and contained DB/admin config.
  It was a duplicate: common exposures are a speed race.
- **AWS VDP #2784712**: a directory listing served `.env` with DB and mail credentials, CVSS 7.5. Closed as
  informative, likely because of the asset's max severity in the scope table.
- **LINE #862589**: actuator `/heapdump` and `/env` on a custom path; the heap dump held admin credentials and
  tokens; $5,000.
- **Semrush #1022048**: actuator per microservice behind the gateway (`/<service>/actuator/`).

## How to test
1. Recon or Analysis gives you asset folders, origin/CDN-bypass hosts (`origin-`, `nocache`, `direct-`) and
   environment names.
2. ffuf with quickhits on roots. For asset folders: dirs first, then files with key/cert/config extensions
   (see "FFuf — sensitive file exposure"). Try environment siblings (dev/stg/prod).
3. nuclei-analysis exposures already covered the generic paths. In Testing, use nuclei `vulnerabilities` with
   `tags=exposure,config,springboot` on the matching hosts.
4. Validate in manual_checks:
   - keys: the openssl sequence above;
   - `.git`: the HEAD and object fetch check only;
   - `.env`: identify real values, then validate one credential read-only, or not at all for DB credentials
     (just describe them);
   - actuator: list the endpoints; show `/env` masking status. Don't mine the heap dump for user data.
5. Check the CDN vs origin hosts: the same file is often reachable on several hostnames. Report all of them in
   one report.

## Report angle
Exact URLs, file types and environments (production matters most); validity and functionality proof;
consequences tied to the material (payment signing, source and secrets, account takeover via tokens).
