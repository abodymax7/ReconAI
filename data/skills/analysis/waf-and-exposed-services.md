---
name: WAF, exposed panels & exposed services
description: Reading wafw00f and panel/service exposures — how a WAF changes the plan, and which exposed admin tools and services matter.
triggers: waf, cloudflare, akamai, imperva, panel, jenkins, grafana, kibana, phpmyadmin, actuator, swagger-ui
tools: wafw00f, nuclei-analysis, httpx
always: false
source: ReconAI original
---

WAF (wafw00f finding, CDN headers, block pages):
- Know where it sits: a WAF in front of one host but not its siblings, or an origin reachable directly, changes
  priorities (origin/unprotected hosts first).
- Expect block pages (403/406/429 with vendor branding) to masquerade as results; mark them as noise.
- In the test plan, prefer fewer, high-value payload tests on WAF-protected hosts, keep rate low, and favour
  logic/authorization issues (which WAFs don't stop). Dalfox `waf_evasion` helps on such hosts.
- "No WAF detected" is not proof of absence; generic rules may still block payloads.

Exposed panels and admin tools — rank by product and state:
| Exposure | Why it matters | Next step |
|---|---|---|
| CI/CD (Jenkins, GitLab, TeamCity, Argo, Drone) | build secrets, code execution paths | tech/version via nuclei-analysis; testing: default_logins/cves with product tag |
| Observability (Grafana, Kibana, Prometheus, Jaeger) | data exposure, sometimes anonymous access | check anonymous access; version → cves |
| DB/admin UIs (phpMyAdmin, Adminer, pgAdmin, Mongo Express) | direct data access | default_logins (product tag) |
| Spring Boot actuator / `/metrics`, `/env`, `/heapdump` | secrets and internals | nuclei-analysis exposures/misconfig; confirm content |
| API consoles (swagger-ui, GraphiQL, playground) | full API map | apidocs / graphqlcheck |
| Remote access (VPN, Citrix, OWA, RDP gateways) | high-value auth surfaces | version → cves; usually manual |
| Storage/listing (directory listing, open buckets) | data exposure | confirm what is listed |

A panel that requires login and is up to date is informational; its value is mainly as a version/product
signal. Anonymous access, default credentials, or an outdated version with known issues raises it.

Exposed services on non-standard ports (httpx with ports) follow the same logic: identify the product first,
then decide.
