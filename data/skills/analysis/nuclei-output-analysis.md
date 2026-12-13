---
name: Nuclei output analysis
description: Interpreting Nuclei results from both profiles — template IDs, severities, matchers, extracted values — separating signal from noise and choosing follow-ups.
triggers: nuclei, template
tools: nuclei-analysis, nuclei
always: false
source: ReconAI original; false-positive scenarios informed by AgentSecOps/SecOpsAgentKit dast-nuclei false-positive guide and awarexone/Agentic-Bug-Hunter triage-validation (MIT)
---

Each Nuclei finding carries: template id, name, severity, matched URL, matcher name, extracted results,
template tags/directory and the profile that ran it (`analysis` = nuclei-analysis, `testing` = nuclei).

Read by template family (directory):
- **technologies** (info): stack and version detection. Not findings — use them to choose tags for later
  checks and to rank assets. Confirm versions before linking them to CVEs.
- **exposed-panels** (info/low): a login/admin UI exists. Value depends on the product, auth state, version
  and whether it should be public (Jenkins, Grafana, Kibana, phpMyAdmin, Argo, Airflow, Spring Boot Admin…).
- **exposures** (varies): files and endpoints that leak data — configs (`.env`, `config.json`), backups,
  logs, tokens, API docs. Always look at the extracted/matched content: a matched `.env` that returns your
  catch-all HTML page is a false positive; one that returns `DB_PASSWORD=` is critical.
- **misconfiguration** (varies): debug pages, directory listings, open admin endpoints (actuator, server-status),
  unauthenticated services. Check whether the exposed data is sensitive.
- **takeovers**: service fingerprint on a host — needs the dangling-CNAME condition too (see *Subdomain takeover*).
- **ssl / dns**: certificate SANs often list additional hostnames (feed them to httpx if in scope); expired or weak
  TLS is usually informational.
- **cves / vulnerabilities / default-logins / dast** (testing profile): these are test results. A version-based
  CVE match is **firm** at best; a template with a payload-response matcher that extracted proof is stronger.

Severity is the template author's default. Re-judge with context: who can reach it, what data or action it
exposes, whether it is production, and whether output proves the issue.

Typical noise: missing-security-header templates, cookie flags, generic "panel detected" on marketing pages,
WAF/CDN block pages matching keywords, catch-all 200 responses, duplicate hits across HTTP/HTTPS or aliases.

Follow-ups:
- tech identified → (analysis) nuclei-analysis with `tags=<product>` and `panels,exposures`; (testing) nuclei
  testing profile `cves` with `tags=<product>`;
- exposed panel of a known product → testing: `default_logins` with `tags=<product>`;
- exposure with real content → record as a finding with the evidence; correlate with secrets/JS;
- DAST/parameter templates are planned in Testing only, on URLs that have parameters.
