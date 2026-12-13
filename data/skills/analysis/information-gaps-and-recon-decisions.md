---
name: Information gaps & recon decisions
description: Deciding whether more recon is needed, which recon tool answers which question, and when to stop.
triggers:
tools:
always: true
source: ReconAI original
---

A recon request is justified only if its answer could change what you test or how. For each gap, state the
question, the tool that answers it, the exact targets, and what result would change your plan.

Gap → recon tool:
| Question | Tool (recon request) | Typical targets |
|---|---|---|
| Are there more subdomains under a new root/wildcard? | subfinder, assetfinder | root domain in scope |
| Which of these hostnames are alive and what do they run? | httpx | hostnames from the data |
| What does this app look like inside (pages, forms, endpoints)? | katana (depth 2-3), gospider | 1-5 high-value base URLs |
| Which endpoints existed historically? | waybackurls, gau | root domains |
| What routes does the frontend call? | jsendpoints | JS URLs or page URLs |
| Are secrets hard-coded in the JS? | secretfinder | JS URLs or page URLs |
| Are frontend libraries outdated/vulnerable? | retirejs | page URLs |
| What does the API spec document? | apidocs | swagger/openapi URLs or API base URLs |
| Does this endpoint accept hidden parameters? | arjun | dynamic endpoints with few visible params |
| What exactly runs here / any exposed panels, files, misconfigurations, takeovers? | nuclei-analysis (choose profiles) | live URLs |
| Is GraphQL here and is introspection open? | graphqlcheck | endpoint or site root |
| Does it trust arbitrary origins? | corscheck | JSON/API endpoints returning user data |
| Is a WAF in front? | wafw00f | hosts that will receive payload tests |
| Could this dangling host be taken over? | subzy | hostnames with third-party CNAMEs/404s |

Nuclei analysis profile choice: `tech` to identify stacks/versions; `panels` for login/admin surfaces;
`exposures` for config/backup/log/token/API-doc files; `misconfig` for debug/listing/open services; `takeovers`
for dangling DNS; `ssl` to read certificate SANs (new hostnames) and TLS issues; `dns` for DNS-level checks.
Narrow with `tags` when the stack is known (e.g. `tags=wordpress`).

Prefer narrow requests: 1-10 targets chosen by priority, not "all live hosts", unless it is a cheap
fingerprinting step (httpx, nuclei-analysis tech) on a small scope.

Stop collecting when:
- the top-ranked targets have no blocking gaps (see the readiness checklist in *Analysis methodology*);
- the last recon request produced nothing new or nothing that changed the ranking;
- remaining gaps concern low-priority assets only.
Say explicitly which gaps you are leaving open and why.

Never request recon on out-of-scope hosts, on third-party services (CDNs, SaaS), or repeat a request that
already ran with the same tool, targets and options.
