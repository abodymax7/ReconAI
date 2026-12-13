# Changelog

## 1.0.0 — first public release

- **HackerOne integration:** sync programs, structured scopes and policies; policy rules (rate limit, required headers,
  "no automation") are applied automatically.
- **Scope engine:** wildcard expansion from asset instructions; in / out / conflict / unknown classification enforced
  before every request; scope entries with ports supported.
- **Recon pipeline:** ~27 tools in dependency-ordered stages, scope-guarded, rate-limited, with per-step logs and
  result tagging.
- **AI agent:** AI Recon → Analysis ⇄ Recon → Testing → done, with backend validation of every proposal, approvals,
  hunter messages, and refusal of authentication flows.
- **Skills:** 51 Recon Skills from publicly disclosed reports, 19 Analysis Skills, 24 Testing Skills.
- **CVE Execution Engine:** version-range applicability, OSV.dev + local knowledge base, read-only safe checks with
  control requests (L1–L3); destructive classes need manual approval.
- **Model Router:** Flash by default; Pro only for validated high-impact evidence, conflicts, complex CVEs,
  escalations and final assessments; focused Pro context; transient-error retries; tier fallback; response cache.
- **Cost control:** per-request ledger with OpenRouter's actual cost, refreshable pricing, per-scan and Pro budgets,
  pause-not-complete when the budget is reached.
- **Quality:** soft-404 calibration, positive / negative / inconclusive result states, SecretFinder confidence
  grading, version-only library leads, duplicate-run prevention, execution ledger and coverage for the AI.
- **Deployment:** `install.sh`, `run.sh` (HTTPS, localhost by default), first-run admin password, systemd unit,
  pytest suite and CI.
