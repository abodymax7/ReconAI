# Architecture

ReconAI is a single FastAPI process with a SQLite database and a Vue 3 dashboard (no build step). Tools run as
subprocesses; the AI is reached over HTTPS (OpenRouter, or Anthropic directly).

```
browser ── HTTPS + WebSocket ──► app/main.py (FastAPI)
                                   ├─ h1.py, scope.py, policy.py      programs, scope, policy rules
                                   ├─ scanner.py ──► tools.py / testing_tools.py / tool_plugins/ ──► subprocesses
                                   ├─ agent.py ──► router.py ──► llm.py ──► OpenRouter
                                   │      └─ skills.py, evidence.py
                                   ├─ cve_engine.py ──► calibrated read-only HTTP checks
                                   └─ db.py (SQLite: programs, scopes, scans, steps, results, agent_*, cve_findings, ai_calls)
```

## Scan lifecycle

1. **Create.**
   - *Manual:* you pick the tools and their options.
   - *AI:* only a fingerprint runs first (httpx, plus subfinder for wildcards). Policy rules are applied: the rate
     limit becomes the lower of yours and the program's, and the required headers are added.
2. **Recon pipeline** (`scanner.py`). Tools are grouped by the data pool they consume:
   `roots` (stage 1) → `hosts` (2) → `live` (3) → `js` (4).
   - Passive tools in a stage run in parallel.
   - Active tools run one after another, so the configured rate limit is what the target actually sees.
   - Every active input passes `ScopeGuard.allowed()` right before the tool starts.
3. **Storage.** Each output line becomes a record (`subdomain`, `live`, `url`, `fuzz`, `param`, `finding`),
   tagged deterministically (`params`, `admin`, `js`, `out-of-scope`, `scope-conflict`, …) and deduplicated.
4. **AI loop** (`agent.py`). Each turn the router picks a model (`router.decide`). The agent builds a prompt
   from:
   - stable parts first, so providers can cache them: rules, policy, scope, tool catalogue, scan limits;
   - then the relevant skills;
   - then the collected data, which includes the coverage list and the execution ledger;
   - then the recent turns.

   The model replies with JSON. Proposals go through `validate()`:
   - tool exists and belongs to the stage (recon vs testing);
   - only declared options are used, and values are clamped;
   - wordlists come from the wordlist directory;
   - targets are in scope and already discovered;
   - no authentication flows;
   - the action is not a pointless duplicate of an earlier run.

   Approved actions run through the same engine, and the results feed the next turn.
5. **CVE engine** (`cve_engine.py`). This is a testing action (`cve-engine`) run in-process. It works in four
   steps:
   1. Gather components and versions (Retire.js, httpx tech, nuclei).
   2. Correlate them with CVEs from `data/cve-kb.json` and OSV.dev.
   3. Apply the version ranges.
   4. Run declarative safe checks, each with a control request.

   Only rows that code could not settle go to one batched Flash call. Its advisory opinion never changes a
   status.

## Result states

Content-discovery and testing steps end as `positive`, `negative` or `inconclusive`. A run that timed out, failed,
or hit a host that answers 200 for every path (soft-404 that could not be calibrated) is **inconclusive**, never
a confirmed negative.

## Model Router (`router.py`)

| Decision | Rule |
|---|---|
| Default | Flash |
| Straight to Pro (Automatic mode) | new *validated* evidence only: conflicting tool results, Testing-tool high/critical positives, high-confidence secrets, confirmed high/critical CVEs, high-CVSS CVEs with conditions. Each piece of evidence triggers Pro once. |
| Flash → Pro escalation | Flash sets `escalate: {reason, question}`. Granted only if escalation is on, the Pro call limit and Pro budget allow it, the scan budget allows it, and the evidence changed since the last escalation. In Economical mode a deterministic signal must also back it. Pro gets a focused context. |
| Final assessment | one Pro call when Flash wants to finish while validated reportable results exist |
| Errors | transient errors (network, timeout, 429) are retried on the same model; model errors (unknown model, no provider) fall back to the other tier; account errors (401/402/403) stop |
| Budget | checked before every call; reaching it pauses the run (`stopped`, with the unfinished work listed) |

Every request (and every cache hit, budget skip and declined escalation) is a row in `ai_calls`.

## Data model (SQLite)

- `programs`, `scopes`
- `scans`, `steps` (the execution ledger, including `result_state`, `calibration`, `dedup_reason`), `results`
- `agent_runs`, `agent_events`, `agent_actions`
- `cve_findings`
- `ai_calls`, `ai_cache`
- `settings`, `sessions`

Migrations are additive and run automatically at start (`db.py`).
