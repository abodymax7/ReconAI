# ReconAI

**An AI-assisted bug bounty reconnaissance and testing platform that stays inside the program's scope and policy.**

Pick a HackerOne program, tick the in-scope assets, and ReconAI runs the recon tools, lets an AI analyse the
results, plans *safe* tests, checks whether detected CVEs are actually exploitable, and shows you exactly what
was run, what was found, and what the AI cost — all from a self-hosted web dashboard.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Status: beta](https://img.shields.io/badge/status-beta-orange)
[![tests](https://github.com/abodymax7/ReconAI/actions/workflows/tests.yml/badge.svg)](https://github.com/abodymax7/ReconAI/actions/workflows/tests.yml)

**Docs:** [Installation](docs/INSTALL.md) · [Usage guide](docs/USAGE.md) · [Architecture](docs/ARCHITECTURE.md) ·
[Writing skills](docs/SKILLS.md) · [Adding tools](docs/ADDING_TOOLS.md) · [Changelog](CHANGELOG.md)

> ⚠️ **Authorized testing only.** Use ReconAI exclusively on targets you have explicit permission to test, such as
> bug bounty programs you are enrolled in, within their published scope and rules. You are responsible for how you
> use it. See [Responsible use](#responsible-use).

---

## Why ReconAI?

Recon tools produce a lot of output and very little judgement. ReconAI puts an AI "brain" on top of a proven
toolchain, with guard rails enforced in code rather than left to the model:

- **Two buttons.** *Manual*: you choose the tools and the AI analyses the results. *AI*: fully automatic. It reads
  the program policy, picks a strategy, runs recon until it is thorough, then moves to analysis and testing.
- **Scope is enforced in code before every request.** HackerOne scopes are imported. Phrases like "all
  subdomains are in scope" are understood, and conflicting assets are held back instead of being tested.
  Out-of-scope references are tagged, never treated as findings.
- **The AI proposes and the backend decides.** Every action is validated: known tool, right phase, declared
  options only, target in scope and already discovered, and no login/sign-up/password flows. Nothing runs without
  your approval unless you switch auto-approve on.
- **Real exploitability, not version-only noise.** The CVE Execution Engine only marks a CVE *confirmed* when a
  read-only safe check reproduces it on the target and a control request does not.
- **Costs under control.** A Model Router sends routine work to a cheap model and keeps the expensive one for hard
  cases. Every AI request is costed, and a per-scan budget pauses the AI instead of overspending.

## Features

| Area | What you get |
|---|---|
| **HackerOne integration** | Sync programs, structured scopes and policies via the Hacker API. Policy rules (rate limit, required headers, "no automation") are applied automatically. |
| **Recon pipeline** | ~27 tools in dependency-ordered stages: subfinder, assetfinder, waybackurls, gau → httpx, subzy → katana, gospider, wafw00f, nuclei (info templates), apidocs, arjun, CORS/GraphQL checks, WordPress probe, PDF metadata, external links → JS endpoints, SecretFinder, Retire.js. |
| **AI agent** | A turn-based loop: AI Recon → Analysis ⇄ more recon → Testing → done. It asks for the recon it needs, writes structured test plans (sqlmap, dalfox, crlfuzz, ffuf, nuclei, cve-engine), and reads the results back. |
| **Skills** | 94 Markdown playbooks: **51 Recon Skills** built from publicly disclosed HackerOne reports, **19 Analysis Skills**, and **24 Testing Skills**. Only the skills that match the target are loaded. |
| **CVE Execution Engine** | Correlates detected versions with CVEs (local knowledge base + OSV.dev). Checks version ranges, then validates in levels: passive → non-invasive check → harmless marker. Destructive classes always need manual approval. |
| **Model Router & costs** | Flash (cheap) by default, Pro only for conflicting evidence, validated high-impact findings, complex CVEs, Flash escalations and final assessments. Includes response cache, retries, fallback, a cost ledger with OpenRouter's actual charged cost, and per-scan budgets. |
| **Evidence store** | An execution ledger of every tool run (status, timing, positive / negative / inconclusive), coverage per capability, and dedup of pointless repeats. |
| **Quality filters** | Soft-404 calibration before content discovery. SecretFinder results are graded (likely false positive / possible / high confidence). Outdated JS libraries are reported as *version-only* leads. |
| **Dashboard** | A Vue 3 single-page app with live updates over WebSocket: programs, scope, scans, per-step logs, results explorer with tags, AI analysis/testing panels with approvals, CVE results, AI cost, skills library, settings. |

## How it works

```mermaid
flowchart LR
    H1[HackerOne<br/>programs · scope · policy] --> S[Scope guard<br/>in / out / conflict]
    S --> R[Recon pipeline<br/>~27 tools in stages]
    R --> E[(Evidence store<br/>results · ledger)]
    E --> A{AI agent}
    A -- needs more info --> R
    A -- test plan --> V[Backend validation<br/>+ your approval]
    V --> T[Testing tools<br/>sqlmap · dalfox · ffuf · nuclei · crlfuzz]
    V --> C[CVE Execution Engine<br/>safe checks only]
    T --> E
    C --> E
    A --> F[Findings · manual checks · report]
    M[Model Router<br/>Flash / Pro · budget · cost ledger] -.-> A
```

Each AI turn reads the collected evidence, picks a stage (`recon`, `analysis`, `testing` or `done`), and returns
structured JSON: recon requests or a test plan, findings, information gaps and manual checks. The backend
validates each proposal. After you approve it (or automatically in AI mode), the engine runs it with the scan's
scope guard, rate limit and headers, and the results go back to the AI on the next turn.

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

Requirements: Linux (tested on Ubuntu 24.04), Python 3.10+, git, curl, openssl. Go is downloaded automatically if
missing. Node/npm is optional and only needed for Retire.js.

```bash
git clone https://github.com/abodymax7/ReconAI.git
cd ReconAI
./install.sh          # Python env + tools + wordlists + nuclei templates, all inside this folder
./run.sh              # https://127.0.0.1:8443
```

1. Open **https://127.0.0.1:8443**. The certificate is self-signed, so accept the browser warning.
2. Log in with the password from `data/initial-admin-password.txt`, created on first start and readable only by
   you. Then change it in **Settings → Password**.
3. In **Settings**:
   - **AI provider**: add an [OpenRouter](https://openrouter.ai/settings/keys) API key and choose a *Pro* model
     (deep reasoning) and a *Flash* model (cheap, the default).
   - **HackerOne**: add your API username and token from
     [HackerOne → Settings → API Token](https://hackerone.com/settings/api_token/edit), then sync programs.
     Without a token you can still create custom programs with your own scope.
   - **AI costs & routing**: per-scan budget, Pro limits, Automatic or Economical mode.
4. Open a program, tick the in-scope assets and press **AI** or **Manual**.

Full instructions (Windows/WSL, servers, updating, troubleshooting): **[docs/INSTALL.md](docs/INSTALL.md)**.

Running on a server? Keep it on `127.0.0.1` and reach it through an SSH tunnel, a VPN or a reverse proxy with
authentication. `RECONAI_HOST=0.0.0.0 ./run.sh` exposes it on every interface. A hardened systemd unit is in
[`deploy/reconai.service`](deploy/reconai.service).

Lost the password? Run `./venv/bin/python scripts/reset_password.py`.

## Using it

Step-by-step walkthrough with every screen: **[docs/USAGE.md](docs/USAGE.md)**.

- **Programs → Scope:** in-scope and out-of-scope assets, bounty eligibility and instructions, plus scope notes
  (wildcards expanded from instructions, conflicts held back).
- **AI mode:** one button. The AI reads the policy, runs a fingerprint, picks matching Recon Skills, iterates
  recon, then moves to Analysis and Testing on its own. Recon requests are auto-approved; test plans follow your
  auto-approve setting.
- **Manual mode:** choose the recon tools and options yourself. When recon finishes, the AI analysis starts and asks
  for your approval before running anything.
- **Scan page:**
  - *Recon results:* every record with tags such as `params`, `admin`, `js`, `out-of-scope` or `scope-conflict`.
  - *Analysis* and *Testing:* each AI turn with its reasoning, its proposals, and approve/reject buttons.
  - *CVE engine:* confirmed vs possible vs not applicable.
  - *AI cost:* Flash vs Pro, tokens, and why Pro was used.
  - *AI report:* a written summary.
- **Skills:** browse, edit, upload or disable the Markdown skills under **Skills**.

## Configuration

Everything else is in **Settings** (stored in the local SQLite database). Environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `RECONAI_HOST` / `RECONAI_PORT` | `127.0.0.1` / `8443` | Listen address used by `run.sh` |
| `RECONAI_DATA` | `./data` | Database, scans, TLS cert, nuclei templates, skills |
| `RECONAI_TOOLS` | `./tools` | Tool binaries (falls back to `PATH`) |
| `RECONAI_SRC` | `./tools/src` | Source-only tools (SecretFinder patterns) |
| `RECONAI_WORDLISTS` | `./wordlists` | Wordlists (`custom/` ships with the repo) |
| `RECONAI_MAX_SCANS` | `2` | Scans running at the same time |
| `RECONAI_OPENROUTER_URL` | OpenRouter | Override only for testing (e.g. a local mock) |

API keys and tokens are stored only on your server. They are never sent back to the browser (only a masked hint
is shown) and never written to logs.

## AI models and cost

ReconAI works with any model available on [OpenRouter](https://openrouter.ai/models), and with Anthropic directly
as an option. Two models are configured:

- **Flash** (default for routine work): recon planning, tool selection, reading normal tool output, routine
  analysis and test plans, the routine CVE applicability batch.
- **Pro** (only when needed):
  - new *conflicting* evidence, or a *validated* high-impact finding;
  - a complex CVE;
  - a Flash escalation request, within limits and only with new evidence;
  - a final reportability assessment.

  Pro receives a focused context, not the whole history.

Deterministic work never calls a model: scope checks, rate limits, duplicate detection, soft-404 calibration,
CVE version ranges, secret pattern filtering. Every request is logged with tokens, cached tokens, OpenRouter's
actual cost (or an estimate from refreshable pricing), the routing reason, escalation and fallback. When the
per-scan budget is reached, the AI pauses. Nothing is marked complete, and the unfinished work is listed.

## Skills

Skills are Markdown files with front matter under `data/skills/<recon|analysis|testing>/`:

```markdown
---
name: WordPress author enumeration
description: Usernames/emails exposed through author archives and the REST API
triggers: wordpress, wp-json, wp-content
tools: wpprobe
kind: real-world
source: https://hackerone.com/reports/<id>
---
## Select this skill when
…
## Run the same methodology
…
## Look for
…
```

Recon Skills summarize publicly disclosed HackerOne reports in ReconAI's own words, with a link to each source.
See [docs/SKILLS.md](docs/SKILLS.md) to write your own.

## Project layout

```
app/
  main.py            FastAPI app: auth, settings, programs, scans, agent, CVE and cost APIs, WebSocket
  h1.py              HackerOne Hacker API client
  scope.py           target normalisation, instruction parsing, ScopeGuard (in / out / conflict / unknown)
  policy.py          machine-enforceable rules from program policies
  scanner.py         scan engine: staged pipeline, scope enforcement, storage, result states
  tools.py           tool registry + recon tools        testing_tools.py  testing + JS/misconfig tools
  tool_plugins/      drop-in tools (WordPress probe, PDF metadata, external links, ffuf-exposure, cve-engine)
  helpers/           stdlib Python helpers run as tools (rate-limited, honour custom headers)
  agent.py           the AI agent loop, prompt, proposal validation, approvals, execution
  router.py          Model Router: tiers, signals, escalation, budgets, cache, fallback, cost ledger
  llm.py             OpenRouter / Anthropic streaming clients
  skills.py          skill loading and selection          cve_engine.py   CVE Execution Engine
  evidence.py        execution ledger, coverage, dedup    calibrate.py    soft-404 calibration
static/              the Vue 3 dashboard (no build step)
data/skills/         recon, analysis and testing skills     data/cve-kb.json   curated CVE knowledge base
wordlists/custom/    curated exposure / platform-endpoint lists
tests/               pytest suite (mock OpenRouter + local labs, no network needed)
```

## Development

```bash
./install.sh --no-tools
./venv/bin/pip install -r requirements-dev.txt
./venv/bin/python -m pytest -q
```

The test suite starts its own mock OpenRouter and small local labs (vulnerable, patched and soft-404) on
127.0.0.1. It covers scope, secret classification, soft-404 detection, dedup, the CVE engine (confirm on the
vulnerable lab, reject on the patched one) and the Model Router (routing, accounting, cache, fallback, retries,
budgets).

To add a tool, write a `ToolSpec` subclass and drop it in `app/tool_plugins/`; see [docs/ADDING_TOOLS.md](docs/ADDING_TOOLS.md).

## Responsible use

- Test only assets that are explicitly in scope of a program you participate in, and follow its policy: rate limits,
  required headers, forbidden techniques and testing windows. ReconAI applies what it can detect, but **you** are
  responsible for reading and respecting the rules.
- ReconAI is meant for **public, unauthenticated** content. It deliberately refuses login, sign-up, password-reset
  and account flows.
- The testing tools run with conservative settings: no denial of service, no brute force, no data dumping. The
  CVE engine never runs exploit code and leaves destructive checks for manual approval.
- AI output is a lead, not a verdict. Verify every finding manually before you report it.

Found a security issue in ReconAI itself? See [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome: new tools, skills built from public disclosures, CVE knowledge-base entries
with safe checks, UI improvements. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). ReconAI orchestrates third-party tools that keep their own licenses; `install.sh` downloads
them from their official sources.
