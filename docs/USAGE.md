# Usage guide

A walk-through of a scan from start to finish. Every screen is in the left-hand menu: **Dashboard, Programs,
Scans, Results, Skills, Settings**.

- [1. Pick a program and its scope](#1-pick-a-program-and-its-scope)
- [2. AI mode (fully automatic)](#2-ai-mode-fully-automatic)
- [3. Manual mode](#3-manual-mode)
- [4. Follow a scan](#4-follow-a-scan)
- [5. Approvals and talking to the AI](#5-approvals-and-talking-to-the-ai)
- [6. Findings and the CVE engine](#6-findings-and-the-cve-engine)
- [AI cost](#ai-cost)
- [7. Results, exports and reports](#7-results-exports-and-reports)
- [8. Skills](#8-skills)
- [Good habits](#good-habits)

## 1. Pick a program and its scope

**Programs** lists your HackerOne programs, newest first. **Sync HackerOne** refreshes them. You can also use
**New custom program** to type your own in-scope and out-of-scope list.

Open a program:
- **Scope tab:** in-scope and out-of-scope assets, with asset type, bounty eligibility, maximum severity and the
  program's instructions. **Refresh scope** re-downloads them.
- **Scope notes:** what ReconAI understood. For example, "All subdomains are in scope for example.com" becomes
  `*.example.com`. An asset listed as both in scope and out of scope is held back as a **scope conflict** and never
  tested.
- **Program policy:** the full rules. ReconAI applies what it can detect automatically:
  - the **rate limit**;
  - the **required headers** (for example `X-Bug-Bounty: <your username>`, filled in from your HackerOne
    username);
  - **no automated scanning** clauses.

Tick the assets you want to scan. You then get two buttons: **AI** and **Manual**.

## 2. AI mode (fully automatic)

Press **AI** and confirm. The confirmation shows the rate limit, the headers and the models that will be used.

1. **Fingerprint:** httpx (plus subfinder for wildcard assets) shows what is alive and what it runs.
2. **AI Recon:**
   - The Flash model compares the target with the **Recon Skills** (methodologies from disclosed HackerOne
     reports) and loads the ones that match: WordPress, Umbraco, ASP.NET, SPAs with APIs, and so on.
   - It runs only the tools those skills prescribe, not every tool, and keeps going as new hosts and endpoints
     appear.
   - Recon requests are approved automatically in this mode.
3. **Analysis:** the AI correlates everything. It lists the attack surface, the information gaps and the
   endpoints worth testing, and requests more recon when something is missing.
4. **Testing:** a structured test plan (what, why, target, parameters, tool, options) using only the testing tools:
   sqlmap, dalfox, crlfuzz, ffuf, nuclei and **cve-engine**. Whether test plans need your approval depends on
   **Settings → Auto-approve the AI's planned tests** (off by default).
5. **Done:** a final summary, the findings, and the **manual checks** that need a human.

## 3. Manual mode

Press **Manual**. The **Manual scan** page has three sections:
1. **Targets:** the ticked assets. You can add more in-scope URLs or hosts.
2. **Recon tools:** choose the tools and options, such as crawl depth or the ffuf wordlist. Hover a tool to read
   what it does.
3. **Settings:** rate limit, threads, time per tool, headers, strict scope, and whether the AI starts when
   recon finishes.

Press **Scan selected**. When the pipeline finishes, the AI starts in the **Analysis** stage, and every recon
request or test it proposes waits for your approval.

## 4. Follow a scan

The scan page shows:

- **Phase strip:** `1 · Recon`, `2 · Analysis · AI brain`, `3 · Testing`. Click a phase to open its tab.
- **Steps:** every tool run, grouped by stage, with its status, the number of records found and its duration.
  Click a step to see its live console output. You can **Skip** one step or **Stop** the scan; results so far
  are kept.
- **Tabs:**
  - **Recon results:** every record, with tags.
  - **Analysis** and **Testing:** the AI's turns.
  - **CVE engine.**
  - **AI cost.**
  - **AI report.**

Each AI turn shows:
- which model answered (**Flash** or **Pro**, with the reason on hover) and what the turn cost;
- a summary, its reasoning, and "Ready to test?";
- the attack surface, information gaps, endpoints, findings and manual checks;
- the skills that were loaded for that turn;
- escalations ("Flash escalated this turn to Pro: …") and routing notes.

## 5. Approvals and talking to the AI

When the AI proposes actions, the **Analysis** or **Testing** tab shows "*N recon requests / planned tests to
approve*". Each card lists the tool, targets, options, why the AI wants it, and what result would change the plan.

- **Approve** or **Reject** each card, or use **Approve all** / **Reject all**.
- The backend validates every proposal before it runs. It is refused if the tool is unknown, is in the wrong
  stage, uses undeclared options, targets something out of scope or not yet discovered, targets a
  login/sign-up/password page, or repeats a run that already succeeded on the same targets.
- Write a **message** to steer the AI ("focus on the API host", "skip the blog"). A message also resumes a
  finished, stopped or budget-paused run.
- **Stop AI** stops the loop at any time.

## 6. Findings and the CVE engine

Tool findings are **leads, not verdicts**. The AI is told to corroborate them, and ReconAI marks the noisy ones:
- SecretFinder matches are graded *likely false positive*, *possible* or *high confidence*.
- Outdated JavaScript libraries from Retire.js are *version-only* leads.
- Content-discovery steps end as **positive**, **negative** or **inconclusive**. A zero result is a real negative
  only if the host could be calibrated: some hosts answer 200 for every path, and timeouts also count as
  inconclusive.

The **CVE engine** tab groups CVEs as:
- **Confirmed vulnerabilities:** a read-only safe check reproduced the issue on the target, and a control request
  did not.
- **Needs manual approval:** the check would need intrusive actions such as RCE or SQLi exploitation, so it is
  never run automatically.
- **Possible:** a PoC exists or the version is affected, but no automated proof was possible.
- **Not applicable / false positive:** the version is outside the affected range, or the safe check did not
  reproduce.

Press **Investigate CVEs** to run it yourself; L1 = passive, L2 = non-invasive, L3 = harmless marker. Each row
shows the CVSS score, the PoC source and references, the evidence, and the AI's advisory opinion.

## AI cost

- The **AI cost** tab on each scan shows:
  - the total (actual charged cost vs estimates);
  - Flash vs Pro cost and calls;
  - tokens and cached tokens, and cost by stage and by operation;
  - **why each Pro call was needed**;
  - errors and fallbacks, and anything skipped or declined;
  - the full request log.
- The **AI spend** card on the Dashboard shows the platform totals, the average cost per scan, Flash vs Pro, a
  30-day trend, and the most expensive stages.
- **Settings → AI costs & routing**:
  - Automatic or Economical mode;
  - the per-scan budget and warning threshold;
  - Pro calls per scan and the Pro budget;
  - escalation and the response cache;
  - model prices: refresh them from OpenRouter, or set them by hand.

When the budget is reached, the AI **pauses** and lists what is unfinished. Raise the budget and send a message to
continue.

## 7. Results, exports and reports

- **Results** (global, or per program and per scan): filter by kind (subdomain, live, url, fuzz, param, finding),
  tag, status, source or host, or search. Export as **CSV**, **JSON** or **TXT**.
- **AI report:** press **Analyze** for a written triage of the scan, optionally with a question of your own. It uses
  Flash unless validated reportable results need a Pro assessment.

## 8. Skills

**Skills** has three tabs: **Recon**, **Analysis** and **Testing**. You can open, edit, enable or disable,
**Upload** a `.md` file, or create a new skill. Changes apply from the next AI turn. The format is described in
[SKILLS.md](SKILLS.md).

## Good habits

- Read the program policy yourself before you start. ReconAI enforces what it can detect, not everything.
- Keep the defaults: strict scope on, auto-approve for tests off, conservative rate limits.
- Verify every finding by hand and collect your own evidence before you report it.
