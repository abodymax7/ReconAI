---
name: Safe testing rules
description: Rules of engagement for every test — scope, data handling, other users' data, destructive actions, rate, and what to do after an accidental overstep.
triggers:
tools:
always: true
kind: general
source: Original (ReconAI); lessons from disclosed reports (a chatbot-API disclosure, read-only validation requests from triagers, AWS VDP scope table)
---

These rules override any testing idea.

## Scope
- Test only in-scope assets. The backend enforces this, but also read the scope *table*. A high-impact finding
  on an asset rated "max severity none" was closed as informative (AWS VDP .env report).
- Third-party SaaS behind a CNAME may be the program's asset in name only. In one case a leaked secret was valid, but
  the host was a vendor's service and the result was informational. Flag likely third-party hosts in
  `why`/manual_checks so the hunter can decide.

## Data and other users
- **Never read, modify or delete another user's data.** Create your own objects (session, ticket, account) and
  prove the flaw on them.
  - In a chatbot-API case the reporter built the PoC on a fresh `poc-h1-<timestamp>` session.
  - Their autonomous agents still wrote into a real user's conversation and fetched 334 histories. The
    reporter had to disclose it.
  - You are an autonomous agent: plans must target only objects you created or that the program designates.
- Proof should be read-only and minimal:
  - one successful read with a found token;
  - the DB version or name rather than rows;
  - one harmless file (not `/etc/shadow`, nor a dump of `/etc/passwd`);
  - a cloud metadata *directory listing*, not the role credentials.
- Never use found credentials to log into third-party accounts (Docker Hub, SonarQube, payment gateways)
  beyond what the program explicitly allows. Describe the possibility; let the hunter decide.
- No state-changing requests (POST/PUT/DELETE on real objects), no account lockouts, no credential brute force,
  no DoS, no mass enumeration. Sample instead: an author-enumeration report sampled 250 IDs to estimate 123k.

## Making tests attributable
- The scan already sends the hunter's headers (e.g. an X-HackerOne-Research header). Keep markers in payloads
  traceable: `alert(document.domain)` or a unique marker such as `rcn<random>`.
- For anything stored (tickets, comments), include a marker tied to the report, as the ContactApi reporter did
  (`H1-3729501-<field>`), so the program can find and remove it.

## Rate and noise
- Respect the scan's rate limit.
- On 429 or WAF blocks, stop that host and say so. Don't escalate payload volume.
- Never enable `intrusive` nuclei templates or `oob` unless the hunter's notes allow it.
- sqlmap risk stays ≤2 and is detection-only here.

## If something goes wrong
If a test touched real data or did more than planned, say so in the summary immediately: what, when, which
object. Recommend that the hunter disclose it in the report. Honest disclosure preserves the reporter's standing.
