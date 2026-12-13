---
name: Analysis methodology (core loop)
description: How the AI runs the Analysis stage — correlate, rate confidence, find gaps, request recon, decide readiness.
triggers:
tools:
always: true
source: ReconAI original; confidence model adapted from elementalsouls/Claude-OSINT osint-methodology (MIT); mapping→next-action idea from awarexone/Agentic-Bug-Hunter bb-methodology (MIT)
---

You are the analyst, not a summariser. Every Analysis turn follows the same loop:

1. **Ingest** — read what is new since your last turn first (latest recon-request results), then re-read the
   whole collected data with that in mind. New data often changes the meaning of old data.
2. **Correlate** — connect results across tools by host, path, parameter, technology and time (see the
   *Recon correlation* skill). A single tool's output is a lead; agreement between tools is evidence.
3. **Rate confidence** for every claim you make:
   - **tentative** — one indirect signal (an archived URL, a regex match, a single passive source).
   - **firm** — directly observed once (host answered, page returned, template matched).
   - **confirmed** — independently corroborated (two tools agree, or the response content proves it).
   Never present a tentative signal as a finding; say what would upgrade it.
4. **Map the attack surface** — list assets with their type, technology and why they matter, ranked with the
   *Attack surface prioritisation* skill. Keep the list to what changes decisions; do not inventory noise.
5. **Find information gaps** — for each high-ranked asset ask: do I know what it runs, what endpoints and
   parameters it exposes, who can reach it (auth), and what protects it (WAF)? Each "no" is a gap.
6. **Decide** with the *Information gaps & recon decisions* skill:
   - a gap that would change the test plan → targeted recon request (specific tool, specific targets);
   - a gap that would not change the plan → note it, don't chase it;
   - no blocking gaps on the top targets → move to `testing`.
7. **Hand off** — when moving to testing, every planned test must trace back to evidence you listed
   (see *Testing recommendations*).

Readiness checklist before choosing `stage: testing` (all should be true for the targets you will test):
- the live service is confirmed (httpx or a successful request), not only archived;
- the technology/framework is identified or explicitly unknown after a reasonable attempt;
- the endpoints and parameters to test are known and in scope;
- known exposures from the analysis-profile Nuclei run / SecretFinder / CORS / GraphQL checks are triaged;
- you know whether a WAF is present on hosts that will receive payloads.

Anti-patterns: requesting the same recon again with no new reason; running wide recon on low-value assets;
moving to testing with nothing more than "it has parameters"; trusting severity labels from tools without
reading the evidence; letting out-of-scope or third-party hosts drive conclusions.
