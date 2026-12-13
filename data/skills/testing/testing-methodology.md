---
name: Testing methodology
description: The hypothesis-driven testing loop — from analysis evidence to a plan, results, verification and the next decision.
triggers:
tools:
always: true
kind: general
source: Original (ReconAI); informed by public HackerOne disclosures
---

Testing turns the analysis into proof. Every test answers one question that the evidence raised.

## The loop
1. **Hypothesis**: one sentence that ties a weakness class to a concrete target and to the evidence.
   Example: "`searchText` on /api/WDMProduct is concatenated into SQL, because the URL appears in the Angular
   bundle, a quote returns 500 and a doubled quote returns 200".
   Without evidence there is no test; send the question back to Analysis (and recon) instead.
2. **Pick the tool by class.** Use the matrix in "Tool selection and test plan". Then read the tool skill
   (`dalfox-reflected-xss`, `sqlmap-sql-injection`, `crlfuzz-crlf-injection`, `ffuf-content-discovery`,
   `ffuf-sensitive-files`, `nuclei-vulnerability-testing`) before choosing options.
3. **Minimal plan item**:
   - the fewest URLs that prove the point;
   - the narrowest options;
   - an explicit "expected" line saying what a positive result looks like and what a negative one rules out.
4. **Read results with the validation skill.**
   - Tool output is a lead, never a verdict.
   - Classify each hit as confirmed, likely, or false positive, and say why.
5. **Decide what comes next**:
   - Confirmed → work out the real impact ("Impact and severity"), plan at most one follow-up that strengthens
     the proof, list the manual steps for the PoC, and stop.
   - Inconclusive → change one variable: another parameter, a context-aware payload, or a level-2 sqlmap on a
     single URL. Don't rerun the same thing.
   - Negative → record what is ruled out and move to the next hypothesis.
   - New attack surface revealed (new path, new host, a stack trace naming a framework) → go back to Analysis
     and request recon.

## Ordering
1. Cheap and high-signal before slow and noisy. The same order applies when testing in bulk:
   - exposure and info-disclosure checks (ffuf on known-sensitive paths, nuclei narrowed by tags);
   - injection on the specific parameters the evidence points to;
   - broad fuzzing last.
2. Unauthenticated, high-impact surfaces first:
   - APIs found in JS and Swagger;
   - admin and back-office paths;
   - files in asset folders (`/assets/`, `/static/`, `/env.js`, `/app.js`).
3. One host at a time when a WAF is present. Watch for 403/429 bursts in the log and back off.

## What real reports teach about the process
- Root-cause chains matter more than single hits:
  - unauth API + WAF bypass (chatbot API case);
  - unauth form + captcha not validated + HTML stored into a back-office (ContactApi, HackerOne #3729501);
  - frontend secret + token endpoint + protected API read (OAuth client-secret case).
  Look for the next link after each confirmed step.
- Upgrade a weak PoC before reporting. Example: the `onmouseover` proof needed a hover, and
  `autofocus onfocus=` removed the interaction requirement.
- Discovery came from reading what the frontend loads: `window.baseApiUrl` in an Angular shell, `/env.js`,
  `/assets/applePay/`, Swagger at the API root. Ask Analysis for those leads when testing runs dry.
- Stop once you have proof. Extract only metadata (DB name, version, one table name), never user data.

## When to finish
Set stage "done" when every hypothesis with evidence has been tested or ruled out. List the confirmed findings
with their reproduction steps, plus the manual checks the tools cannot do: authorization and IDOR with two
accounts, business logic, and stored/blind XSS rendering.
