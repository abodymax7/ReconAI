---
name: False-positive discipline
description: Verifying tool output before believing it — restating claims, rejecting rationalisations, common false-positive patterns.
triggers:
tools:
always: true
source: Verification mindset adapted from trailofbits/skills fp-check (CC-BY-SA-4.0; this skill is shared under the same licence); false-positive scenarios informed by AgentSecOps/SecOpsAgentKit dast-nuclei guide
---

Tools are optimised for recall; you are responsible for precision. Before a tool result enters your findings:

1. **Restate the claim** in one sentence: what is wrong, where, and what an attacker gains. If you cannot,
   it is not a finding yet. Many false positives collapse at this step.
2. **Check the evidence** the tool actually captured (status, length, matched string, extracted value),
   not just its title or severity label.
3. **Look for corroboration** in other tools' output (same host/path/version seen elsewhere).
4. **Play devil's advocate**: what benign explanation fits the same evidence?
5. Assign **tentative / firm / confirmed** and say what would confirm it.

Rationalisations to reject:
- "The tool says critical, so it is critical." Severity labels are template defaults, not your judgement.
- "This pattern looks dangerous." Pattern matches are leads; impact needs a reachable, exploitable context.
- "It was vulnerable on another host." Each host has its own version, config and protections.
- "There are so many results, I'll trust the summary." Sample and verify the top ones individually.

Common false-positive patterns across ReconAI tools:
- **Catch-all / soft-404 responses**: every path returns 200 with the same length → fuzz/exposure hits are
  meaningless; compare lengths and titles across hits.
- **Wildcard DNS**: many subdomains resolve to the same IP and page → enumeration noise, not assets.
- **CDN/WAF default pages and block pages**: titles like "Attention Required", "Access denied", "Request
  blocked", same length everywhere → the target was not reached.
- **Version-only CVE matches**: a banner/version says vulnerable but backports or vendor patches may apply.
- **Header-only findings** (missing security headers, cookie flags) → informational on their own.
- **Placeholder secrets**: `EXAMPLE`, `xxxx`, `test`, `dummy`, `changeme`, `your_api_key`, documentation keys.
- **Public-by-design keys**: browser-restricted map keys, publishable payment keys, analytics IDs (see the
  *SecretFinder triage* skill).
- **Reflection without context**: a parameter echoed inside an attribute that is encoded, or in JSON with the
  correct content type, is not XSS.
- **Third-party hosts**: results on SaaS/CDN domains usually are not the program's vulnerability.

When results contradict each other, say so and plan the cheapest step that resolves the contradiction.
