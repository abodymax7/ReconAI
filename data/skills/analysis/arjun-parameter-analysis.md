---
name: Arjun output analysis (hidden parameters)
description: Interpreting parameters Arjun discovers, filtering false positives, and turning them into testing entry points.
triggers: hidden_param, arjun
tools: arjun
always: false
source: ReconAI original
---

Arjun sends batches of candidate parameter names and reports those that change the response (status,
length, reflection, headers). In ReconAI a GET discovery appears as a URL with `?<param>=reconai`; other
methods appear as parameter records with the method and example URL.

Is it real?
- **Likely real**: the parameter is reflected in the response, changes status (200→500, 302), changes content
  meaningfully (debug output, different data), or matches the app's naming style (seen in JS/archives).
- **Likely noise**: unstable pages (timestamps, CSRF tokens, ads, random IDs) where any input changes the
  length; dozens of "found" parameters on one endpoint; generic names on cached/static pages. Re-check by
  comparing with the app's other parameter names and whether a second source supports them.

Meaning by name (hypotheses to plan, not conclusions):
- `debug, test, dev, verbose, trace, admin, internal, preview, beta` → hidden functionality, information
  disclosure, access-control bypass;
- `id, user, uid, account, order, doc, invoice, org, tenant` → authorization/IDOR;
- `url, uri, redirect, next, callback, return, dest, image, feed, webhook, host` → SSRF/open redirect/CRLF;
- `file, path, page, template, include, lang, view, doc` → path traversal/LFI/template injection;
- `q, search, query, message, name, title, comment, html` → XSS/injection;
- `sort, order, filter, column, where, limit` → SQL injection;
- `cmd, exec, command, run, ping` → command injection;
- `format, output, type, callback/jsonp` → content-type/format confusion, JSONP leakage.

Method matters: JSON/XML-body parameters on API endpoints often reach different code than query strings.

Next steps: real parameters become explicit test-plan entries (dalfox for reflected ones, sqlmap for
DB-like ones, crlfuzz/nuclei dast for redirect-like ones). A `debug`-like parameter that changes output is
itself a lead to describe in the analysis.
