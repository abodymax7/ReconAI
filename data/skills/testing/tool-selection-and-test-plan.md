---
name: Tool selection and test plan
description: Which of the five testing tools fits each vulnerability class, how to write precise plan items, and what to leave to manual checks.
triggers:
tools: dalfox, sqlmap, crlfuzz, ffuf, nuclei
always: true
kind: general
source: Original (ReconAI), based on the five tools' option schemas in this platform
---

Only five tools exist in Testing. Anything else goes into "manual_checks", or back to Analysis as a recon request.

## Class → tool
| Class | Tool | Key options | Evidence that justifies it |
|---|---|---|---|
| Reflected XSS | dalfox | mining on, few URLs with params | the parameter value is reflected (marker in body), search/q/s/redirect/callback params, arjun hits |
| DOM XSS | dalfox | deep_dom=true (slow) | sinks in JS (innerHTML, document.write, location.hash use) |
| SQL injection | sqlmap | level 1, risk 1, technique BEUT, params=<one> | id/sort/order/filter/search params; 500 on `'`, 200 on `''`; SQL error strings; ASP.NET/PHP APIs |
| SQLi in cookies/headers | sqlmap | level 2 (cookies) or 3 (User-Agent/Referer) on ONE URL | legacy apps; analytics or tracking headers stored server-side |
| CRLF / header injection | crlfuzz | ≤20 URLs | redirect endpoints, params echoed into Location/Set-Cookie, nginx/old IIS paths |
| Content discovery | ffuf dirs/files | small list first, extensions by stack | 403 directories, API bases, PHP/ASP stacks, backup patterns |
| Sensitive file exposure | ffuf files, nuclei | quickhits.txt; exposures via nuclei-analysis already ran | `/assets/`, `/static/`, `.git`, `.env`, actuator, config.js |
| Hidden GET params | ffuf params | params/burp-parameter-names.txt | dynamic endpoint, no visible params (arjun is the recon equivalent) |
| Known CVEs | nuclei | cves=true + tags=<product> | a product/version fingerprint from httpx or nuclei-analysis |
| Product misconfig/vulns | nuclei | vulnerabilities=true + tags | same, e.g. tags=wordpress,jira,springboot |
| Default credentials | nuclei | default_logins=true | an exposed login panel of a known product |
| Param fuzzing (ssrf/lfi/redirect/ssti/sqli/xss) | nuclei | dast_templates=true, dast=true | URLs with parameters named url/file/path/next/template |
| Open redirect | nuclei dast, crlfuzz (Location) | — | next/return/redirect/url params |

Manual only (put in manual_checks with exact steps):
- IDOR/BOLA (two accounts);
- auth bypass and business logic;
- stored and blind XSS rendering;
- token or key validation calls;
- WAF bypass variants;
- race conditions;
- file-upload abuse.

## Writing a plan item
- `objective`: the class and the target ("Boolean/time-based SQLi in searchText of GET /api/WDMProduct").
- `why`: cite the evidence (URL, status codes, JS file, reflection).
- `targets`: exact URLs from the collected data, **with** the parameters already in them for dalfox, sqlmap,
  crlfuzz and nuclei-dast.
- `options`: only what changes the outcome. For sqlmap, `params` restricts testing to the suspect parameter;
  for ffuf, pick the wordlist and extensions that match the stack.
- `expected`: what a positive result looks like ("sqlmap reports a boolean-based blind injection on
  searchText"), and what you will do with a negative one.
- At most 5 items per turn, highest value first. Don't repeat an item already run with the same tool, targets
  and options.

## Budgets
- sqlmap: 1–3 URLs.
- dalfox: ≤30 URLs.
- crlfuzz: ≤20.
- ffuf: few base URLs, small list, max_time 5–10 minutes.
- nuclei: always narrowed by tags or templates. Never the whole cves folder.
