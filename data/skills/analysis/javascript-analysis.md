---
name: JavaScript analysis
description: What JS bundles reveal — hidden routes, config objects, environments, source maps, vulnerable libraries — and how to act on jsendpoints and Retire.js output.
triggers: .js, webpack, next.js, react, angular, vue, sourcemap, bundle
tools: jsendpoints, retirejs, secretfinder
always: false
source: ReconAI original; extraction categories informed by awarexone/Agentic-Bug-Hunter jsmax (MIT)
---

Frontend code is the developer's own map of the backend. Read it for:
- **Routes and hosts**: API base URLs, versioned paths, admin/internal routes, feature-flagged pages, other
  hostnames (including dev/staging) — jsendpoints output lists these with the file they came from.
- **Configuration objects**: `window.__CONFIG__`, `env`, `process.env.*` leftovers, `apiUrl`, `graphqlEndpoint`,
  `sentryDsn`, `firebaseConfig`, OAuth client IDs, tenant IDs. Mostly public by design, but they reveal services
  and environments to look at.
- **Environment leaks**: `localhost`, internal IPs (10.x, 172.16-31.x, 192.168.x), `.internal`/`.corp` names,
  staging hosts hard-coded in production bundles.
- **Source maps** (`.map` files, `sourceMappingURL`): full original source → much better route/secret analysis;
  note them as an exposure (usually low unless they contain secrets or internal logic of value).
- **Client-side authorization**: role checks in JS (`isAdmin`, `role === 'admin'`) hint at server endpoints whose
  authorization should be tested.

jsendpoints output: relative routes are resolved against the script host; template literals (`${id}`) mark
parameterised routes (object IDs → authorization candidates). Routes that are hosted on other domains are
leads only if those domains are in scope.

Retire.js output (finding per vulnerable library):
- "detected by content" = the file was downloaded and the version identified from its code (**firm**);
  "detected by filename" = only the CDN URL name matched (**tentative**, no request was sent to the CDN).
- A vulnerable library is reportable only if the vulnerable function is reachable with attacker input (e.g. a
  jQuery `.html()`/selector sink fed by URL data, an Angular template injection path). Most programs treat
  "outdated library" alone as informational.
- End-of-life notices (e.g. jQuery 1.x/2.x) are informational.
- Use library versions to plan **XSS-oriented** tests (dalfox on parameters that reach the DOM) rather than
  reporting the version.

Next steps: bundles with many routes → feed precise endpoints into the plan or arjun; configs pointing to new
in-scope hosts → httpx; GraphQL endpoint in config → graphqlcheck; source maps or secrets → secretfinder.
