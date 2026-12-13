---
name: Public GraphQL endpoint with free-form JSON filter arguments
description: Select when a public GraphQL endpoint belongs to an open-source product (source available) and accepts JSON-typed filter/where arguments anonymously.
triggers: graphql, /graphql, taskcluster, node.js, express, filter, apollo, introspection
tools: httpx, graphqlcheck, jsendpoints, retirejs
always: false
kind: real-world
report: HackerOne report 3782701
disclosed: 2026-08-05
vuln: Unauthenticated RCE via GraphQL `filter` passed to the sift library ($where)
tech: Node.js GraphQL APIs of open-source platforms (Taskcluster) deployed publicly
related: 
source: https://hackerone.com/reports/3782701 (Mozilla, disclosed 2026-08-05); methodology summarized in ReconAI's own words
---

## Original report
- HackerOne report 3782701 — https://hackerone.com/reports/3782701
- Program: Mozilla · disclosed 2026-08-05 · severity: critical
- Vulnerability: Unauthenticated RCE via GraphQL `filter` passed to the sift library ($where)
- Target type: Node.js GraphQL APIs of open-source platforms (Taskcluster) deployed publicly
- Recon tools named by the researcher: none named — source code of the open-source project plus the public `/graphql` endpoint

## How the researcher got there (recon → finding)
The public `/graphql` of a Taskcluster deployment accepted a JSON `filter` argument that was handed to `sift` 17, which compiles `$where` strings with `new Function`. Requests without an Authorization header were treated as anonymous and still reached the resolver, so one POST executed code in the web server.

## Select this skill when
- graphqlcheck confirms a GraphQL endpoint; schema shows `JSON`/`filter`/`where` scalars
- the product is open source (GitHub link in page/headers)

## Run the same methodology (ReconAI tools, in order)
1. httpx — identify the product
2. graphqlcheck — endpoint and introspection (types with filter arguments)
3. jsendpoints + retirejs on the front-end — queries used by the UI, library versions
4. analysis: map anonymous-accessible queries and their filter arguments

## Look for in the results
- JSON/Object scalar arguments named filter, where, query
- queries that work without Authorization
- server library versions (sift, mongoose-style query engines)

## Hand-off and boundaries
Code execution proof is far beyond recon; hand the anonymous query + argument to the hunter.
