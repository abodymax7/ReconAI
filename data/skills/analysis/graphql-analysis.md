---
name: GraphQL analysis
description: Interpreting GraphQL detection and introspection results — what the schema reveals and how it shapes further analysis and testing.
triggers: graphql, __schema, introspection, apollo
tools: graphqlcheck, apidocs
always: false
source: ReconAI original; schema review checklist adapted from awarexone/Agentic-Bug-Hunter graphql-audit (MIT)
---

graphqlcheck reports confirmed GraphQL endpoints and whether introspection is enabled (type count, sample
type names, whether mutations exist). It only sends read-only queries.

What the result means:
- **Introspection enabled** → the full schema can be read. Usually low severity alone, but it is the best map
  of the backend you will get. Correlate type names with business objects.
- **Endpoint found, introspection disabled** → the API still exists; field-suggestion messages ("Did you mean
  …?") in errors can leak names; JS bundles often contain the queries the client uses (jsendpoints/secretfinder
  on the bundles).

Schema review (from sample types or a manual full introspection by the hunter):
- mutations on users/accounts/roles/billing (`updateUser`, `changeEmail`, `setRole`, `deleteAccount`);
- queries taking object IDs (`user(id:)`, `order(id:)`, `node(id:)`) → authorization/IDOR candidates;
- sensitive fields: `role, isAdmin, permissions, apiKey, token, password, internal*, debug*, ssn, email`;
- admin/internal types (`AdminUser`, `InternalConfig`, `Debug*`), deprecated fields (often less protected);
- subscriptions (real-time data streams), file upload scalars, and federation/gateway hints.

Impact usually comes from **authorization flaws** reached through the schema, not from introspection itself.
Introspection + an unauthorised query/mutation is a strong chain; that is manual testing territory.

Planning: list the specific operations worth manual authorization testing; in the automated test plan,
nuclei testing profile with `tags=graphql` can cover known GraphQL misconfigurations. Do not plan
denial-of-service style tests (deep nesting, batching floods).
