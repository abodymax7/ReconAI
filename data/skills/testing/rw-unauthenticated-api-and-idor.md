---
name: Real-world — unauthenticated APIs, IDOR and WAF bypass
description: Data routes left open beside authenticated ones, object-level authorization failures, and the duplicate Content-Type WAF bypass — with the safe PoC discipline from a disclosed overstep.
triggers: api, /api/, sessions, history, unauthenticated, idor, bola, user_id, session_id, fastapi, swagger, waf, 403, content-type
tools: ffuf, nuclei
always: false
kind: real-world
classes: broken-access-control, idor, unauthenticated-access, waf-bypass, information-disclosure
related: 
source: Public disclosures DoD 2586641, HackerOne report 3862641, Automattic 1695454
---

## Case studies
- **Unauthenticated chatbot API (anonymized case)**:
  - Seven routes. The Bot Framework webhook enforced auth (401); every data route had none:
    `GET /api/sessions`, `GET /api/sessions/{id}/history`, `DELETE /api/sessions/{id}`, `POST /api/chat`,
    `/api/feedback`.
  - Session IDs were Teams user IDs (`29:` namespace = one person), so this was attributable private data.
  - **WAF bypass**:
    - The WAF blocked JSON bodies containing `session_id`.
    - Sending `Content-Type: application/json` then `Content-Type: text/plain` passed: the WAF read the last
      header, FastAPI the first.
    - Controls: single header → 403; reverse order → 403.
  - The PoC used a session created by the reporter (`poc-h1-<ts>`) with a benign prompt.
  - Deletion was incomplete: history was still readable after DELETE, and an ID that never existed returned an
    empty list as the control.
  - CVSS 4.0 9.3 with a metric table.
  - **Lesson**: automated testing must never write into, or read, real users' data. Your plans must never do this.
- **DoD #2586641**: a numeric user ID in a path showed another user's contact info, proven with two accounts
  the reporter owned. Medium.
- **HackerOne #3862641**: a 422 error body still contained the object's details. Read error responses.
  Critical, $15,000; tested only on program-provided test IDs.
- **Automattic #1695454**: changing an application ID exposed another account's API client secret. Critical.

## How to test
1. Map the API: Swagger/OpenAPI, JS routes, `/api/health`-style hints. Compare which routes return 401 and
   which return data without credentials.
2. ffuf `api/api-endpoints.txt` under the API base for unlisted routes. nuclei `vulnerabilities` with
   `tags=exposure,api,swagger`.
3. Unauthenticated read of listing endpoints: show the count and the shape only. Don't open others' records;
   say how many exist.
4. Writes and deletes: only on objects you created in the same test.
5. IDOR with authentication: manual check with two hunter-owned accounts (A reads or modifies B).
6. WAF blocks on a key or body: manual checks with controls:
   - duplicate Content-Type (both orders);
   - charset variants;
   - JSON vs form encoding;
   - parameter casing.
   Always show the blocked baseline.

## Report angle
Route table (auth enforced vs none), whose data, read/write/delete each shown on your own object, controls for
any bypass, and created test objects listed for cleanup.
