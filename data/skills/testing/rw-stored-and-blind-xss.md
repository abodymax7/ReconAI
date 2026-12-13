---
name: Real-world — stored and blind XSS into back-offices
description: Pre-auth input (contact forms, tickets, feedback) stored and rendered to staff — the stacked control failures that make it critical and how to prove it without arming payloads on real staff.
triggers: contact, ticket, feedback, support, form, recaptcha, captcha, umbraco, backoffice, admin panel, message, stored
tools:
always: false
kind: real-world
classes: stored-xss, blind-xss, captcha-bypass, missing-rate-limit, csrf
related: 
source: HackerOne report 3729501 (public disclosure)
---

## Case study: Essity ContactApi #3729501
- `POST /Umbraco/Api/ContactApi/SavePersonalContactExtended/` (plus a product variant and `SaveAttachment`)
  accepted unauthenticated tickets.
- Controls that failed, and how each was shown:
  1. `ReCaptcha=` empty still returned success: server-side validation was missing.
  2. No CSRF token and no cookies needed.
  3. `Access-Control-Allow-Origin: *`.
  4. HTML/JS accepted in 12+ fields, including `"<script>…</script>"@example.com` as a valid email.
  5. 8 submissions in 1.476 s, all successful: no rate limit.
  6. `SiteId` accepted any tenant; a CountryPicker endpoint leaked sibling brands, enabling a cross-tenant pivot.
  7. Unauthenticated attachment upload returned a server filename reusable in tickets; a PDF with `/OpenAction /JS`
     was accepted.
- Impact argument: operators open tickets as their job, so execution is effectively guaranteed. From there:
  back-office session → admin actions → package install (RCE). CVSS 9.0 with S:C.
- The triager first asked for a PoC. The resubmission used markers `H1-3729501-<field>` in every field and the
  research header, listed the test emails, and stated the payloads were not armed by the hunter. Then it was
  triaged and fixed.

## How to test
- Testing tools cannot see back-office rendering. This class is mostly **manual_checks**:
  1. Identify unauthenticated write endpoints from JS and forms (contact, feedback, support, newsletter, review).
  2. Check server-side controls with a benign marker submission:
     - empty captcha token;
     - no cookies;
     - CORS headers;
     - 3–5 quick submissions only, to show the missing rate limit (not a flood).
  3. Payloads must be inert or blind-callback based, with the hunter's own XSS-hunter style endpoint if the
     program allows it. Use visible markers tied to the report so staff can find and delete them.
  4. Never submit as other tenants or users without stating so; never trigger phishing attachments for real
     staff.
- Where reflection is visible (a confirmation page echoing input), dalfox can test that reflected part.

## Report angle
List each control failure with its proof request, the rendering context assumption (and ask the program to
confirm it), markers, test data created, and the realistic staff workflow that triggers execution.
