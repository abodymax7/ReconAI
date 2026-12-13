---
name: Real-world — default credentials and exposed panels
description: Admin panels left with vendor defaults or exposed management interfaces — how they were proven and where to stop.
triggers: admin, login, panel, default, grafana, jenkins, tomcat, spring boot admin, rabbitmq, kibana, phpmyadmin, router, dashboard
tools: nuclei
always: false
kind: real-world
classes: default-credentials, exposed-admin-interface, misconfiguration
related: nuclei-vulnerability-testing
source: Public disclosures MTN 1297480, MTN 1397786, 8x8 954818/#1417635, DoD 2262365, Kubernetes 802011
---

## Case studies
- **MTN #1297480**: a broadband maps admin panel with vendor default credentials; screenshots and video of
  the dashboard. Critical. (It worked only in Chromium, a hint of a second auth path.)
- **MTN #1397786**: a Remedy SSO admin console with default administrator credentials.
- **8x8 #954818 / #1417635**: Spring Boot Admin with default credentials. One report noted no sensitive data
  behind it, which lowers impact.
- **DoD #2262365**: a geoportal login with defaults.
- **Kubernetes #802011**: a Grafana datasource configured with root InfluxDB credentials. A misconfiguration
  behind an exposed panel.

## How to test
1. Analysis (nuclei-analysis panels profile, httpx titles) identifies the product.
2. nuclei with `default_logins=true` on those panel URLs only. Optionally add `cves` + product tags.
3. The tool never brute-forces. This is a single vendor-default attempt per template, which is acceptable;
   anything beyond (password lists) is not allowed.
4. Manual check: confirm a real authenticated view, take one screenshot, log out. Change nothing, create
   nothing, export nothing.

## Severity
Admin on a production management panel: critical/high. A panel with nothing sensitive behind it: lower; say
what is reachable.
