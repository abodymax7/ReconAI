---
name: Technology-specific signals
description: What to look for once a product or framework is identified (WordPress, Drupal, Laravel, Spring Boot, ASP.NET, Next.js, Jira/Confluence, Jenkins…), and which recon/test follow-ups fit.
triggers: wordpress, wp-content, drupal, joomla, laravel, symfony, spring, actuator, asp.net, iis, next.js, nuxt, django, rails, express, jira, confluence, jenkins, gitlab, magento, shopify, tomcat, apache, nginx, php
tools: httpx, nuclei-analysis
always: false
source: ReconAI original (includes the analysis part of the earlier WordPress skill)
---

Use confirmed technology to sharpen both recon and testing. Always cite the evidence (httpx tech, nuclei
tech template, URL patterns, headers, cookies) and the version when known.

- **WordPress** (`/wp-content/`, `/wp-json/`, `wp-` cookies): `/wp-json/` reveals plugin namespaces; plugin
  versions in `/wp-content/plugins/<slug>/readme.txt`; `/wp-json/wp/v2/users` may list usernames (low alone);
  outdated plugins are the main real-world finding — cite versions. Recon: nuclei-analysis `tags=wordpress`
  (tech, exposures). Testing: nuclei `cves,vulnerabilities` with `tags=wordpress`.
- **Drupal / Joomla / Magento**: version files and changelogs, admin paths, known module issues →
  nuclei-analysis with the product tag, then CVE templates with the same tag.
- **PHP / Laravel / Symfony**: `.env`, `storage/logs`, debug pages (`_ignition`, `_profiler`, `telescope`),
  `X-Powered-By: PHP` → nuclei-analysis `exposures,misconfig` (tags=laravel/symfony/php); ffuf files mode later.
- **Java / Spring Boot / Tomcat**: Whitelabel error page, `/actuator/*`, `/manager/html`, JSESSIONID →
  nuclei-analysis `misconfig,exposures` (tags=springboot/tomcat); actuator endpoints can leak secrets.
- **ASP.NET / IIS**: `X-AspNet-Version`, `__VIEWSTATE`, `.aspx`, trace.axd, elmah.axd, web.config backups →
  nuclei-analysis `exposures` (tags=iis,asp).
- **Node / Express / Next.js / Nuxt**: `X-Powered-By: Express`, `/_next/`, `/__nuxt`, source maps,
  `/_next/data` JSON → jsendpoints/secretfinder; API routes under `/api/`.
- **Python / Django / Flask**: debug pages with settings, `/admin/` Django admin, Werkzeug console (critical
  if exposed) → nuclei-analysis `misconfig`.
- **Ruby on Rails**: `/rails/info`, debug pages, `.json` variants of HTML routes.
- **Atlassian (Jira/Confluence), Jenkins, GitLab, Grafana**: high-value products with frequent CVEs; get the
  exact version first (nuclei-analysis `tech` + product tag), then plan narrowly tagged CVE checks.
- **SaaS fronts (Shopify, Zendesk, HubSpot, Salesforce sites)**: usually not the program's code; focus on
  custom integrations, takeover conditions and exposed configuration.

Version discipline: a product name without a version supports recon decisions only; a confirmed version
supports CVE-focused tests; a version + matching exposed component supports a specific test plan item.
