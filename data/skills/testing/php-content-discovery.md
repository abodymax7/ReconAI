---
name: PHP content discovery
description: Targeted file/backup discovery when a host runs PHP.
triggers: php, laravel, symfony, codeigniter, x-powered-by: php
tools:
always: false
kind: technology
---

When recon shows PHP (tech "PHP", `.php` URLs, Laravel/Symfony cookies):

- Prefer **ffuf files mode** with extensions `.php,.php.bak,.php~,.phps,.old,.bak,.inc,.txt` on the specific
  live base URLs that serve PHP, using `files/raft-small-files.txt` or `files/quickhits.txt` first.
- Laravel: check `/.env`, `/storage/logs/laravel.log`, `/_ignition/health-check`, `/telescope`, `/horizon`
  (quickhits covers many of these).
- Symfony: `/_profiler`, `/app_dev.php`, `/config.php`.
- Look for `phpinfo.php`, `info.php`, `test.php`, and editor backups of discovered `.php` URLs
  (e.g. `index.php~`, `index.php.bak`).
- Hidden parameters on `.php` endpoints: request the `arjun` recon tool during analysis, then plan dalfox/sqlmap
  tests on what it finds. nuclei with `tags=php` covers many PHP-specific misconfigurations.
- Keep wordlists small first; only escalate to medium lists on hosts that already showed interesting hits.
