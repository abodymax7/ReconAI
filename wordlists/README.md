# Wordlists

`custom/` ships with ReconAI:
- `exposure-files.txt`: sensitive files seen in disclosed reports (logs, debug pages, configs, backups, docs).
- `platform-endpoints.txt`: well-known endpoints of WordPress, Umbraco, Shopify, ASP.NET, Laravel and others.

`install.sh` downloads subsets of [SecLists](https://github.com/danielmiessler/SecLists) into `dirs/`, `files/`,
`params/` and `api/`. Any `.txt` file you add under this folder (or upload from **Settings → Wordlists**) can be
used by ffuf and arjun.
