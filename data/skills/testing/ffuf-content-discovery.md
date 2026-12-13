---
name: FFuf — content discovery
description: Directory, file, API-route and parameter discovery with ffuf; wordlist and extension choice by stack, calibration, and reading hits.
triggers: ffuf, content discovery, directory, 403, forbidden, backup, api, fuzz, hidden
tools: ffuf
always: false
kind: tool
classes: content-discovery, hidden-endpoints, hidden-parameters
related: ffuf-sensitive-files, php-content-discovery, wordpress-testing
source: Original (ReconAI), based on this platform's ffuf options and wordlists
---

## Modes
- `dirs` (URL/FUZZ): directories and routes. Use it on roots, 403 directories, API bases (`/api/`, `/v1/`) and
  admin prefixes.
- `files` (URL/FUZZ + extensions): files with stack-specific extensions.
- `params` (URL?FUZZ=1): hidden GET parameters on dynamic endpoints. It complements arjun.

## Wordlists available
| List | Use |
|---|---|
| `dirs/common.txt` | first pass on any host |
| `dirs/raft-small-directories.txt` | second pass; app with real structure |
| `dirs/raft-medium-directories.txt`, `directory-list-2.3-small.txt` | only on hosts that already gave interesting hits |
| `files/quickhits.txt` | sensitive and known files (.git, .env, configs, actuator, backups) — best first file pass |
| `files/raft-small-files.txt` / `raft-medium-files.txt` | generic files |
| `api/api-endpoints.txt` | under an API base |
| `api/graphql.txt` | GraphQL endpoint discovery |
| `params/burp-parameter-names.txt` | params mode |

## Extensions by stack (files mode)
- PHP: `.php,.php.bak,.php~,.phps,.inc,.old,.bak`.
- ASP.NET/IIS: `.aspx,.asmx,.ashx,.config,.bak,.zip`.
- Java: `.jsp,.do,.action,.properties,.war`.
- Node/SPA: `.js,.map,.json,.env`.
- Generic backups: `.zip,.tar.gz,.sql,.bak,.old,.swp`.

## Options
- `match_codes`: the default includes 401, 403 and 500, which are useful signals. Remove 403 behind WAFs that
  403 everything.
- `max_time`: 5–10 minutes per URL. `max_targets`: a few base URLs, not every host.
- `recursion`: depth 1, only in dirs mode on a host with a meaningful first hit.
- ffuf runs with auto-calibration (`-ac`), which filters soft-404s. Still sanity-check each hit by size.

## Reading hits
- **Same size for many words**: catch-all or SPA. Ignore them; note the host as a catch-all.
- **401/403 on an interesting name** (admin, actuator, internal, debug): list it for manual bypass checks
  (trailing `/`, `..;/`, `%2e`, method change) in manual_checks. Don't brute force.
- **200 on a sensitive name**: open it and describe the content (see "FFuf — sensitive files").
- **500 on specific words**: possibly unhandled routes. Note them for analysis.
- New API routes or params: go back to Analysis (apidocs, arjun, crawl) or plan dalfox/sqlmap on the new
  parameters.
