# Security policy

## Reporting a vulnerability in ReconAI

Please **do not open a public issue** for security problems in ReconAI itself, such as an auth bypass, a scope-guard
bypass, command injection through tool options, or XSS in the dashboard. Use GitHub's
**[private vulnerability reporting](../../security/advisories/new)** for this repository instead.

Include the version/commit, the steps to reproduce, and the impact. You can expect an acknowledgement within a few
days.

## Hardening notes for operators

- The dashboard is a single-user admin tool. Keep it on `127.0.0.1` (the default in `run.sh`) and reach it through an
  SSH tunnel or VPN, or put it behind a reverse proxy with its own authentication.
- Change the generated admin password after the first login (**Settings → Password**).
- API keys (OpenRouter, Anthropic, HackerOne) are stored in `data/reconai.db`. Protect that file and never commit
  `data/` (it is git-ignored).
- Tool output is untrusted data. The dashboard escapes it, and the AI is instructed to treat it as data, not
  instructions.
