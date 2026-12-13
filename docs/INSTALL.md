# Installation guide

ReconAI runs on Linux. On Windows use **WSL 2**; on macOS use a Linux VM or a small cloud server.

- [1. Requirements](#1-requirements)
- [2. Install on Ubuntu / Debian](#2-install-on-ubuntu--debian)
- [3. Install on Windows (WSL 2)](#3-install-on-windows-wsl-2)
- [4. First start and login](#4-first-start-and-login)
- [5. Connect the AI and HackerOne](#5-connect-the-ai-and-hackerone)
- [6. Run it permanently on a server](#6-run-it-permanently-on-a-server)
- [7. Updating](#7-updating)
- [8. Troubleshooting](#8-troubleshooting)

## 1. Requirements

| | Minimum | Notes |
|---|---|---|
| OS | Ubuntu 22.04+ / Debian 12+ | other distros work if you install the packages yourself |
| Python | 3.10+ | `python3 --version` |
| Packages | `git curl openssl python3-venv` | installed by `install.sh` if missing (needs sudo) |
| Go | 1.22+ | downloaded automatically into `tools/go` if missing |
| Node.js + npm | optional | only for Retire.js (outdated JS library detection) |
| Disk / RAM | ~3 GB / 2 GB | Go build cache, nuclei templates, wordlists |
| AI | an [OpenRouter](https://openrouter.ai) API key | optional: without it the tools still run, no AI |

## 2. Install on Ubuntu / Debian

```bash
git clone https://github.com/abodymax7/ReconAI.git
cd ReconAI
./install.sh
```

The installer is idempotent, so running it again skips what is already installed. It sets up:

| What | Where |
|---|---|
| Python virtualenv for the dashboard | `venv/` |
| Go tools: subfinder, httpx, katana, nuclei, dalfox, ffuf, gau, waybackurls, assetfinder, gospider, crlfuzz, subzy | `tools/` |
| Python tools: arjun, wafw00f, sqlmap | `tools/pyenv`, linked into `tools/` |
| Retire.js (if npm is present) | `tools/node`, linked into `tools/` |
| SecretFinder patterns (read only, never executed) | `tools/src/SecretFinder` |
| SecLists subsets | `wordlists/dirs`, `files`, `params`, `api` |
| Nuclei templates | `data/nuclei-templates` |

It ends with a ✓/✗ list of tools. A tool that failed to install shows up in the dashboard as *unavailable*;
everything else keeps working.

Only the dashboard, no tools (for example if you already have them on `PATH`):

```bash
./install.sh --no-tools
```

## 3. Install on Windows (WSL 2)

1. Open PowerShell **as Administrator** and run `wsl --install -d Ubuntu`, then reboot.
2. Open **Ubuntu** from the Start menu and create your Linux user.
3. Inside Ubuntu:
   ```bash
   sudo apt update && sudo apt install -y git
   git clone https://github.com/abodymax7/ReconAI.git
   cd ReconAI
   ./install.sh
   ./run.sh
   ```
4. In Windows, open **https://localhost:8443**. WSL forwards localhost automatically.

## 4. First start and login

```bash
./run.sh
```

- A self-signed TLS certificate is created in `data/tls/`. Your browser will warn about it once; choose
  *Advanced → Continue*.
- The dashboard listens on **https://127.0.0.1:8443**.
- On the very first start a random admin password is written to **`data/initial-admin-password.txt`**, readable only
  by your user:
  ```bash
  cat data/initial-admin-password.txt
  ```
  Log in with it, then change it in **Settings → Password**. After that you can delete the file.
- Forgot the password? Generate a new one:
  ```bash
  ./venv/bin/python scripts/reset_password.py
  ```

Other address or port:

```bash
RECONAI_PORT=9443 ./run.sh
RECONAI_HOST=0.0.0.0 ./run.sh      # all interfaces — only behind a firewall, VPN or authenticated reverse proxy
```

## 5. Connect the AI and HackerOne

Everything is in **Settings**. Keys are stored only in your local database and are never shown again (only a masked
hint).

**AI provider (OpenRouter)**
1. Create a key at <https://openrouter.ai/settings/keys> and add some credit.
2. Paste the key, then choose:
   - **Pro model:** a strong reasoning model, used only when a task needs it;
   - **Flash model:** a cheap fast model, the default for most work.

   Any model ID from <https://openrouter.ai/models> works.
3. Press **Save**, then **Test connection**.

**HackerOne**
1. Create an API token at <https://hackerone.com/settings/api_token/edit>. The *identifier* is your API username.
2. Paste the username and token, press **Save**, then **Test connection**.
3. Go to **Programs → Sync HackerOne**.

Without a HackerOne token you can still create **custom programs** with your own in-scope and out-of-scope lists.

**AI costs & routing**: set a maximum AI budget per scan, Pro limits, and Automatic or Economical mode. See
[USAGE.md](USAGE.md#ai-cost).

## 6. Run it permanently on a server

Install straight into `/opt/ReconAI`. Don't move an existing install, because a Python virtualenv breaks when
it is moved.

```bash
sudo git clone https://github.com/abodymax7/ReconAI.git /opt/ReconAI && cd /opt/ReconAI
sudo ./install.sh
sudo useradd --system --home /opt/ReconAI/data reconai
sudo chown -R reconai: /opt/ReconAI
sudo -u reconai ./run.sh        # once, to create the TLS cert and the admin password; stop it with Ctrl+C
sudo cp deploy/reconai.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now reconai
sudo cat /opt/ReconAI/data/initial-admin-password.txt
```

The unit listens on `127.0.0.1:8443`. To reach it from your laptop, use an SSH tunnel:

```bash
ssh -L 8443:127.0.0.1:8443 user@your-server
```

Then open https://localhost:8443. To expose it publicly, put it behind a reverse proxy (Caddy or nginx) with a
real certificate and extra authentication.

Logs: `journalctl -u reconai -f`. Restart: `sudo systemctl restart reconai`.

## 7. Updating

```bash
cd ReconAI
git pull
./install.sh          # picks up new dependencies or tools
./run.sh              # or: sudo systemctl restart reconai
```

Your database, settings and scans in `data/` are kept. Schema changes are applied automatically at start.

## 8. Troubleshooting

| Problem | Fix |
|---|---|
| `Run ./install.sh first.` | The virtualenv is missing. Run `./install.sh` (or `--no-tools`). |
| Browser says the connection is not private | Expected with the self-signed certificate: *Advanced → Continue*. |
| A tool shows as *unavailable* | Re-run `./install.sh` and read the ✗ lines. Check `ls tools/`. A binary on `PATH` also works. |
| *Nuclei* unavailable | Templates missing. Run `tools/nuclei -update-templates -ud data/nuclei-templates`. |
| *Retire.js* unavailable | Install Node.js and npm (`sudo apt install nodejs npm`), then re-run `./install.sh`. |
| Go tools fail to build | Usually low RAM or disk. Free space and re-run; only the missing tools are rebuilt. |
| *AI provider is not configured* | Add the OpenRouter key and both model IDs in **Settings**, then **Test connection**. |
| HackerOne 401 | Wrong identifier or token. The identifier is the API username shown next to the token. |
| Port already in use | `RECONAI_PORT=9443 ./run.sh` |
| The AI paused a scan | The per-scan budget was reached. Raise it in **Settings → AI costs & routing** and send a message in the scan's Analysis tab to resume. |
