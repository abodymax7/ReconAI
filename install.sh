#!/usr/bin/env bash
# ReconAI installer — Debian / Ubuntu (other Linux distros: install the same packages by hand).
#
#   ./install.sh               Python environment + every recon/testing tool + wordlists + nuclei templates
#   ./install.sh --no-tools    Python environment only (bring your own tools on PATH or in ./tools)
#
# Everything is installed inside this folder:
#   venv/        Python virtualenv for the dashboard
#   tools/       Go binaries, Python tools and links to them (the platform looks here first, then on PATH)
#   tools/src/   source-only tools (SecretFinder — its regex patterns are read, the script is never executed)
#   wordlists/   SecLists subsets + the curated lists shipped in wordlists/custom
#   data/        database, scan output, TLS certificate, nuclei templates (created at first start)
# Re-running is safe: anything already installed is skipped.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS="$ROOT/tools"; SRC="$TOOLS/src"; WL="$ROOT/wordlists"
GO_FALLBACK="go1.25.5"   # used only if go.dev/VERSION cannot be reached
NO_TOOLS=0; [[ "${1:-}" == "--no-tools" ]] && NO_TOOLS=1

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

# ------------------------------------------------------------------------------------------- system packages
say "Checking system packages"
need=()
for p in python3 git curl openssl; do have "$p" || need+=("$p"); done
python3 -c 'import venv' 2>/dev/null || need+=("python3-venv")
if ((${#need[@]})); then
  if have apt-get; then
    say "Installing: ${need[*]}"; SUDO=""; [[ $EUID -ne 0 ]] && SUDO="sudo"
    $SUDO apt-get update -qq && $SUDO apt-get install -y -qq "${need[@]}" python3-pip
  else
    warn "Please install: ${need[*]}"; exit 1
  fi
fi
python3 - <<'PY' || { echo "Python 3.10 or newer is required"; exit 1; }
import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)
PY

# ------------------------------------------------------------------------------------------- python env
say "Creating the Python environment (venv/)"
[[ -d "$ROOT/venv" ]] || python3 -m venv "$ROOT/venv"
"$ROOT/venv/bin/pip" install -q --upgrade pip
"$ROOT/venv/bin/pip" install -q -r "$ROOT/requirements.txt"

mkdir -p "$TOOLS" "$SRC" "$WL"/{dirs,files,params,api,custom} "$ROOT/data"
if ((NO_TOOLS)); then say "Skipping tools (--no-tools)."; say "Done. Start with: ./run.sh"; exit 0; fi

# ------------------------------------------------------------------------------------------- Go + Go tools
# A private, current Go toolchain in tools/go — never the system one. Older Go versions make some tools ask for a
# newer toolchain mid-build, and mixing two toolchains breaks the build. GOTOOLCHAIN=local forbids that switch.
GO=""
if [[ -x "$TOOLS/go/bin/go" ]]; then GO="$TOOLS/go/bin/go"
else
  arch="$(uname -m)"; case "$arch" in x86_64) a=amd64;; aarch64|arm64) a=arm64;; *) warn "Unsupported CPU $arch for Go"; a="";; esac
  if [[ -n "$a" ]]; then
    GO_VERSION="$(curl -fsSL 'https://go.dev/VERSION?m=text' 2>/dev/null | head -1 || true)"
    [[ "$GO_VERSION" =~ ^go1\.[0-9]+(\.[0-9]+)?$ ]] || GO_VERSION="$GO_FALLBACK"
    say "Downloading $GO_VERSION (official build from go.dev) into tools/go"
    curl -fsSL "https://go.dev/dl/${GO_VERSION}.linux-${a}.tar.gz" | tar -xz -C "$TOOLS"
    GO="$TOOLS/go/bin/go"
  fi
fi

declare -A GO_TOOLS=(
  [subfinder]=github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
  [httpx]=github.com/projectdiscovery/httpx/cmd/httpx@latest
  [katana]=github.com/projectdiscovery/katana/cmd/katana@latest
  [nuclei]=github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  [dalfox]=github.com/hahwul/dalfox/v2@latest
  [ffuf]=github.com/ffuf/ffuf/v2@latest
  [gau]=github.com/lc/gau/v2/cmd/gau@latest
  [waybackurls]=github.com/tomnomnom/waybackurls@latest
  [assetfinder]=github.com/tomnomnom/assetfinder@latest
  [gospider]=github.com/jaeles-project/gospider@latest
  [crlfuzz]=github.com/dwisiswant0/crlfuzz/cmd/crlfuzz@latest
  [subzy]=github.com/PentestPad/subzy@latest
)
if [[ -n "$GO" ]]; then
  for t in "${!GO_TOOLS[@]}"; do
    if [[ -x "$TOOLS/$t" ]]; then continue; fi
    say "go install $t"
    GOBIN="$TOOLS" GOPATH="$TOOLS/gopath" GOCACHE="$TOOLS/gocache" GOROOT="$(dirname "$(dirname "$GO")")" \
      GOTOOLCHAIN=local GOFLAGS=-modcacherw "$GO" install "${GO_TOOLS[$t]}" \
      || warn "$t failed to build — the platform will show it as unavailable"
  done
else
  warn "No Go toolchain — Go tools skipped"
fi

# ------------------------------------------------------------------------------------------- Python tools
say "Python tools (arjun, wafw00f, sqlmap) in tools/pyenv"
[[ -d "$TOOLS/pyenv" ]] || python3 -m venv "$TOOLS/pyenv"
"$TOOLS/pyenv/bin/pip" install -q --upgrade arjun wafw00f sqlmap || warn "a Python tool failed to install"
for t in arjun wafw00f sqlmap; do [[ -x "$TOOLS/pyenv/bin/$t" ]] && ln -sf "$TOOLS/pyenv/bin/$t" "$TOOLS/$t"; done

# ------------------------------------------------------------------------------------------- Retire.js (Node)
if have npm; then
  say "Retire.js (npm, local to tools/node)"
  npm install --silent --prefix "$TOOLS/node" retire >/dev/null 2>&1 && ln -sf "$TOOLS/node/node_modules/.bin/retire" "$TOOLS/retire" \
    || warn "retire failed to install"
else
  warn "npm not found — Retire.js skipped (install nodejs + npm and re-run to enable it)"
fi

# ------------------------------------------------------------------------------------------- SecretFinder patterns
if [[ ! -f "$SRC/SecretFinder/SecretFinder.py" ]]; then
  say "SecretFinder (patterns only)"
  git clone -q --depth 1 https://github.com/m4ll0k/SecretFinder "$SRC/SecretFinder" || warn "SecretFinder clone failed"
fi

# ------------------------------------------------------------------------------------------- wordlists (SecLists subsets)
SL="https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content"
declare -A LISTS=(
  [dirs/common.txt]=common.txt
  [dirs/raft-small-directories.txt]=raft-small-directories.txt
  [files/quickhits.txt]=quickhits.txt
  [files/raft-small-files.txt]=raft-small-files.txt
  [params/burp-parameter-names.txt]=burp-parameter-names.txt
  [api/api-endpoints.txt]=api/api-endpoints.txt
  [api/graphql.txt]=graphql.txt
)
for dst in "${!LISTS[@]}"; do
  [[ -s "$WL/$dst" ]] && continue
  say "wordlist $dst"
  curl -fsSL "$SL/${LISTS[$dst]}" -o "$WL/$dst" || { warn "could not download $dst"; rm -f "$WL/$dst"; }
done

# ------------------------------------------------------------------------------------------- nuclei templates
if [[ -x "$TOOLS/nuclei" && ! -d "$ROOT/data/nuclei-templates" ]]; then
  say "nuclei templates → data/nuclei-templates"
  "$TOOLS/nuclei" -update-templates -ud "$ROOT/data/nuclei-templates" -silent || warn "template download failed"
fi

# ------------------------------------------------------------------------------------------- summary
say "Installed tools:"
for t in subfinder assetfinder waybackurls gau httpx katana gospider ffuf nuclei dalfox sqlmap crlfuzz arjun wafw00f subzy retire; do
  if [[ -x "$TOOLS/$t" ]] || have "$t"; then printf '   \033[32m✓\033[0m %s\n' "$t"; else printf '   \033[31m✗\033[0m %s\n' "$t"; fi
done
say "Done. Start the dashboard with: ./run.sh   (first start prints where the admin password was written)"
