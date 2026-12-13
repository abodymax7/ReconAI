#!/usr/bin/env bash
# Start the ReconAI dashboard over HTTPS (self-signed certificate created on first start).
#
#   ./run.sh                          → https://127.0.0.1:8443  (local only — the safe default)
#   RECONAI_HOST=0.0.0.0 ./run.sh     → listen on every interface (put it behind a firewall / VPN / reverse proxy)
#   RECONAI_PORT=9443 ./run.sh        → another port
#
# First start: a random admin password is written to data/initial-admin-password.txt (readable by you only).
# Log in with it, then change it in Settings → Password. Lost it?  ./venv/bin/python scripts/reset_password.py
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
HOST="${RECONAI_HOST:-127.0.0.1}"; PORT="${RECONAI_PORT:-8443}"
DATA="${RECONAI_DATA:-$ROOT/data}"; TLS="$DATA/tls"

[[ -x venv/bin/uvicorn ]] || { echo "Run ./install.sh first."; exit 1; }
mkdir -p "$TLS"
if [[ ! -f "$TLS/cert.pem" ]]; then
  echo "Creating a self-signed TLS certificate in $TLS"
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=reconai.local" \
    -keyout "$TLS/key.pem" -out "$TLS/cert.pem" >/dev/null 2>&1
  chmod 600 "$TLS/key.pem"
fi

export PATH="$ROOT/tools:$PATH"
echo "ReconAI → https://$HOST:$PORT   (the browser will warn about the self-signed certificate)"
[[ -f "$DATA/initial-admin-password.txt" ]] && echo "Admin password: see $DATA/initial-admin-password.txt"
exec venv/bin/uvicorn app.main:app --host "$HOST" --port "$PORT" \
  --ssl-keyfile "$TLS/key.pem" --ssl-certfile "$TLS/cert.pem" --proxy-headers --no-server-header
