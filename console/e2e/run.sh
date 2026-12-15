#!/usr/bin/env bash
# Runs the console walkthrough against a real controller and a scratch
# PostgreSQL database. Needs: built console (npm run build), debug builds of
# zt-controller and zt-node, Playwright with Chromium, and a database server
# that ZT_E2E_ADMIN_DB (a URL whose user may create databases) reaches.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
admin_db=${ZT_E2E_ADMIN_DB:-postgres://zentrust:zentrust@localhost:5432/postgres}
db=zt_e2e_$$
work=$(mktemp -d)
export ZT_DATABASE_URL="${admin_db%/*}/$db"
ZT_ADMIN_PASSWORD="e2e $(head -c 12 /dev/urandom | base64)"
export ZT_ADMIN_PASSWORD
export ZT_NODE_BIN="$root/target/debug/zt-node"
export ZT_NODE_STATE="$work/node"
export ZT_E2E_OUT="${ZT_E2E_OUT:-$root/console/e2e-out}"
mkdir -p "$ZT_NODE_STATE"

psql "$admin_db" -qc "CREATE DATABASE $db"
cleanup() {
  if [[ -n "${ctl:-}" ]]; then
    kill "$ctl" 2>/dev/null || true
    wait "$ctl" 2>/dev/null || true
  fi
  psql "$admin_db" -qc "DROP DATABASE IF EXISTS $db WITH (FORCE)" || true
  rm -rf "$work"
}
trap cleanup EXIT

echo "$ZT_ADMIN_PASSWORD" | "$root/target/debug/zt-controller" create-user --username admin --role owner
"$root/target/debug/zt-controller" serve --state-dir "$work/ctl" \
  --device-listen 127.0.0.1:8443 --admin-listen 127.0.0.1:9443 --edge-listen 127.0.0.1:3478 \
  --console-dir "$root/console/dist" --name localhost >"$work/ctl.log" 2>&1 &
ctl=$!
for _ in $(seq 50); do
  grep -q "controller listening" "$work/ctl.log" && break
  sleep 0.2
done
PIN=$(sed 's/\x1b\[[0-9;]*m//g' "$work/ctl.log" | grep -o 'pin=[^ ]*' | head -1 | cut -d= -f2-)
export PIN
if ! node "$here/walkthrough.cjs"; then
  echo "--- controller log ---"
  sed 's/\x1b\[[0-9;]*m//g' "$work/ctl.log" | tail -50
  exit 1
fi
