#!/usr/bin/env bash
# Turns this standby into the primary: promotes the PostgreSQL replica and
# starts the controller. Run by keepalived when the service address moves
# here, or by hand. Safe to run on a primary (it does nothing then).
set -euo pipefail
log() { logger -t zentrust-promote "$*"; echo "$*"; }
if [[ $(sudo -u postgres psql -qtAc "SELECT pg_is_in_recovery()") == "t" ]]; then
  log "promoting the PostgreSQL replica"
  sudo -u postgres psql -qtAc "SELECT pg_promote(wait => true, wait_seconds => 60)" | grep -q t
fi
systemctl start zentrust-controller
log "controller started on $(hostname)"
