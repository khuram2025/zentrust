#!/usr/bin/env bash
# Turns this standby into the primary: promotes the PostgreSQL replica and
# starts the controller (enabled, so it also starts after a reboot). Run by
# keepalived when the service address moves here, or by hand. Safe to run
# on a primary (it only makes sure the controller runs).
set -euo pipefail
cd /
log() { logger -t zentrust-promote "$*"; echo "$*"; }
if [[ $(runuser -u postgres -- psql -qtAX -c "SELECT pg_is_in_recovery()") == "t" ]]; then
  log "promoting the PostgreSQL replica"
  runuser -u postgres -- psql -qtAX -c "SELECT pg_promote(wait => true, wait_seconds => 60)" | grep -qx t
fi
systemctl enable --now zentrust-controller
log "controller started on $(hostname)"
