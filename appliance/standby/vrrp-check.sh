#!/usr/bin/env bash
# keepalived's health check (vrrp_script) for either appliance of the pair.
# Healthy when the controller runs (a primary), or when the controller is
# stopped on purpose because this is a replica that promote.sh can take over
# with (a standby). A primary whose controller has stopped is unhealthy, so
# keepalived gives the service address to the standby.
if systemctl is-active --quiet zentrust-controller; then
  exit 0
fi
cd / || exit 1
[[ $(runuser -u postgres -- psql -qtAX -c "SELECT pg_is_in_recovery()" 2>/dev/null) == t ]]
