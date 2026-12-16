#!/usr/bin/env bash
# Binds the controller's UDP relay and STUN listener (3478) to the pair's
# service address, the one keepalived moves between the appliances. Bound
# to 0.0.0.0, the replies would leave from the appliance's own address, and
# the NATs in front of devices drop replies from an address they did not
# send to. The address is not on this appliance while the other one holds
# it, so the kernel is told to allow binding it anyway
# (net.ipv4.ip_nonlocal_bind). TCP (8443, 9443) needs no change: its
# replies always come from the address that was connected to.
# prepare-primary.sh and setup-replica.sh call it.
#
#   sudo bind-service-address.sh --address 10.0.0.10
set -euo pipefail
addr=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --address) addr=$2; shift 2 ;;
    *) sed -n '2,13p' "$0"; exit 2 ;;
  esac
done
[[ $addr =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "--address must be the pair's IPv4 service address" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
printf '# Written by bind-service-address.sh: the warm standby service address\nnet.ipv4.ip_nonlocal_bind = 1\n' \
  >/etc/sysctl.d/91-zentrust-standby.conf
sysctl -q -p /etc/sysctl.d/91-zentrust-standby.conf
env=/etc/zentrust/controller.env
grep -q -- '--edge-listen [^ ]*:3478' "$env" || { echo "$env has no --edge-listen for 3478; set it to $addr:3478 by hand" >&2; exit 1; }
sed -i "s#--edge-listen [^ ]*:3478#--edge-listen $addr:3478#" "$env"
systemctl try-restart zentrust-controller
echo "relay and STUN bound to $addr:3478"
