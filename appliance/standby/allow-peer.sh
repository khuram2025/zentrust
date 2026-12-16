#!/usr/bin/env bash
# Lets the other appliance of a warm standby pair through this appliance's
# host firewall: VRRP (keepalived) and PostgreSQL streaming replication
# (5432). Run on both appliances, each naming the other; prepare-primary.sh
# and setup-replica.sh call it. The rules live in
# /etc/zentrust/nftables.d/standby.nft, which /etc/nftables.conf includes.
#
#   sudo allow-peer.sh --peer 10.0.0.12
set -euo pipefail
peer=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --peer) peer=$2; shift 2 ;;
    *) sed -n '2,9p' "$0"; exit 2 ;;
  esac
done
[[ $peer =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "--peer must be the other appliance's IPv4 address" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
dir=/etc/zentrust/nftables.d
include='include "/etc/zentrust/nftables.d/*.nft"'
install -d -m 0755 "$dir"
backup=$(mktemp)
cp -p /etc/nftables.conf "$backup"
had_rules=0
[[ -f $dir/standby.nft ]] && { cp -p "$dir/standby.nft" "$backup.rules"; had_rules=1; }
restore() {
  cp -p "$backup" /etc/nftables.conf
  if [[ $had_rules == 1 ]]; then cp -p "$backup.rules" "$dir/standby.nft"; else rm -f "$dir/standby.nft"; fi
  echo "the firewall rejected the change; it is unchanged" >&2
  exit 1
}
# appliances installed before the include existed get it added once
grep -qxF "$include" /etc/nftables.conf || printf '\n# local additions (warm standby)\n%s\n' "$include" >>/etc/nftables.conf
cat >"$dir/standby.nft" <<NFT
# Written by allow-peer.sh: the other appliance of the warm standby pair.
table inet zentrust_host {
  chain input {
    ip saddr $peer ip protocol 112 accept comment "VRRP (keepalived)"
    ip saddr $peer tcp dport 5432 accept comment "PostgreSQL replication"
  }
}
NFT
chmod 0644 "$dir/standby.nft"
nft -c -f /etc/nftables.conf || restore
nft -f /etc/nftables.conf || restore
rm -f "$backup" "$backup.rules"
echo "firewall: VRRP and PostgreSQL replication allowed from $peer"
