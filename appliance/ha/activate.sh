#!/bin/bash
# Run through a trusted external fence coordinator only, after the former
# writer is powered off. Never invoke this from a peer reachability timer.
set -euo pipefail
[[ $EUID == 0 && ${1:-} == --peer-fenced ]]
cd /
exec 9>/run/zt-ha.lock
flock -n 9
psql_local() { runuser -u postgres -- psql -XAt -v ON_ERROR_STOP=1 -d postgres -c "$1"; }
[[ $(findmnt -no SOURCE /) == /dev/mapper/ztroot ]]
[[ -f /etc/zentrust/ha-address && -s /etc/zentrust/active.network ]]
read -r iface addr < /etc/zentrust/ha-address
[[ $iface =~ ^[[:alnum:]]+$ && $addr =~ ^[0-9.]+/[0-9]+$ ]]
grep -Fxq "Address=$addr" /etc/zentrust/active.network
ip link set dev "$iface" up
if ! ip -4 -o addr show dev "$iface" | grep -Fq " $addr "; then
  arping -D -q -c 2 -w 3 -I "$iface" "${addr%/*}" || { echo "Address in use or conflict check unavailable" >&2; exit 1; }
fi
if [[ $(psql_local 'SELECT pg_is_in_recovery()') == t ]]; then
  [[ $(psql_local 'SELECT NOT pg_is_wal_replay_paused() AND pg_last_wal_replay_lsn() >= pg_last_wal_receive_lsn()') == t ]]
  [[ $(psql_local 'SELECT pg_promote(true,60)') == t ]]
fi
[[ $(psql_local 'SELECT pg_is_in_recovery()') == f ]]
sysctl -q -w "net.ipv4.conf.$iface.arp_notify=1"
install -D -m644 /etc/zentrust/active.network /run/systemd/network/01-zt-active.network
networkctl reload
networkctl reconfigure "$iface"
for _ in {1..20}; do
  if ip -4 -o addr show dev "$iface" | grep -Fq " $addr "; then break; fi
  sleep 1
done
ip -4 -o addr show dev "$iface" | grep -Fq " $addr " || exit 1
arping -q -U -I "$iface" -c 2 "${addr%/*}" || true
touch /run/zt-ha-active
systemctl start zentrust-controller
for _ in {1..25}; do
  if curl -fsSk --max-time 2 https://127.0.0.1:9443/api/oidc/info >/dev/null; then
    logger -t zt-ha "Controller active after external fencing"
    exit 0
  fi
  sleep 1
done
echo "Controller failed health check. Keep the other node fenced." >&2
exit 1
