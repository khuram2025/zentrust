#!/usr/bin/env bash
# ZenTrust NAT gate test: two enrolled nodes behind separate NAT routers,
# coordinated by a real controller (PostgreSQL, TLS, signed maps).
#
# Builds a small internet out of Linux network namespaces:
#
#   hosta (10.0.1.2) -- nata [NAT] 203.0.113.11 --+
#                                                 +-- inet bridge -- controller + edge 203.0.113.10
#   hostb (10.0.2.2) -- natb [NAT] 203.0.113.12 --+
#
# The NAT routers masquerade like home routers and drop unsolicited inbound
# packets. Scenarios:
#   cone       port-preserving NAT on both sides  -> expect a direct path
#   symmetric  random port per destination (both) -> expect relay, traffic flows
#   failover   start direct, block the direct path -> relay; unblock -> direct
#   roam       start direct, then NAT A's public IP changes (dynamic IP)
#              -> the mesh finds A at its new address and goes direct again
#   udpblock   NAT A's network drops all UDP (a strict firewall): A relays
#              over TLS to the controller's device port, B over UDP, and
#              they talk; when UDP comes back, A returns to the UDP relay
#   exit       B is an exit gateway, A sends its internet traffic through it:
#              A reaches an internet host its own router has no route to,
#              while the tunnel and the controller connection stay outside
#   portmap    random port per destination on both sides, but router A
#              offers port mapping (miniupnpd): with each of PCP, NAT-PMP
#              and UPnP, A maps a public port and the path goes direct
#              where the symmetric scenario has to relay
#   lanmove    host A moves to another address on its LAN (a new DHCP
#              lease): A notices within seconds, republishes its addresses
#              and re-runs STUN, and traffic keeps flowing
#   policylock the appliance requires LAN lockdown and the kill switch of A
#              (settings selectors), A started without flags: A applies
#              both from its map; when the settings drop them, A lifts both
#   lockdown   A runs with --lan-lockdown --kill-switch: its LAN router is
#              refused while the mesh and public addresses work; after A
#              crashes, mesh addresses stay off the default route and the
#              LAN stays closed; a clean stop opens the LAN but keeps the
#              kill switch; `lockdown restore` (boot) and `lockdown off` work
#
# Needs root, iproute2, nftables, ping and a local PostgreSQL (portmap also
# needs miniupnpd with the nftables backend). Usage:
#   sudo lab/nat-lab.sh [cone|symmetric|failover|roam|udpblock|exit|portmap|lanmove|lockdown|policylock|all]
set -euo pipefail

SCENARIO=${1:-all}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${ZT_BIN_DIR:-$ROOT/target/debug}
OUT=${ZT_LAB_OUT:-$ROOT/lab/out}
NS=(zt-inet zt-edge zt-nata zt-natb zt-hosta zt-hostb)
PIDS=()

log() { printf '[nat-lab] %s\n' "$*"; }
die() { log "FAIL: $*"; exit 1; }

cleanup() {
  local n p
  # `ip netns exec` may fork, so $! is not always the service itself. Kill
  # everything still running inside the lab namespaces, then remove them.
  for n in "${NS[@]}"; do
    for p in $(ip netns pids "$n" 2>/dev/null); do kill "$p" 2>/dev/null || true; done
  done
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  for n in "${NS[@]}"; do ip netns del "$n" 2>/dev/null || true; done
  PIDS=()
}
trap '[ -n "${ZT_LAB_KEEP:-}" ] || cleanup' EXIT

in_ns() { local n=$1; shift; ip netns exec "$n" "$@"; }

topology() {
  local mode_a=$1 mode_b=$2
  cleanup
  for n in "${NS[@]}"; do ip netns add "$n"; in_ns "$n" ip link set lo up; done
  in_ns zt-inet ip link add br0 type bridge
  in_ns zt-inet ip link set br0 up

  # edge on the "internet"
  ip link add eth0 netns zt-edge type veth peer name edge netns zt-inet
  in_ns zt-edge ip addr add 203.0.113.10/24 dev eth0
  in_ns zt-edge ip link set eth0 up
  in_ns zt-inet ip link set edge master br0 up

  local side wan lan host mode
  for side in a b; do
    if [ "$side" = a ]; then wan=203.0.113.11; lan=10.0.1; mode=$mode_a
    else wan=203.0.113.12; lan=10.0.2; mode=$mode_b; fi
    ip link add wan netns "zt-nat$side" type veth peer name "nat$side" netns zt-inet
    in_ns zt-inet ip link set "nat$side" master br0 up
    in_ns "zt-nat$side" ip addr add "$wan/24" dev wan
    in_ns "zt-nat$side" ip link set wan up
    ip link add lan netns "zt-nat$side" type veth peer name eth0 netns "zt-host$side"
    in_ns "zt-nat$side" ip addr add "$lan.1/24" dev lan
    in_ns "zt-nat$side" ip link set lan up
    in_ns "zt-nat$side" sysctl -qw net.ipv4.ip_forward=1
    in_ns "zt-host$side" ip addr add "$lan.2/24" dev eth0
    in_ns "zt-host$side" ip link set eth0 up
    in_ns "zt-host$side" ip route add default via "$lan.1"

    local masq="masquerade"
    [ "$mode" = symmetric ] && masq="masquerade fully-random"
    in_ns "zt-nat$side" nft -f - <<EOF
table ip nat {
  chain postrouting { type nat hook postrouting priority srcnat; oifname "wan" $masq; }
}
table inet filter {
  chain input { type filter hook input priority filter; policy accept; iifname "wan" ct state new drop; }
  chain forward { type filter hook forward priority filter; policy accept; iifname "wan" ct state new drop; }
}
EOF
  done
}

# A fresh lab database for each scenario. The lab runs as root, so it uses
# a PostgreSQL role named root over the local socket (peer authentication).
fresh_db() {
  runuser -u postgres -- psql -qtAc "SELECT 1 FROM pg_roles WHERE rolname='root'" | grep -q 1 \
    || runuser -u postgres -- psql -qc "CREATE ROLE root LOGIN SUPERUSER"
  runuser -u postgres -- psql -qc "DROP DATABASE IF EXISTS zt_lab WITH (FORCE)" >/dev/null
  runuser -u postgres -- psql -qc "CREATE DATABASE zt_lab OWNER root" >/dev/null
}
DB_URL="postgres:///zt_lab?host=/var/run/postgresql&user=root"

# start_mesh <dir> [node flags for a] [node flags for b]
start_mesh() {
  local dir=$1 extra_a=${2:-} extra_b=${3:-${2:-}}
  mkdir -p "$dir"
  fresh_db
  local pin key
  pin=$("$BIN/zt-controller" pin --state-dir "$dir/ctl" --name 203.0.113.10)
  key=$("$BIN/zt-controller" --database-url "$DB_URL" create-setup-key --name lab --tag lab --reusable 2>/dev/null)
  "$BIN/zt-controller" --database-url "$DB_URL" add-rule --name lab --src tag:lab --dst tag:lab --ports any >/dev/null 2>&1
  [ -n "${LAB_RULE:-}" ] && "$BIN/zt-controller" --database-url "$DB_URL" add-rule $LAB_RULE >/dev/null 2>&1
  in_ns zt-edge "$BIN/zt-controller" --database-url "$DB_URL" serve --state-dir "$dir/ctl" \
    --device-listen 203.0.113.10:8443 --admin-listen 127.0.0.1:9443 \
    --edge-listen 203.0.113.10:3478 --name 203.0.113.10 --console-dir /nonexistent \
    >"$dir/controller.log" 2>&1 &
  PIDS+=($!)
  sleep 1
  local side
  for side in a b; do
    rm -rf "$dir/$side"
    in_ns "zt-host$side" "$BIN/zt-node" --state-dir "$dir/$side" enrol \
      --controller https://203.0.113.10:8443 --pin "$pin" --setup-key "$key" --name "$side" \
      >"$dir/$side-enrol.log" 2>&1 || die "enrolment of $side failed (see $dir/$side-enrol.log)"
    local extra=$extra_a
    [ "$side" = b ] && extra=$extra_b
    [ -n "${LAB_AFTER_ENROL:-}" ] && "$LAB_AFTER_ENROL" "$side"
    # shellcheck disable=SC2086
    in_ns "zt-host$side" "$BIN/zt-node" --state-dir "$dir/$side" up \
      --status-file "$dir/$side.json" $extra \
      >"$dir/$side.log" 2>&1 &
    PIDS+=($!)
  done
}

# path_of <status.json> <peer-name>  -> prints the peer's path or "none"
path_of() {
  python3 -I - "$1" "$2" <<'EOF' 2>/dev/null || echo none
import json, sys
try:
    st = json.load(open(sys.argv[1]))
except Exception:
    print("none"); sys.exit(0)
for p in st.get("peers", []):
    if p["name"] == sys.argv[2]:
        print(p["path"]); sys.exit(0)
print("none")
EOF
}

wait_path() {
  local dir=$1 want=$2 secs=${3:-25} pa pb
  for _ in $(seq $((secs * 2))); do
    pa=$(path_of "$dir/a.json" b); pb=$(path_of "$dir/b.json" a)
    if [[ $pa == $want* && $pb == $want* ]]; then
      log "paths: a->b [$pa], b->a [$pb]"
      return 0
    fi
    sleep 0.5
  done
  log "paths after ${secs}s: a->b [$pa], b->a [$pb]"
  return 1
}

overlay_ping() {
  in_ns zt-hosta ping -n -q -c 5 -i 0.2 -W 2 100.64.0.2 | tail -2
}

block_direct() {
  in_ns zt-nata nft -f - <<'EOF'
table inet block {
  chain blockfwd { type filter hook forward priority -10; ip daddr 203.0.113.12 drop; ip saddr 203.0.113.12 drop; }
}
EOF
}
unblock_direct() { in_ns zt-nata nft delete table inet block; }

run_cone() {
  local dir="$OUT/cone"; rm -rf "$dir"
  log "== cone: port-preserving NAT on both sides, expect direct"
  topology cone cone
  start_mesh "$dir"
  wait_path "$dir" direct || die "no direct path through cone NATs (logs in $dir)"
  overlay_ping || die "overlay ping failed on direct path"
  in_ns zt-hosta "$BIN/zt-node" --state-dir "$dir/a" --control-socket /nonexistent netcheck \
    >"$dir/netcheck.txt" 2>/dev/null || die "netcheck failed on a: $(cat "$dir/netcheck.txt")"
  grep -q "^controller  *ok .*pinned key" "$dir/netcheck.txt" \
    && grep -q "^edge (UDP)  *ok .*keeps the local port" "$dir/netcheck.txt" \
    || die "netcheck on a: $(cat "$dir/netcheck.txt")"
  log "PASS cone"
}

run_symmetric() {
  local dir="$OUT/symmetric"; rm -rf "$dir"
  log "== symmetric: random port per destination on both sides, expect relay"
  topology symmetric symmetric
  start_mesh "$dir"
  sleep 8   # give hole punching a fair chance to (wrongly) succeed
  wait_path "$dir" relay 5 || die "expected relay through symmetric NATs (logs in $dir)"
  overlay_ping || die "overlay ping failed on relay path"
  log "PASS symmetric"
}

# mapping_of <status.json>  -> the node's router port mapping or "none"
mapping_of() {
  python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("port_mapping") or "none")' "$1" 2>/dev/null || echo none
}

# Router A as a home router with miniupnpd: the same NAT and inbound
# filtering, plus the chains miniupnpd fills in for each mapping.
router_a_with_portmap() {
  local dir=$1
  # miniupnpd refuses to map on a reserved WAN address (documentation
  # ranges such as 203.0.113.0/24 included), so router A's WAN moves to
  # 11.0.0.11 here, on the same isolated link
  in_ns zt-nata ip addr flush dev wan
  in_ns zt-nata ip addr add 11.0.0.11/24 dev wan
  in_ns zt-nata ip route add 203.0.113.0/24 dev wan
  in_ns zt-edge ip route add 11.0.0.0/24 dev eth0
  in_ns zt-natb ip route add 11.0.0.0/24 dev wan
  in_ns zt-nata nft flush ruleset
  in_ns zt-nata nft -f - <<'EOF'
table inet filter {
  chain input { type filter hook input priority filter; policy accept; iifname "wan" ct state new drop; }
  chain forward { type filter hook forward priority filter; policy accept; jump miniupnpd; iifname "wan" ct state new drop; }
  chain miniupnpd { }
  chain prerouting { type nat hook prerouting priority dstnat; policy accept; jump prerouting_miniupnpd; }
  chain postrouting { type nat hook postrouting priority srcnat; policy accept; jump postrouting_miniupnpd; oifname "wan" masquerade fully-random; }
  chain prerouting_miniupnpd { }
  chain postrouting_miniupnpd { }
}
EOF
  cat >"$dir/miniupnpd.conf" <<'EOF'
ext_ifname=wan
listening_ip=lan
http_port=0
enable_natpmp=yes
enable_upnp=yes
secure_mode=yes
system_uptime=yes
uuid=6c1b4d43-6f1e-4a39-9a2e-7a1a3c5e0001
upnp_table_name=filter
upnp_nat_table_name=filter
upnp_forward_chain=miniupnpd
upnp_nat_chain=prerouting_miniupnpd
upnp_nat_postrouting_chain=postrouting_miniupnpd
allow 1024-65535 10.0.1.0/24 1024-65535
deny 0-65535 0.0.0.0/0 0-65535
EOF
  in_ns zt-nata ip route add 239.0.0.0/8 dev lan 2>/dev/null || true
  in_ns zt-nata miniupnpd -d -f "$dir/miniupnpd.conf" -P "$dir/miniupnpd.pid" >"$dir/miniupnpd.log" 2>&1 &
  PIDS+=($!)
  sleep 1
}

run_portmap() {
  local proto dir m
  for proto in pcp nat-pmp upnp; do
    dir="$OUT/portmap-$proto"; rm -rf "$dir"; mkdir -p "$dir"
    log "== portmap ($proto): random-port NATs, router A maps a port, expect direct"
    topology symmetric symmetric
    router_a_with_portmap "$dir"
    # multicast for SSDP leaves host A through its default route
    in_ns zt-hosta ip route add 239.0.0.0/8 dev eth0 2>/dev/null || true
    start_mesh "$dir" "--port-mapping $proto" "--port-mapping off"
    m=none
    for _ in $(seq 40); do
      m=$(mapping_of "$dir/a.json")
      [ "$m" != none ] && break
      sleep 0.5
    done
    [[ $m == "$proto 11.0.0.11:"* ]] || die "no $proto mapping on router A: $m (logs in $dir)"
    if [ "$proto" = pcp ]; then
      in_ns zt-hosta "$BIN/zt-node" --state-dir "$dir/a" --control-socket /nonexistent netcheck \
        >"$dir/netcheck.txt" 2>/dev/null || true
      grep -q "NAT-PMP: router 10.0.1.1" "$dir/netcheck.txt" && grep -q "PCP: router 10.0.1.1" "$dir/netcheck.txt" \
        && grep -q "UPnP: router 10.0.1.1" "$dir/netcheck.txt" \
        || die "netcheck did not see router A's port mapping: $(cat "$dir/netcheck.txt")"
      grep -q "^edge (UDP)  *warn .*changed local port" "$dir/netcheck.txt" \
        || die "netcheck did not see the port-changing NAT: $(cat "$dir/netcheck.txt")"
    fi
    log "router A maps $m"
    wait_path "$dir" direct 40 || die "no direct path with a $proto mapping (logs in $dir)"
    overlay_ping || die "overlay ping failed on the mapped direct path"
    log "PASS portmap ($proto)"
  done
}

run_failover() {
  local dir="$OUT/failover"; rm -rf "$dir"
  log "== failover: direct, then block the direct path, then unblock"
  topology cone cone
  start_mesh "$dir"
  wait_path "$dir" direct || die "no initial direct path (logs in $dir)"
  overlay_ping || die "overlay ping failed before failover"
  log "blocking direct path between the NATs"
  block_direct
  local t0=$SECONDS
  wait_path "$dir" relay 15 || die "did not fall back to relay (logs in $dir)"
  log "fell back to relay in about $((SECONDS - t0))s"
  overlay_ping || die "overlay ping failed after fallback to relay"
  log "unblocking direct path"
  unblock_direct
  t0=$SECONDS
  wait_path "$dir" direct 40 || die "did not return to direct (logs in $dir)"
  log "back to direct in about $((SECONDS - t0))s"
  overlay_ping || die "overlay ping failed after returning to direct"
  log "PASS failover"
}

run_roam() {
  local dir="$OUT/roam"; rm -rf "$dir"
  log "== roam: NAT A's public address changes mid-session"
  topology cone cone
  start_mesh "$dir"
  wait_path "$dir" direct || die "no initial direct path (logs in $dir)"
  overlay_ping || die "overlay ping failed before the address change"
  # Like an ISP reconnect: the WAN link drops and comes back with a new
  # address. The router forgets its NAT mappings when the link goes down.
  log "NAT A reconnects with a new public address 203.0.113.11 -> 203.0.113.21"
  in_ns zt-nata ip link set wan down
  in_ns zt-nata ip addr flush dev wan
  in_ns zt-nata ip addr add 203.0.113.21/24 dev wan
  in_ns zt-nata ip link set wan up
  local pa="" t0=$SECONDS
  for _ in $(seq 80); do
    pa=$(path_of "$dir/b.json" a)
    [[ $pa == "direct 203.0.113.21:"* ]] && break
    sleep 0.5
  done
  [[ $pa == "direct 203.0.113.21:"* ]] || die "b did not find a at its new address, path [$pa] (logs in $dir)"
  log "b->a now [$pa], found in about $((SECONDS - t0))s"
  overlay_ping || die "overlay ping failed after the address change"
  log "PASS roam"
}

# relay_transport_of <status.json> -> "udp", "tcp" or "none"
relay_transport_of() {
  python3 -I - "$1" <<'EOF' 2>/dev/null || echo none
import json, sys
try:
    print(json.load(open(sys.argv[1])).get("relay_transport") or "none")
except Exception:
    print("none")
EOF
}

run_udpblock() {
  local dir="$OUT/udpblock"; rm -rf "$dir"
  log "== udpblock: A's network drops all UDP; A must relay over TLS (TCP)"
  topology cone cone
  in_ns zt-nata nft -f - <<'EOF'
table inet udpblock {
  chain blocked { type filter hook forward priority -10; meta l4proto udp drop; }
}
EOF
  start_mesh "$dir"
  local t0=$SECONDS ta=""
  for _ in $(seq 120); do
    ta=$(relay_transport_of "$dir/a.json")
    [ "$ta" = tcp ] && break
    sleep 0.5
  done
  [ "$ta" = tcp ] || die "a did not switch to the relay over TLS, transport [$ta] (logs in $dir)"
  log "a relays over TLS after about $((SECONDS - t0))s; b uses [$(relay_transport_of "$dir/b.json")]"
  wait_path "$dir" relay 20 || die "no relay path with UDP blocked (logs in $dir)"
  overlay_ping || die "overlay ping failed over the relay with UDP blocked"
  # The relay connection dies without a FIN or RST (the network drops it):
  # a must notice from the silence, not wait for TCP to give up.
  log "TCP to the controller silently dropped as well"
  in_ns zt-nata nft -f - <<'EOF'
table inet tcpblock {
  chain blocked {
    type filter hook forward priority -10;
    ip daddr 203.0.113.10 meta l4proto tcp drop
    ip saddr 203.0.113.10 meta l4proto tcp drop
  }
}
EOF
  t0=$SECONDS
  for _ in $(seq 180); do
    ta=$(relay_transport_of "$dir/a.json")
    [ "$ta" != tcp ] && break
    sleep 0.5
  done
  [ "$ta" != tcp ] || die "a still uses a relay connection that has been dead for 90s (logs in $dir)"
  log "a dropped the dead relay connection after about $((SECONDS - t0))s"
  in_ns zt-nata nft delete table inet tcpblock
  t0=$SECONDS
  for _ in $(seq 180); do
    ta=$(relay_transport_of "$dir/a.json")
    [ "$ta" = tcp ] && break
    sleep 0.5
  done
  [ "$ta" = tcp ] || die "a did not reconnect the relay over TLS within 90s of TCP returning (logs in $dir)"
  log "a relays over TLS again after about $((SECONDS - t0))s"
  wait_path "$dir" relay 30 || die "no relay path after the reconnect (logs in $dir)"
  overlay_ping || die "overlay ping failed after the relay reconnected"
  log "UDP allowed again"
  in_ns zt-nata nft delete table inet udpblock
  t0=$SECONDS
  for _ in $(seq 120); do
    ta=$(relay_transport_of "$dir/a.json")
    [ "$ta" = udp ] && break
    sleep 0.5
  done
  [ "$ta" = udp ] || die "a did not return to UDP, transport [$ta] (logs in $dir)"
  log "a back on UDP after about $((SECONDS - t0))s"
  wait_path "$dir" direct 40 || die "no direct path once UDP came back (logs in $dir)"
  overlay_ping || die "overlay ping failed after UDP came back"
  log "PASS udpblock"
}

approve_exit() {
  [ "$1" = b ] || return 0
  runuser -u postgres -- psql -q -d zt_lab \
    -c "UPDATE devices SET approved_routes = '{0.0.0.0/0}' WHERE name = 'b'" >/dev/null
}

run_exit() {
  local dir="$OUT/exit"; rm -rf "$dir"
  log "== exit: B is an exit gateway, A sends internet traffic through it"
  topology cone cone
  # an "internet" host that only B's side can route to
  in_ns zt-edge ip addr add 9.9.9.9/32 dev lo
  in_ns zt-natb ip route add 9.9.9.9/32 via 203.0.113.10
  in_ns zt-hosta ping -n -q -c 1 -W 1 9.9.9.9 >/dev/null 2>&1 \
    && die "A reaches 9.9.9.9 without the exit; the test would prove nothing"
  LAB_RULE="--name internet --src tag:lab --dst net:0.0.0.0/0 --ports any" \
    LAB_AFTER_ENROL=approve_exit \
    start_mesh "$dir" "--exit-node b --kill-switch" "--advertise-route 0.0.0.0/0"
  wait_path "$dir" direct || die "no direct path (logs in $dir)"
  local via=""
  for _ in $(seq 40); do
    via=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("exit_via") or "")' \
      "$dir/a.json" 2>/dev/null || true)
    [ "$via" = b ] && break
    sleep 0.5
  done
  [ "$via" = b ] || die "a does not use b as its exit (logs in $dir)"
  in_ns zt-hosta ip rule show | grep -q "lookup 5274" || die "exit routing rules missing on a"
  in_ns zt-hosta ping -n -q -c 5 -i 0.2 -W 2 9.9.9.9 | tail -2 \
    || die "internet host not reachable through the exit (logs in $dir)"
  # the tunnel itself and the controller connection still use the LAN
  wait_path "$dir" direct 5 || die "direct path lost once exit routing was on"
  overlay_ping || die "overlay ping failed with exit routing on"
  # private networks behind the exit stay closed
  in_ns zt-hosta ping -n -q -c 1 -W 1 10.0.2.1 >/dev/null 2>&1 \
    && die "a reached B's LAN router through the exit"
  # A started with --kill-switch: when its client dies, internet traffic
  # stops instead of falling back to A's own router
  kill_node a
  in_ns zt-hosta ip route get 9.9.9.9 >/dev/null 2>&1 \
    && die "after a crash, internet traffic on a has a route outside the tunnel"
  in_ns zt-hosta ip route get 203.0.113.10 mark 0x5a54 | grep -q "via 10.0.1.1" \
    || die "the client's own traffic lost its route with the kill switch on"
  in_ns zt-hosta "$BIN/zt-node" --state-dir "$dir/a" lockdown off >/dev/null
  in_ns zt-hosta ip rule show | grep -q "lookup 5274" && die "exit routing rules left after lockdown off"
  log "PASS exit"
}

run_lanmove() {
  local dir="$OUT/lanmove"; rm -rf "$dir"
  log "== lanmove: host A changes its LAN address mid-session"
  topology cone cone
  start_mesh "$dir"
  wait_path "$dir" direct || die "no initial direct path (logs in $dir)"
  overlay_ping || die "overlay ping failed before the move"
  local before; before=$(path_of "$dir/b.json" a)
  log "A moves 10.0.1.2 -> 10.0.1.3"
  in_ns zt-hosta ip addr del 10.0.1.2/24 dev eth0
  in_ns zt-hosta ip addr add 10.0.1.3/24 dev eth0
  in_ns zt-hosta ip route replace default via 10.0.1.1
  local t0=$SECONDS pa=""
  for _ in $(seq 60); do
    grep -q "local addresses changed" "$dir/a.log" && break
    sleep 0.5
  done
  grep -q "local addresses changed" "$dir/a.log" || die "a did not notice its new LAN address (logs in $dir)"
  log "a noticed the move in about $((SECONDS - t0))s"
  # The router still holds A's old mapping toward B (B's traffic keeps it
  # alive), so A's new flows get another public port: the pair may relay
  # until that mapping times out. Traffic must keep flowing throughout.
  local ok=""
  for _ in 1 2 3 4 5; do overlay_ping && { ok=1; break; }; sleep 2; done
  [ -n "$ok" ] || die "overlay ping failed after the move (logs in $dir)"
  pa=$(path_of "$dir/b.json" a)
  log "b->a [$before] -> [$pa], traffic flowing $((SECONDS - t0))s after the move"
  log "PASS lanmove"
}

# kill_node <a|b> [signal]: stops every process in that host's namespace
kill_node() {
  local p
  for p in $(ip netns pids "zt-host$1"); do kill "-${2:-KILL}" "$p" 2>/dev/null || true; done
  for _ in $(seq 20); do [ -z "$(ip netns pids "zt-host$1")" ] && return 0; sleep 0.25; done
  die "the node on $1 did not stop"
}

lan_refused() { ! in_ns zt-hosta ping -n -q -c 1 -W 1 10.0.1.1 >/dev/null 2>&1; }
mesh_unrouted() { ! in_ns zt-hosta ip route get 100.64.0.2 >/dev/null 2>&1; }

run_lockdown() {
  local dir="$OUT/lockdown"; rm -rf "$dir"
  log "== lockdown: A runs with --lan-lockdown --kill-switch"
  topology cone cone
  lan_refused && die "A cannot reach its LAN router even before the lockdown"
  in_ns zt-hosta ip route get 100.64.0.2 | grep -q "via 10.0.1.1" \
    || die "mesh addresses do not follow A's default route before the test"
  start_mesh "$dir" "--lan-lockdown --kill-switch" "--port-mapping auto"
  wait_path "$dir" direct || die "no direct path with the lockdown on (logs in $dir)"
  overlay_ping || die "overlay ping failed with the lockdown on"
  lan_refused || die "A reached its LAN router with the LAN lockdown on"
  in_ns zt-hosta ping -n -q -c 1 -W 2 203.0.113.10 >/dev/null \
    || die "a public address is unreachable with the LAN lockdown on"
  python3 -I -c 'import json,sys; l=json.load(open(sys.argv[1])).get("lockdown"); sys.exit(l != ["lan", "kill-switch"])' \
    "$dir/a.json" || die "a's status does not show the protections"

  log "A's client crashes"
  kill_node a
  mesh_unrouted || die "after a crash, mesh addresses have a route outside the tunnel"
  lan_refused || die "after a crash, the LAN lockdown was gone"

  log "A restarts, then stops cleanly"
  rm -f "$dir/a.json"
  in_ns zt-hosta "$BIN/zt-node" --state-dir "$dir/a" up --status-file "$dir/a.json" \
    --lan-lockdown --kill-switch >"$dir/a-restart.log" 2>&1 &
  PIDS+=($!)
  sleep 1
  wait_path "$dir" direct 30 || die "no direct path after restarting under the kill switch (logs in $dir)"
  # B may still hold the session of A's previous run until the new
  # handshake completes, so allow a few seconds
  local ok=""
  for _ in 1 2 3 4; do overlay_ping && { ok=1; break; }; sleep 2; done
  [ -n "$ok" ] || die "overlay ping failed after restarting under the kill switch"
  kill_node a TERM
  lan_refused && die "the LAN lockdown stayed after a clean stop"
  mesh_unrouted || die "the kill switch went away on a clean stop"

  log "boot: the kill switch comes back before the client starts"
  in_ns zt-hosta ip route flush type unreachable
  mesh_unrouted && die "the test could not remove the kill switch routes"
  in_ns zt-hosta "$BIN/zt-node" --state-dir "$dir/a" lockdown restore | grep -q restored \
    || die "lockdown restore did not restore the kill switch"
  mesh_unrouted || die "the restored kill switch does not hold"
  in_ns zt-hosta "$BIN/zt-node" --state-dir "$dir/a" lockdown off >/dev/null
  mesh_unrouted && die "mesh addresses still unrouted after lockdown off"
  [ -e "$dir/a/kill-switch.json" ] && die "lockdown off left the saved kill switch"
  log "PASS lockdown"
}

# set_lockdown_settings <lan selectors JSON> <kill switch selectors JSON>
set_lockdown_settings() {
  runuser -u postgres -- psql -q -d zt_lab -c \
    "INSERT INTO settings (key, value) VALUES ('general', jsonb_build_object('lockdown_lan', '$1'::jsonb, 'lockdown_kill_switch', '$2'::jsonb))
     ON CONFLICT (key) DO UPDATE SET value = settings.value || EXCLUDED.value" >/dev/null
}

require_lockdown_of_a() {
  [ "$1" = a ] || return 0
  local id
  id=$(runuser -u postgres -- psql -qtA -d zt_lab -c "SELECT id FROM devices WHERE name = 'a'")
  set_lockdown_settings "[\"device:$id\"]" "[\"device:$id\"]"
}

lockdown_of() {
  python3 -I -c 'import json,sys; print(",".join(json.load(open(sys.argv[1])).get("lockdown") or []) or "none")' "$1" 2>/dev/null || echo none
}

run_policylock() {
  local dir="$OUT/policylock"; rm -rf "$dir"
  log "== policylock: the appliance requires LAN lockdown and the kill switch of A"
  topology cone cone
  LAB_AFTER_ENROL=require_lockdown_of_a start_mesh "$dir" "--port-mapping auto"
  wait_path "$dir" direct || die "no direct path (logs in $dir)"
  local l=none
  for _ in $(seq 30); do l=$(lockdown_of "$dir/a.json"); [ "$l" = lan,kill-switch ] && break; sleep 0.5; done
  [ "$l" = lan,kill-switch ] || die "a does not apply the lockdown its map requires: [$l] (logs in $dir)"
  [ "$(lockdown_of "$dir/b.json")" = none ] || die "b applies a lockdown nobody required"
  lan_refused || die "a reached its LAN router although the appliance requires LAN lockdown"
  [ -f "$dir/a/kill-switch.json" ] || die "a did not save the required kill switch"
  overlay_ping || die "overlay ping failed under the required lockdown"
  log "the appliance lifts the requirement (maps are rebuilt within a minute)"
  set_lockdown_settings '[]' '[]'
  for _ in $(seq 150); do l=$(lockdown_of "$dir/a.json"); [ "$l" = none ] && break; sleep 0.5; done
  [ "$l" = none ] || die "a kept the lockdown after the appliance lifted it: [$l] (logs in $dir)"
  sleep 1
  lan_refused && die "a still refuses its LAN after the requirement was lifted"
  [ -f "$dir/a/kill-switch.json" ] && die "a kept the kill switch after the requirement was lifted"
  overlay_ping || die "overlay ping failed after the lockdown was lifted"
  log "PASS policylock"
}

[ "$(id -u)" = 0 ] || die "run as root (network namespaces)"
[ -x "$BIN/zt-node" ] && [ -x "$BIN/zt-controller" ] || die "build first: cargo build (looked in $BIN)"
command -v psql >/dev/null || die "needs PostgreSQL running locally (apt install postgresql)"
mkdir -p "$OUT"
case $SCENARIO in
  cone) run_cone ;;
  symmetric) run_symmetric ;;
  failover) run_failover ;;
  roam) run_roam ;;
  udpblock) run_udpblock ;;
  exit) run_exit ;;
  portmap) run_portmap ;;
  lanmove) run_lanmove ;;
  lockdown) run_lockdown ;;
  policylock) run_policylock ;;
  all) run_cone; run_symmetric; run_failover; run_roam; run_udpblock; run_exit; run_portmap; run_lanmove; run_lockdown; run_policylock ;;
  *) die "unknown scenario $SCENARIO" ;;
esac
log "all requested scenarios passed"
