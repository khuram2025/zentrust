#!/usr/bin/env bash
# Client side of the acceptance lab: home-router NATs and Ubuntu 26.04
# client containers, attached to the bridge where the appliance's
# "internet" interface lives (203.0.113.0/24).
#
#   hosta (10.0.1.2) --+-- nata [NAT] 203.0.113.11 --+
#   hostc (10.0.1.3) --+                              +-- $LAB_BRIDGE -- appliance 203.0.113.10
#   hostb (10.0.2.2) ----- natb [NAT] 203.0.113.12 --+
#
# Usage: sudo LAB_BRIDGE=brlab lab/acceptance/topology.sh up <node.deb> | down
set -euo pipefail
BR=${LAB_BRIDGE:-brlab}
IMG=zt-lab-client
in_ns() { local n=$1; shift; ip netns exec "$n" "$@"; }
pid_of() { docker inspect -f '{{.State.Pid}}' "zt-$1"; }

down() {
  for c in a b c; do docker rm -f "zt-$c" >/dev/null 2>&1 || true; done
  for n in zt-nata zt-natb zt-natc; do ip netns del "$n" 2>/dev/null || true; done
  for v in nata natb natc; do ip link del "$v" 2>/dev/null || true; done
}

# A home router: masquerades its LAN and drops unsolicited inbound packets.
router() {
  local side=$1 wan=$2 lan=$3
  ip netns add "zt-nat$side"
  in_ns "zt-nat$side" ip link set lo up
  ip link add "nat$side" type veth peer name wan netns "zt-nat$side"
  ip link set "nat$side" master "$BR" up
  in_ns "zt-nat$side" ip addr add "$wan/24" dev wan
  in_ns "zt-nat$side" ip link set wan up
  in_ns "zt-nat$side" ip link add lanbr type bridge
  in_ns "zt-nat$side" ip addr add "$lan.1/24" dev lanbr
  in_ns "zt-nat$side" ip link set lanbr up
  in_ns "zt-nat$side" sysctl -qw net.ipv4.ip_forward=1
  in_ns "zt-nat$side" nft -f - <<NFT
table ip nat {
  chain postrouting { type nat hook postrouting priority srcnat; oifname "wan" masquerade; }
}
table inet filter {
  chain input { type filter hook input priority filter; policy accept; iifname "wan" ct state new drop; }
  chain forward { type filter hook forward priority filter; policy accept; iifname "wan" ct state new drop; }
}
NFT
}

# Plugs client container <name> into router <side>'s LAN as <address>.
plug() {
  local c=$1 side=$2 host=$3
  ip link add "v$c" type veth peer name eth0 netns "/proc/$(pid_of "$c")/ns/net"
  ip link set "v$c" netns "zt-nat$side"
  in_ns "zt-nat$side" ip link set "v$c" master lanbr up
  nsenter -t "$(pid_of "$c")" -n ip addr add "$host/24" dev eth0
  nsenter -t "$(pid_of "$c")" -n ip link set eth0 up
  nsenter -t "$(pid_of "$c")" -n ip link set lo up
  nsenter -t "$(pid_of "$c")" -n ip route add default via "${host%.*}.1"
}

# Moves client c from NAT A's LAN to a router of its own: three clients on
# three networks.
third_nat() {
  in_ns zt-nata ip link del vc
  router c 203.0.113.13 10.0.3
  plug c c 10.0.3.2
}

up() {
  local deb=$1
  down
  local ctx; ctx=$(mktemp -d)
  cp "$(dirname "$0")/client.Dockerfile" "$ctx/Dockerfile"
  cp "$deb" "$ctx/zentrust-node.deb"
  docker build -q --build-arg APT_MIRROR="${ZT_LAB_APT_MIRROR:-}" -t "$IMG" "$ctx" >/dev/null
  rm -rf "$ctx"
  router a 203.0.113.11 10.0.1
  router b 203.0.113.12 10.0.2
  local c side host
  for c in a b c; do
    case $c in a) side=a host=10.0.1.2 ;; c) side=a host=10.0.1.3 ;; b) side=b host=10.0.2.2 ;; esac
    # --init: a PID 1 that reaps, so an exited client does not stay a zombie
    docker run -d --init --name "zt-$c" --hostname "lab-$c" --network none \
      --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun "$IMG" >/dev/null
    plug "$c" "$side" "$host"
  done
  echo "lab clients up"
}

# Like an ISP reconnect: NAT A's WAN address changes and its mappings go.
roam() {
  local new=$1
  in_ns zt-nata ip link set wan down
  in_ns zt-nata ip addr flush dev wan
  in_ns zt-nata ip addr add "$new/24" dev wan
  in_ns zt-nata ip link set wan up
}

block_direct() {
  in_ns zt-nata nft -f - <<'NFT'
table inet block {
  chain blocked {
    type filter hook forward priority -10;
    ip daddr 203.0.113.12 drop
    ip saddr 203.0.113.12 drop
  }
}
NFT
}
unblock_direct() { in_ns zt-nata nft delete table inet block; }

# Restrictive networks behind NAT A (any combination):
#   udp    no UDP at all
#   https  only TCP 443 (with udp: a network that allows only HTTPS)
#   tcp    TCP to the appliance silently dropped (a dead connection, no RST)
restrict() {
  local rule
  case $1 in
    udp) rule='meta l4proto udp drop' ;;
    # (not "tcp sport != 443 tcp dport != 443 drop": nft merges the two
    # matches into one compare, which then drops port 443 as well)
    https) rule='tcp dport 443 accept
    tcp sport 443 accept
    meta l4proto tcp drop' ;;
    tcp) rule='ip daddr 203.0.113.10 meta l4proto tcp drop
    ip saddr 203.0.113.10 meta l4proto tcp drop' ;;
    *) echo "restrict udp|https|tcp" >&2; exit 2 ;;
  esac
  in_ns zt-nata nft -f - <<NFT
table inet restrict_$1 {
  chain blocked {
    type filter hook forward priority -10;
    $rule
  }
}
NFT
}
unrestrict() { in_ns zt-nata nft delete table inet "restrict_$1" 2>/dev/null || true; }

case ${1:-} in
  up) up "${2:?node .deb}" ;;
  down) down ;;
  roam) roam "${2:?new WAN address for NAT A}" ;;
  third-nat) third_nat ;;
  block-direct) block_direct ;;
  unblock-direct) unblock_direct ;;
  restrict) restrict "${2:?udp|https|tcp}" ;;
  unrestrict) unrestrict "${2:?udp|https|tcp}" ;;
  *) echo "usage: $0 up <node.deb> | down | roam <address> | third-nat | block-direct | unblock-direct | restrict|unrestrict udp|https|tcp" >&2; exit 2 ;;
esac
