#!/usr/bin/env bash
# The warm standby failover run of lab/acceptance (see standby_failover.py)
# on a disposable CI runner: two Ubuntu 26.04 appliance VMs with software
# TPMs, installed from the same controller package, and Ubuntu 26.04 client
# containers behind network-namespace NATs.
#
#   sudo lab/ci/standby-check.sh <pkg-dir> <out-dir> [<standby-scripts-dir>]
#
# <pkg-dir> holds the zentrust-controller and zentrust-node .debs (their
# SHA-256 sums go to <out-dir>/tested-files.txt). <standby-scripts-dir>, when
# given, replaces the package's appliance/standby scripts on both VMs.
# Destructive for the machine it runs on: never run it on one you want to
# keep.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
pkg=$(realpath "${1:?package dir}") out=$(realpath -m "${2:?out dir}") scripts=${3:-}
[[ -z $scripts ]] || scripts=$(realpath "$scripts")
root=$(cd "$(dirname "$0")/../.." && pwd)
lab=$root/lab/acceptance
work=$(mktemp -d)
secrets=$work/secrets
mkdir -p "$out" "$secrets" "$work/primary" "$work/standby"
chmod 0700 "$secrets"
one() { local f=("$pkg"/zentrust-"$1"_*_amd64.deb); [[ -f ${f[0]} ]] || { echo "no $1 package in $pkg" >&2; exit 1; }; echo "${f[0]}"; }
ctl=$(one controller)
node=$(one node)

echo "== the files under test"
{
  (cd "$pkg" && sha256sum -- zentrust-*.deb)
  if [[ -n $scripts ]]; then echo "standby scripts from this commit:"; (cd "$scripts" && sha256sum -- *); fi
} | tee "$out/tested-files.txt"

echo "== lab tools"
export DEBIAN_FRONTEND=noninteractive
# a third-party repository of the runner that fails (it happens) must not stop the lab
apt-get update -qq || echo "apt-get update reported errors; using the indexes it got"
apt-get install -y -qq qemu-system-x86 qemu-utils cloud-image-utils swtpm swtpm-tools nftables python3 >/dev/null
if [[ -e /dev/kvm ]]; then chmod 0666 /dev/kvm; echo "KVM available"; else echo "no KVM: TCG (slow)"; fi

echo "== Ubuntu 26.04 cloud image, checked against Ubuntu's SHA256SUMS"
img=ubuntu-26.04-server-cloudimg-amd64.img
url=https://cloud-images.ubuntu.com/releases/26.04/release
curl -fsSL -o "$work/primary/$img" "$url/$img"
curl -fsSL -o "$work/SHA256SUMS" "$url/SHA256SUMS"
(cd "$work/primary" && grep " \*\?$img\$" "$work/SHA256SUMS" | sed 's/ \*/  /' | sha256sum -c -)
ln "$work/primary/$img" "$work/standby/$img"
ssh-keygen -q -t ed25519 -N "" -f "$work/primary/labkey"
cp "$work/primary/labkey" "$work/primary/labkey.pub" "$work/standby/"

echo "== lab network"
ip link add brlab type bridge 2>/dev/null || true
ip link set brlab up
modprobe br_netfilter 2>/dev/null || true
sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0 2>/dev/null || true
LAB_BRIDGE=brlab "$lab/topology.sh" up "$node"

echo "== two appliance VMs from the same controller package"
head -c 18 /dev/urandom | base64 >"$secrets/admin.pw"
chmod 0600 "$secrets/admin.pw"
vm() {
  local which=$1 port=$2 ip=$3 n=$4
  ZT_VM_NAME=zt$which ZT_VM_SSH_PORT=$port ZT_VM_LAB_IP=$ip ZT_VM_MAC=52:54:00:5a:54:$n ZT_VM_TAP=zt${which}tap \
    ZT_VM_SERVICE_NAME=203.0.113.10 ZT_VM_CPUS=2 LAB_BRIDGE=brlab \
    "$lab/appliance-vm.sh" fresh "$work/$which" "$ctl" "$secrets/admin.pw" >"$out/install-$which.log" 2>&1
}
vm primary 2222 203.0.113.31 31 & p1=$!
vm standby 2223 203.0.113.32 32 & p2=$!
rc=0
wait $p1 || { rc=1; tail -40 "$out/install-primary.log"; }
wait $p2 || { rc=1; tail -40 "$out/install-standby.log"; }
[[ $rc == 0 ]] || exit 1
sshopts() { echo "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -i $work/primary/labkey -p $1"; }
# shellcheck disable=SC2046
ssh -f -N $(sshopts 2222) -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -L 19443:127.0.0.1:9443 lab@127.0.0.1
# shellcheck disable=SC2046
ssh -f -N $(sshopts 2223) -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -L 19444:127.0.0.1:9443 lab@127.0.0.1

echo "== warm standby failover"
rc=0
(
  cd "$lab"
  ZT_PRIMARY_SSH="ssh $(sshopts 2222) lab@127.0.0.1" ZT_STANDBY_SSH="ssh $(sshopts 2223) lab@127.0.0.1" \
  ZT_PRIMARY_PORT=2222 ZT_STANDBY_PORT=2223 ZT_APPLIANCE_KEY="$work/primary/labkey" \
  ZT_PRIMARY_ADMIN_URL=https://127.0.0.1:19443 ZT_STANDBY_ADMIN_URL=https://127.0.0.1:19444 \
  ZT_PRIMARY_VM_DIR="$work/primary" ZT_STANDBY_VM_DIR="$work/standby" ZT_STANDBY_SCRIPTS="$scripts" \
  ZT_ADMIN_PASSWORD_FILE="$secrets/admin.pw" ZT_LAB_SECRETS="$secrets" ZT_LAB_OUT="$out/run" LAB_BRIDGE=brlab \
    python3 standby_failover.py
) || rc=$?
for which in primary standby; do "$lab/appliance-vm.sh" stop "$work/$which" >/dev/null 2>&1 || true; done
rm -rf "$secrets"
exit $rc
