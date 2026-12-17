#!/usr/bin/env bash
# The upgrade, compatibility and rollback run of lab/acceptance (see
# upgrade_compat.py) on a disposable CI runner, with the EXACT packages from
# two earlier CI runs: an Ubuntu 26.04 appliance VM with a software TPM
# (KVM when the runner has it), Ubuntu 26.04 client containers behind
# network-namespace NATs.
#
#   sudo lab/ci/upgrade-check.sh <base-dir> <next-dir> <out-dir>
#
# <base-dir> and <next-dir> hold the zentrust-controller and zentrust-node
# .debs. Their SHA-256 sums are written to <out-dir>/tested-files.txt.
# Destructive for the machine it runs on: never run it on one you want to
# keep.
# ZT_LAB_SCRIPT runs another script of lab/acceptance on the same lab, such
# as mesh3.py (with one set of packages as both BASE and NEXT).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
base=$(realpath "${1:?base dir}") next=$(realpath "${2:?next dir}") out=$(realpath -m "${3:?out dir}")
root=$(cd "$(dirname "$0")/../.." && pwd)
lab=$root/lab/acceptance
work=$(mktemp -d)
vm=$work/vm secrets=$work/secrets
mkdir -p "$out" "$vm" "$secrets"
chmod 0700 "$secrets"
one() { local f=("$1"/zentrust-"$2"_*_amd64.deb); [[ -f ${f[0]} ]] || { echo "no $2 package in $1" >&2; exit 1; }; echo "${f[0]}"; }
base_ctl=$(one "$base" controller)
base_node=$(one "$base" node)
next_ctl=$(one "$next" controller)
one "$next" node >/dev/null

echo "== the files under test"
{
  echo "BASE"; (cd "$base" && sha256sum -- zentrust-*.deb)
  echo "NEXT"; (cd "$next" && sha256sum -- zentrust-*.deb)
} | tee "$out/tested-files.txt"

echo "== lab tools"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq || echo "apt-get update reported errors; using the indexes it got"
apt-get install -y -qq qemu-system-x86 qemu-utils cloud-image-utils swtpm swtpm-tools nftables python3 >/dev/null
# The lab's appliance VM and client images use this host's Ubuntu mirror
# (on GitHub runners the Azure one, listed in a mirror+file: list), so one
# mirror caught mid-sync does not fail the lab.
if [[ -z ${ZT_LAB_APT_MIRROR:-} ]]; then
  host_mirror=$(awk '/^URIs:/ {print $2; exit}' /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true)
  if [[ $host_mirror == mirror+file:* ]]; then
    host_mirror=$(awk '/^http/ {print $1; exit}' "${host_mirror#mirror+file:}" 2>/dev/null || true)
  fi
  if [[ $host_mirror == http* ]]; then
    export ZT_LAB_APT_MIRROR=$host_mirror
    echo "lab apt mirror: $ZT_LAB_APT_MIRROR"
  fi
fi
if [[ -e /dev/kvm ]]; then chmod 0666 /dev/kvm; echo "KVM available"; else echo "no KVM: TCG (slow)"; fi

echo "== Ubuntu 26.04 cloud image, checked against Ubuntu's SHA256SUMS"
img=ubuntu-26.04-server-cloudimg-amd64.img
url=https://cloud-images.ubuntu.com/releases/26.04/release
curl -fsSL -o "$vm/$img" "$url/$img"
curl -fsSL -o "$work/SHA256SUMS" "$url/SHA256SUMS"
(cd "$vm" && grep " \*\?$img\$" "$work/SHA256SUMS" | sed 's/ \*/  /' | sha256sum -c -)
ssh-keygen -q -t ed25519 -N "" -f "$vm/labkey"

echo "== lab network"
ip link add brlab type bridge 2>/dev/null || true
ip link set brlab up
modprobe br_netfilter 2>/dev/null || true
sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0 2>/dev/null || true
# client containers first: building the image needs the network as it is
LAB_BRIDGE=brlab "$lab/topology.sh" up "$base_node"

echo "== appliance VM from the BASE controller package"
head -c 18 /dev/urandom | base64 >"$secrets/admin.pw"
chmod 0600 "$secrets/admin.pw"
LAB_BRIDGE=brlab "$lab/appliance-vm.sh" fresh "$vm" "$base_ctl" "$secrets/admin.pw" >"$out/appliance-install.log" 2>&1 \
  || { tail -60 "$out/appliance-install.log"; exit 1; }
sshopts=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i "$vm/labkey" -p 2222)
ssh -f -N "${sshopts[@]}" -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -L 19443:127.0.0.1:9443 lab@127.0.0.1

echo "== upgrade, compatibility, rollback and acceptance"
rc=0
(
  cd "$lab"
  ZT_APPLIANCE_SSH="ssh ${sshopts[*]} lab@127.0.0.1" ZT_APPLIANCE_KEY="$vm/labkey" ZT_APPLIANCE_PORT=2222 \
  ZT_ADMIN_PASSWORD_FILE="$secrets/admin.pw" ZT_LAB_SECRETS="$secrets" ZT_LAB_OUT="$out/run" \
  ZT_BASE_DIR="$(dirname "$base_ctl")" ZT_NEXT_DIR="$(dirname "$next_ctl")" \
    python3 "${ZT_LAB_SCRIPT:-upgrade_compat.py}"
) || rc=$?
LAB_BRIDGE=brlab "$lab/appliance-vm.sh" stop "$vm" >/dev/null 2>&1 || true
rm -rf "$secrets"
exit $rc
