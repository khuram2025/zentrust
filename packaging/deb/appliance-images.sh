#!/usr/bin/env bash
# On a disposable Ubuntu builder. Inputs are verified official media and
# a reviewed, locally built controller package. No installed VM is exported.
set -euo pipefail
[[ $EUID == 0 && $# == 5 ]] || { echo 'usage: sudo bash appliance-images.sh cloud.vmdk SHA256 controller.deb SHA256 output-dir'; exit 2; }
base=$(realpath "$1")
deb=$(realpath "$3")
printf '%s  %s\n%s  %s\n' "$2" "$base" "$4" "$deb" | sha256sum -c -
[[ $(dpkg-deb -f "$deb" Package) == zentrust-controller ]]
mkdir "$5"
out=$(realpath "$5")
work=$(mktemp -d)
loop=
cleanup() {
  if mountpoint -q "$work/root"; then umount "$work/root" || return 1; fi
  if [[ -n $loop ]]; then losetup -d "$loop"; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$work/root" "$work/media"
install -m 644 "$deb" "$work/media/controller.deb"
cat >"$work/media/provision" <<'EOF'
#!/bin/bash
set -euo pipefail
[[ $EUID == 0 && ! -e /etc/zentrust/controller.env ]] || exit 1
cd "$(dirname "$(realpath "$0")")"
sha256sum -c SHA256SUMS
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ./controller.deb
install -d -m 0700 /var/lib/zt-maintenance
install -m 0600 controller.deb /var/lib/zt-maintenance/current.deb
exec /usr/bin/zt setup
EOF
chmod 755 "$work/media/provision"
(cd "$work/media" && sha256sum controller.deb > SHA256SUMS)
xorriso -as mkisofs -quiet -R -J -V ZENTRUST -o "$out/ZenTrust-Setup.iso" "$work/media"
qemu-img convert -f vmdk -O raw "$base" "$work/disk.raw"
truncate -s 40G "$work/disk.raw"
loop=$(losetup --show -Pf "$work/disk.raw")
udevadm settle
[[ $(blkid -s TYPE -o value "${loop}p1") == ext4 ]]
mount -o nodev,nosuid,noexec "${loop}p1" "$work/root"
dest="$work/root/opt/zentrust"
mkdir -p "$dest"
cp -a "$work/media/." "$dest/"
printf 'ZenTrust Appliance\nUse your deployment key and run sudo /opt/zentrust/provision\n' >"$work/root/etc/issue"
[[ ! -e "$work/root/etc/zentrust/controller.env" && ! -e "$work/root/var/lib/zentrust" ]]
umount "$work/root"
losetup -d "$loop"
loop=
cd "$out"
qemu-img convert -f raw -O qcow2 -c "$work/disk.raw" ZenTrust.qcow2
qemu-img convert -f raw -O vhdx -o subformat=dynamic "$work/disk.raw" ZenTrust.vhdx
qemu-img convert -f raw -O vmdk -o subformat=monolithicSparse,adapter_type=lsilogic "$work/disk.raw" ZenTrust.vmdk
for file in ZenTrust.qcow2 ZenTrust.vhdx ZenTrust.vmdk; do
  qemu-img compare -f raw "$work/disk.raw" "$file"
done
sha256sum ZenTrust* > SHA256SUMS
