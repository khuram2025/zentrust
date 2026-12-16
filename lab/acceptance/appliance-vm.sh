#!/usr/bin/env bash
# The acceptance lab's appliance: a QEMU VM from the Ubuntu cloud image, with
# a software TPM (swtpm), SSH on 127.0.0.1:2222 and a second NIC on the lab
# bridge (203.0.113.10/24), installed with the real appliance installer.
#
#   lab/acceptance/appliance-vm.sh fresh <dir> <controller.deb> <owner-password-file>
#   lab/acceptance/appliance-vm.sh bare <dir>     (a fresh VM, nothing installed)
#   lab/acceptance/appliance-vm.sh stop <dir>
#   lab/acceptance/appliance-vm.sh kill <dir>     (pull the plug: SIGKILL, disk kept)
#   lab/acceptance/appliance-vm.sh start <dir>    (boot the kept disk and TPM again)
#
# A second appliance (the warm standby lab) uses its own <dir> and these
# variables, which "fresh" and "bare" save in <dir>/vm.env for the other
# commands: ZT_VM_NAME (ztlab), ZT_VM_SSH_PORT (2222), ZT_VM_LAB_IP
# (203.0.113.10), ZT_VM_MAC (52:54:00:5a:54:10), ZT_VM_TAP (ztlabtap) and
# ZT_VM_SERVICE_NAME, the name devices enrol with (the lab IP).
#
# <dir> holds ubuntu-26.04-server-cloudimg-amd64.img (checked against
# Ubuntu's SHA256SUMS beforehand) and labkey (an SSH key pair). "fresh"
# throws away any earlier VM disk and TPM in <dir>. KVM is used when
# available; otherwise TCG (slow, about 20 minutes to a running appliance).
set -euo pipefail
cmd=${1:?fresh|bare|stop|kill|start} dir=$(realpath "${2:?vm dir}")
bridge=${LAB_BRIDGE:-brlab}
cd "$dir"
if [[ $cmd != fresh && $cmd != bare && -f vm.env ]]; then
  # shellcheck source=/dev/null
  . ./vm.env
fi
name=${ZT_VM_NAME:-ztlab} port=${ZT_VM_SSH_PORT:-2222} lab_ip=${ZT_VM_LAB_IP:-203.0.113.10}
mac=${ZT_VM_MAC:-52:54:00:5a:54:10} tap=${ZT_VM_TAP:-ztlabtap} service_name=${ZT_VM_SERVICE_NAME:-$lab_ip}
ssh_vm() { ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o LogLevel=ERROR -i "$dir/labkey" -p "$port" lab@127.0.0.1 "$@"; }
scp_vm() { scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i "$dir/labkey" -P "$port" "$@"; }

stop() {
  pkill ${1:+"$1"} -f "qemu-system-x86_64 -name $name -machine" || true
  pkill -f "swtpm socket --tpmstate dir=$dir/tpm" || true
  sleep 2
}

boot() {
  pgrep -f "swtpm socket --tpmstate dir=$dir/tpm" >/dev/null \
    || swtpm socket --tpmstate dir="$dir/tpm" --ctrl type=unixio,path="$dir/tpm/sock" --tpm2 --daemon --log file="$dir/tpm/log"
  ip link show "$tap" >/dev/null 2>&1 || { ip tuntap add "$tap" mode tap; ip link set "$tap" master "$bridge"; ip link set "$tap" up; }
  accel=tcg; [[ -w /dev/kvm ]] && accel=kvm
  qemu-system-x86_64 -name "$name" -machine q35,accel=$accel -cpu max -smp "${ZT_VM_CPUS:-4}" -m 4096 \
    -drive file=appliance.qcow2,if=virtio -drive file=seed.iso,if=virtio,format=raw \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:"$port"-:22 -device virtio-net-pci,netdev=n0 \
    -netdev tap,id=n1,ifname="$tap",script=no,downscript=no -device virtio-net-pci,netdev=n1,mac="$mac" \
    -chardev socket,id=chrtpm,path="$dir/tpm/sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
    -serial file:console.log -monitor none -display none -daemonize
  echo "booting ($accel)"
  for _ in $(seq 180); do ssh_vm 'cloud-init status --wait >/dev/null 2>&1; test -f /var/lib/cloud/instance/boot-finished' 2>/dev/null && break; sleep 10; done
  ssh_vm 'ip -4 -br addr show lab0' || { echo "the VM did not come up" >&2; exit 1; }
}

case $cmd in
  stop) stop ;;
  kill) stop -KILL ;;
  start) boot ;;
  fresh|bare)
    deb="" pwfile=""
    if [[ $cmd == fresh ]]; then deb=$(realpath "${3:?controller .deb}") pwfile=$(realpath "${4:?owner password file}"); fi
    stop
    declare -p ZT_VM_NAME ZT_VM_SSH_PORT ZT_VM_LAB_IP ZT_VM_MAC ZT_VM_TAP ZT_VM_SERVICE_NAME ZT_VM_CPUS 2>/dev/null >vm.env || true
    rm -rf tpm appliance.qcow2 seed.iso
    qemu-img create -q -f qcow2 -F qcow2 -b ubuntu-26.04-server-cloudimg-amd64.img appliance.qcow2 20G
    cat >user-data <<UD
#cloud-config
hostname: zt-appliance-lab
users:
  - name: lab
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat labkey.pub)
ssh_pwauth: false
write_files:
  - path: /etc/netplan/60-lab.yaml
    permissions: "0600"
    content: |
      network:
        version: 2
        ethernets:
          lab0:
            match: {macaddress: "$mac"}
            set-name: lab0
            addresses: [$lab_ip/24]
runcmd:
  - netplan apply
UD
    printf 'instance-id: zt-lab-%s\nlocal-hostname: zt-appliance-lab\n' "$(date +%s)" >meta-data
    cloud-localds seed.iso user-data meta-data
    mkdir -p tpm
    boot
    [[ $cmd == bare ]] && exit 0
    pkgroot=$(mktemp -d)
    dpkg-deb -x "$deb" "$pkgroot"
    tar -C "$pkgroot/usr/share/zentrust" -czf "$dir/appliance-files.tgz" appliance
    rm -rf "$pkgroot"
    scp_vm "$deb" "$dir/appliance-files.tgz" lab@127.0.0.1:/tmp/
    # the installer from inside the package, exactly as shipped
    ssh_vm "set -e; cd /tmp; tar -xzf appliance-files.tgz; sudo ./appliance/install.sh --name $service_name --public-ip $service_name --mgmt-net 10.0.2.0/24 --deb /tmp/$(basename "$deb")" </dev/null | tee "$dir/install.log"
    # the console owner; the password arrives on standard input, never on a command line
    ssh_vm "sudo -u zentrust env ZT_DATABASE_URL='postgres:///zentrust?host=/var/run/postgresql' zt-controller create-user --username admin --role owner" <"$pwfile"
    ;;
  *) echo "usage: $0 fresh <dir> <controller.deb> <owner-password-file> | bare <dir> | stop|kill|start <dir>" >&2; exit 2 ;;
esac
