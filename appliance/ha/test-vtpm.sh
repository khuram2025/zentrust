#!/bin/bash
# Run only in an isolated Linux test VM without an attached TPM.
# Use a disposable RAM-backed file. Never accept a caller-provided disk.
set -euo pipefail
umask 077
[[ $EUID == 0 && $# == 0 && ! -e /dev/tpm0 && ! -e /dev/tpmrm0 ]]
[[ $(findmnt -no FSTYPE /run) == tmpfs ]]
modprobe tpm_vtpm_proxy
dir=$(mktemp -d /run/zt-vtpm.XXXXXXXX)
state=
name=zt-test-${dir##*.}
pid=
stop_tpm() {
    if [[ -n $pid ]]; then
        kill "$pid" || true
        wait "$pid" || true
        pid=
    fi
}
cleanup() {
    if [[ -e /dev/mapper/$name ]]; then cryptsetup close "$name"; fi
    stop_tpm
    if [[ -n $state ]]; then rm -rf -- "${state:?}"; fi
    rm -rf -- "${dir:?}"
}
trap cleanup EXIT
mkdir -p /var/lib/swtpm
state=$(mktemp -d /var/lib/swtpm/zt-vtpm.XXXXXXXX)
start_tpm() {
    mkdir "$state/$1"
    swtpm chardev --tpm2 --vtpm-proxy --tpmstate "dir=$state/$1" &
    pid=$!
    for _ in {1..50}; do
        if [[ -c /dev/tpmrm0 ]]; then break; fi
        sleep .1
    done
    kill -0 "$pid"
    [[ -c /dev/tpmrm0 ]]
    [[ $(readlink -f /sys/class/tpm/tpm0) == /sys/devices/virtual/tpm/tpm0 ]]
    systemd-cryptenroll --tpm2-device=list | grep -q /dev/tpmrm0
    measure fixture
}
measure() {
    local digest
    digest=$(printf '%s' "$1" | sha256sum)
    tpm2_pcrextend -T device:/dev/tpmrm0 "7:sha256=${digest%% *}"
}
truncate -s 64M "$dir/disk"
head -c 64 /dev/urandom > "$dir/key"
cryptsetup luksFormat --batch-mode --type luks2 --pbkdf argon2id --pbkdf-memory 65536 \
    --key-file "$dir/key" "$dir/disk"
start_tpm first
systemd-cryptenroll --unlock-key-file="$dir/key" --tpm2-device=/dev/tpmrm0 \
    --tpm2-pcrs=7 "$dir/disk"
open_token() {
    sh "$(dirname "$0")/tpm-open" "$name" "$dir/disk"
}
open_token
[[ -b /dev/mapper/$name ]]
head -c 4096 /dev/urandom > "$dir/probe"
dd if="$dir/probe" of="/dev/mapper/$name" bs=4096 count=1 status=none
udevadm settle
cryptsetup close "$name"
echo "TPM2 unlock passed"
measure changed
if open_token; then echo "Changed PCR unexpectedly accepted" >&2; exit 1; fi
[[ ! -e /dev/mapper/$name ]]
echo "Changed PCR refused"
stop_tpm
[[ ! -e /dev/tpmrm0 ]]
start_tpm replacement
if open_token; then echo "Replacement unexpectedly accepted" >&2; exit 1; fi
[[ ! -e /dev/mapper/$name ]]
echo "Replacement TPM refused"
stop_tpm
cryptsetup open --key-file "$dir/key" "$dir/disk" "$name"
cmp -n 4096 "$dir/probe" "/dev/mapper/$name"
echo "Independent recovery without a TPM passed"
