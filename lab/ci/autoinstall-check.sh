#!/usr/bin/env bash
# The unattended appliance install, end to end, on a disposable machine: the
# Ubuntu 26.04 live-server ISO installs itself from appliance/autoinstall
# (UEFI, a software TPM, full-disk encryption bound to the TPM), the
# installed system must boot without anyone typing the disk passphrase, and
# then appliance/install.sh turns it into a ZenTrust appliance from the given
# controller package, which must come back by itself after a reboot.
#
#   sudo lab/ci/autoinstall-check.sh <pkg-dir> <out-dir>
#
# <pkg-dir> holds the zentrust-controller .deb. Results go to
# <out-dir>/results.md and results.json; the serial consoles to <out-dir>.
# Destructive for the machine it runs on: never run it on one you want to
# keep.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
pkg=$(realpath "${1:?package dir}") out=$(realpath -m "${2:?out dir}")
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
secrets=$work/secrets
mkdir -p "$out" "$secrets"
chmod 0700 "$secrets"
debs=("$pkg"/zentrust-controller_*_amd64.deb)
[[ -f ${debs[0]} ]] || { echo "no controller package in $pkg" >&2; exit 1; }
ctl=${debs[0]}
results=()
record() { # step result detail
  results+=("$1|$2|$3")
  echo "   $2: $1 ${3:+($3)}"
  write_results # kept current, so a run stopped from outside still shows how far it got
}
write_results() {
  {
    echo "| Step | Result | Detail |"
    echo "| --- | --- | --- |"
    for r in "${results[@]}"; do IFS='|' read -r s res d <<<"$r"; echo "| $s | $res | $d |"; done
  } >"$out/results.md"
  python3 - "$out/results.json" "${results[@]}" <<'PY'
import json, sys
rows = [dict(zip(("step", "result", "detail"), r.split("|", 2))) for r in sys.argv[2:]]
json.dump(rows, open(sys.argv[1], "w"), indent=2)
PY
}
finish() {
  write_results
  pkill -f "qemu-system-x86_64 -name ztauto" 2>/dev/null || true
  # this run's throwaway secrets never leave the runner, not even in logs
  for v in "${diskpass:-}" "${adminpass:-}" "${hash:-}"; do
    [[ -n $v ]] && sed -i "s#$(printf '%s' "$v" | sed 's/[][\\.*^$#/]/\\&/g')#[redacted]#g" "$out"/*.log 2>/dev/null
  done
  pkill -f "swtpm socket --tpmstate dir=$work/tpm" 2>/dev/null || true
  rm -rf "$secrets"
}
trap finish EXIT
# Console output shown in the job log: colour codes removed and this run's
# throwaway secrets redacted (the installer echoes its late-commands).
clean() {
  local v args=(-e 's/\x1b\[[0-9;]*[a-zA-Z]//g')
  for v in "${diskpass:-}" "${adminpass:-}" "${hash:-}"; do
    [[ -n $v ]] && args+=(-e "s#$(printf '%s' "$v" | sed 's/[][\\.*^$#/]/\\&/g')#[redacted]#g")
  done
  sed "${args[@]}"
}

echo "== the files under test"
(cd "$pkg" && sha256sum -- "$(basename "$ctl")") | tee "$out/tested-files.txt"
sha256sum "$root/appliance/autoinstall/user-data" | sed "s#$root/##" | tee -a "$out/tested-files.txt"

echo "== lab tools"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq || echo "apt-get update reported errors; using the indexes it got"
apt-get install -y -qq qemu-system-x86 qemu-utils ovmf swtpm swtpm-tools cloud-image-utils xorriso openssl >/dev/null
if [[ -e /dev/kvm ]]; then chmod 0666 /dev/kvm; accel=kvm; else accel=tcg; echo "no KVM: TCG (very slow)"; fi

echo "== Ubuntu 26.04 live-server ISO, checked against Ubuntu's SHA256SUMS"
rel=https://releases.ubuntu.com/26.04
curl -fsSL -o "$work/SHA256SUMS" "$rel/SHA256SUMS"
iso=$(grep -oE 'ubuntu-26\.04[.0-9]*-live-server-amd64\.iso' "$work/SHA256SUMS" | sort -V | tail -1)
[[ -n $iso ]] || { echo "no live-server ISO in SHA256SUMS" >&2; exit 1; }
curl -fsSL -o "$work/$iso" "$rel/$iso"
(cd "$work" && grep " \*\?$iso\$" SHA256SUMS | sed 's/ \*/  /' | sha256sum -c -) | tee -a "$out/tested-files.txt"
# The installer boots from the ISO through its own shim and GRUB, as on a
# real machine, so the TPM's PCR 7 at install time (when the disk key is
# bound to it) matches what the installed system measures. Only GRUB's menu
# changes: autoinstall without the confirmation prompt, console on serial.
xorriso -osirrox on -indev "$work/$iso" -extract /boot/grub/grub.cfg "$work/grub.cfg" 2>/dev/null
chmod u+w "$work/grub.cfg"
sed -i -e 's/^set timeout=.*/set timeout=1/' \
  -e 's#^\(\s*linux\s\+/casper/vmlinuz\)\s#\1 autoinstall ds=nocloud console=ttyS0,115200 #' "$work/grub.cfg"
grep -q 'vmlinuz autoinstall ds=nocloud' "$work/grub.cfg" || { echo "could not add the autoinstall arguments to GRUB's menu" >&2; exit 1; }
xorriso -indev "$work/$iso" -outdev "$work/autoinstall.iso" -map "$work/grub.cfg" /boot/grub/grub.cfg -boot_image any replay 2>"$work/xorriso.log" \
  || { cat "$work/xorriso.log" >&2; exit 1; }

echo "== the shipped autoinstall file, with this run's throwaway secrets"
ssh-keygen -q -t ed25519 -N "" -f "$secrets/key"
diskpass=$(openssl rand -hex 24)
adminpass=$(openssl rand -hex 16)
printf '%s' "$adminpass" >"$secrets/admin.pw"
hash=$(openssl passwd -6 -stdin <"$secrets/admin.pw")
mkdir -p "$work/seed"
# only the values, not the comments that name the placeholders
sed -e "/^ *#/!s#DISK_PASSPHRASE#$diskpass#g" -e "/^ *#/!s#ADMIN_SSH_KEY#$(cat "$secrets/key.pub")#" -e "/^ *#/!s#\"ADMIN_HASH\"#'$hash'#" \
  "$root/appliance/autoinstall/user-data" >"$secrets/user-data"
if grep -v '^ *#' "$secrets/user-data" | grep -qE 'DISK_PASSPHRASE|ADMIN_SSH_KEY|ADMIN_HASH'; then echo "a placeholder was not replaced" >&2; exit 1; fi
cp "$root/appliance/autoinstall/meta-data" "$secrets/meta-data"
cloud-localds "$secrets/seed.iso" "$secrets/user-data" "$secrets/meta-data"

ovmf_code=/usr/share/OVMF/OVMF_CODE_4M.fd
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$work/vars.fd"
qemu-img create -q -f qcow2 "$work/disk.qcow2" 25G
mkdir -p "$work/tpm"
# swtpm ends when QEMU closes its connection (at the installer's reboot), so
# it is started again, on the same state, before every boot.
start_tpm() {
  pkill -f "swtpm socket --tpmstate dir=$work/tpm" 2>/dev/null || true
  rm -f "$work/tpm/sock"
  swtpm socket --tpmstate dir="$work/tpm" --ctrl type=unixio,path="$work/tpm/sock" --tpm2 --daemon --log file="$work/tpm/log"
  for _ in $(seq 50); do [[ -S $work/tpm/sock ]] && return 0; sleep 0.1; done
  echo "swtpm did not start; see $work/tpm/log" >&2
  return 1
}
start_tpm
# shellcheck disable=SC2054  # QEMU options are comma separated
common=(-name ztauto -machine "q35,accel=$accel" -cpu max -smp 4 -m 4096
  -drive "if=pflash,format=raw,readonly=on,file=$ovmf_code" -drive "if=pflash,format=raw,file=$work/vars.fd"
  -drive "file=$work/disk.qcow2,if=virtio"
  -chardev "socket,id=chrtpm,path=$work/tpm/sock" -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:2224-:22" -device virtio-net-pci,netdev=n0 -display none)

echo "== unattended install (the installer reboots at the end; QEMU stops there)"
t0=$(date +%s)
rc=0
timeout 75m qemu-system-x86_64 "${common[@]}" -no-reboot \
  -drive file="$work/autoinstall.iso",media=cdrom,readonly=on -drive file="$secrets/seed.iso",format=raw,if=virtio \
  -serial file:"$out/install-console.log" || rc=$?
rm -f "$work/autoinstall.iso"
mins=$(( ($(date +%s) - t0) / 60 ))
# QEMU ends with 0 when the installer reboots (-no-reboot); a failed install
# waits for input until the timeout
if [[ $rc != 0 ]]; then
  record "unattended install from the ISO" FAIL "exit $rc after ${mins} min; see install-console.log"
  tail -40 "$out/install-console.log" | clean
  exit 1
fi
record "unattended install from the ISO" PASS "no input, ${mins} min"

# Every ssh call has a time limit (SSH_LIMIT s, default 300) and keepalives:
# a VM that goes away without closing the connection (a reboot behind QEMU's
# port forward) must not hold the job until GitHub cancels it.
ssh_opts=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o LogLevel=ERROR
          -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -i "$secrets/key")
sshvm() { timeout "${SSH_LIMIT:-300}" ssh "${ssh_opts[@]}" -p 2224 ztadmin@127.0.0.1 "$@"; }
asroot() { sshvm "sudo -S -p '' bash -c $(printf %q "$1")" <"$secrets/admin.pw"; }
# Like asroot, and the command reads $2 on its standard input, so a secret it
# needs never appears in a command line (sudo logs those to the journal).
asroot_in() {
  { cat "$secrets/admin.pw"; echo; printf '%s' "$2"; } | sshvm "sudo -S -p '' bash -c $(printf %q "$1")"
}
wait_ssh() {
  local t
  t=$(date +%s)
  for _ in $(seq 90); do sshvm true 2>/dev/null && { echo $(( $(date +%s) - t )); return 0; }; sleep 10; done
  return 1
}
boot() { # name
  start_tpm >&2 || return 1
  if ! qemu-system-x86_64 "${common[@]}" -serial file:"$out/boot-$1-console.log" -daemonize >&2; then
    echo "QEMU did not start" >&2
    return 1
  fi
  wait_ssh
}

echo "== first boot of the installed system: the disk must unlock with the TPM"
if s=$(boot first); then
  record "first boot unlocks the encrypted disk with the TPM, no passphrase typed" PASS "SSH after ${s} s"
else
  record "first boot unlocks the encrypted disk with the TPM, no passphrase typed" FAIL "no SSH; see boot-first-console.log"
  echo "-- disk unlock messages at boot"
  grep -aiE 'crypt|clevis|unlock|tpm|luks|passphrase' "$out/boot-first-console.log" 2>/dev/null | clean | tail -40
  echo "-- disk unlock messages during the install"
  grep -aiE 'clevis|cryptsetup|initramfs|tpm' "$out/install-console.log" 2>/dev/null | clean | tail -30
  echo "-- end of the boot console"
  tail -15 "$out/boot-first-console.log" 2>/dev/null | clean
  exit 1
fi

echo "== the hardening the autoinstall file promises"
chk() { # name command expected [stdin]
  local got
  if [[ $# -gt 3 ]]; then
    got=$(asroot_in "$2" "$4" 2>&1 | tr -s '[:space:]' ' ' | sed 's/ $//') || true
  else
    got=$(asroot "$2" 2>&1 | tr -s '[:space:]' ' ' | sed 's/ $//') || true
  fi
  if [[ $got == *"$3"* ]]; then record "$1" PASS "$got"; else record "$1" FAIL "$got"; fi
}
chk "root file system on LUKS2" "lsblk -s -no TYPE \$(findmnt -no SOURCE /) | grep -c crypt; cryptsetup luksDump \$(blkid -t TYPE=crypto_LUKS -o device | head -1) | grep -m1 '^Version'" "1 Version: 2"
chk "the disk key is bound to the TPM (clevis tpm2)" "clevis luks list -d \$(blkid -t TYPE=crypto_LUKS -o device | head -1)" "tpm2"
chk "a recovery passphrase is still a key slot" "cryptsetup luksDump \$(blkid -t TYPE=crypto_LUKS -o device | head -1) | grep -cE '^  [0-9]+: luks2'" "2"
chk "SSH: keys only" "sshd -T | grep -E '^passwordauthentication '" "passwordauthentication no"
chk "root password locked" "passwd -S root | cut -d' ' -f2" "L"
chk "snapd not running" "systemctl is-active snapd.service; true" "inactive"
chk "minimal server with the appliance packages" "dpkg-query -W -f '\${db:Status-Status} ' postgresql nftables apparmor auditd chrony unattended-upgrades tpm2-tools clevis-luks" "installed installed installed installed installed installed installed installed"
chk "dracut kept, with the clevis unlock hook (26.04)" "dpkg-query -W -f '\${db:Status-Status} ' dracut clevis-dracut" "installed installed"
chk "Ubuntu 26.04" ". /etc/os-release; echo \$VERSION_ID" "26.04"
# The passphrase goes in on standard input. The scan proves it can see:
# the passphrase must be non-empty, and a copy planted in a scanned folder
# must be found before the real scan runs. Binary files are searched too;
# zgrep covers rotated .gz logs;
# the journal is read through journalctl, since its files may be compressed.
SSH_LIMIT=900 chk "the recovery passphrase is not stored in plain text on the system" \
  "umask 077; cat >/run/zt-pass; [ -s /run/zt-pass ] || { echo 'empty passphrase'; exit 0; }
   d=/var/tmp/zt-probe; mkdir -p \$d; cp /run/zt-pass \$d/probe
   grep -rqF -f /run/zt-pass /var/tmp || { echo 'scan blind'; exit 0; }
   rm -rf \$d
   l=\$(grep -rlF -f /run/zt-pass /etc /boot /root /home /opt /srv /tmp /var 2>/dev/null)
   z=\$(find /var/log -name '*.gz' -exec zgrep -lF -f /run/zt-pass {} + 2>/dev/null)
   j=\$(journalctl -o cat --no-pager 2>/dev/null | grep -cF -f /run/zt-pass)
   rm -f /run/zt-pass
   echo \"files with it: \$(printf '%s\n%s' \"\$l\" \"\$z\" | grep -c .) journal entries with it: \$j\"; printf '%s\n' \$l \$z" \
  "files with it: 0 journal entries with it: 0" "$diskpass"

echo "== ZenTrust installed with appliance/install.sh from the package"
pkgroot=$(mktemp -d)
dpkg-deb -x "$ctl" "$pkgroot"
tar -C "$pkgroot/usr/share/zentrust" -czf "$work/appliance-files.tgz" appliance
rm -rf "$pkgroot"
timeout 300 scp -q "${ssh_opts[@]}" -P 2224 \
  "$ctl" "$work/appliance-files.tgz" ztadmin@127.0.0.1:/tmp/
t0=$(date +%s)
if SSH_LIMIT=1500 asroot "cd /tmp && tar -xzf appliance-files.tgz && ./appliance/install.sh --name zentrust.lab --public-ip 10.0.2.15 --mgmt-net 10.0.2.0/24 --deb /tmp/$(basename "$ctl")" \
     >"$out/appliance-install.log" 2>&1; then
  record "appliance/install.sh on the autoinstalled system" PASS "$(( $(date +%s) - t0 )) s"
else
  record "appliance/install.sh on the autoinstalled system" FAIL "see appliance-install.log"
  tail -30 "$out/appliance-install.log" | clean
  exit 1
fi
appliance_checks() { # when
  chk "$1: services" "systemctl is-active zentrust-controller postgresql nftables apparmor auditd zentrust-backup.timer" "active active active active active active"
  chk "$1: controller keys sealed to the TPM" "head -c 9 /var/lib/zentrust/map.key" "ZTSEALED2"
  chk "$1: console answers, protected API refuses" "printf '%s %s' \$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:9443/) \$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:9443/api/devices)" "200 401"
}
appliance_checks "after install"

echo "== reboot: everything must come back without anyone at the console"
# the reboot starts 3 s after the command returns, so ssh is not left waiting
asroot "systemd-run --quiet --on-active=3 --unit=zt-lab-reboot systemctl reboot" >/dev/null 2>&1 || true
for _ in $(seq 30); do SSH_LIMIT=15 sshvm true 2>/dev/null || break; sleep 2; done
if s=$(wait_ssh); then
  record "second boot unlocks the disk with the TPM again" PASS "SSH after ${s} s"
else
  record "second boot unlocks the disk with the TPM again" FAIL "no SSH in 15 min; see boot-first-console.log (same VM)"
  exit 1
fi
sleep 15
appliance_checks "after reboot"

failed=$(printf '%s\n' "${results[@]}" | grep -c '|FAIL|' || true)
echo "== done: ${#results[@]} checks, $failed failed"
[[ $failed == 0 ]]
