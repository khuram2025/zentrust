#!/usr/bin/env bash
# Installs a staged ZenTrust lab build on a dedicated VMware test guest, with
# a safety net for management access. Run it as the guest's normal user, in
# an interactive SSH session; sudo asks for the password on this terminal:
#
#   ssh -t <guest> 'bash ~/zentrust-lab/install-lab.sh'
#   ssh <guest> 'bash ~/zentrust-lab/confirm-ssh.sh'      # a NEW connection
#
# The second command proves that a new SSH connection still works under the
# appliance's firewall and SSH settings. Without it, a timer puts the old
# firewall and SSH settings back 10 minutes after the install (60 minutes
# after the start, if the install stops halfway). The VMware
# snapshot taken before the install is the full rollback.
#
# Expects in ~/zentrust-lab: SHA256SUMS and the .deb files it lists
# (zentrust-controller and zentrust-node), this script, confirm-ssh.sh and
# undo-access.sh. Writes non-secret results to ~/zentrust-lab/results/.
set -euo pipefail
lab=$(cd "$(dirname "$0")" && pwd)
ts=$(date -u +%Y%m%dT%H%M%SZ)
results="$lab/results/install-$ts.txt"
mkdir -p "$lab/results"
exec > >(tee -a "$results") 2>&1
step() { echo; echo "== $*"; }
die() { echo "STOPPED: $*" >&2; exit 1; }

step "checks before any change (no privilege)"
[[ -t 0 ]] || die "run this in an interactive session (ssh -t), so sudo can ask for the password"
. /etc/os-release
echo "host $(hostname), $PRETTY_NAME, kernel $(uname -r)"
[[ $VERSION_ID == 26.04 || $VERSION_ID == 24.04 ]] || die "tested on Ubuntu 24.04 and 26.04 only"
cd "$lab"
sha256sum --strict -c SHA256SUMS || die "a staged file does not match SHA256SUMS"
ctrl=$(awk '{print $2}' SHA256SUMS | grep -E '^zentrust-controller_.*_amd64\.deb$' | head -1)
[[ -n $ctrl && -f $ctrl ]] || die "no zentrust-controller package listed in SHA256SUMS"
[[ -s $HOME/.ssh/authorized_keys ]] || die "no SSH key in ~/.ssh/authorized_keys: SSH becomes keys-only"
# The management network: the guest's own LAN, where the PC that manages it is.
dev=$(ip -4 route show default | awk '{print $5; exit}')
mgmt=$(ip -4 route show dev "$dev" scope link proto kernel | awk '{print $1; exit}')
addr=$(ip -4 -o addr show dev "$dev" | awk '{print $4; exit}' | cut -d/ -f1)
[[ $mgmt =~ ^[0-9.]+/[0-9]+$ && -n $addr ]] || die "could not work out this guest's LAN"
if [[ -n ${SSH_CLIENT:-} ]]; then
  python3 - "$mgmt" "${SSH_CLIENT%% *}" <<'PY' || die "this SSH session does not come from the guest's LAN; refusing to lock it out"
import ipaddress, sys
sys.exit(0 if ipaddress.ip_address(sys.argv[2]) in ipaddress.ip_network(sys.argv[1]) else 1)
PY
fi
echo "management network: the guest's LAN (SSH and the console allowed only from there)"
dpkg-deb -x "$ctrl" "$lab/pkg"
inst="$lab/pkg/usr/share/zentrust/appliance/install.sh"
[[ -x $inst ]] || die "the package holds no installer"

step "privileges (sudo asks for your password on this terminal)"
sudo -v || die "sudo was not granted"
# keep the sudo timestamp fresh while the install runs
( while sudo -n true 2>/dev/null; do sleep 50; done ) &
keepalive=$!
trap 'kill $keepalive 2>/dev/null || true' EXIT

step "save the current firewall and SSH settings; arm the access safety net"
save=/var/backups/zentrust-lab-preinstall-$ts
sudo install -d -m 0700 "$save"
sudo nft list ruleset | sudo tee "$save/nft-ruleset.nft" >/dev/null
[[ -f /etc/nftables.conf ]] && sudo cp -a /etc/nftables.conf "$save/nftables.conf"
sudo cp -a /etc/ssh/sshd_config.d "$save/sshd_config.d"
if systemctl is-enabled nftables >/dev/null 2>&1; then echo enabled | sudo tee "$save/nftables.enabled" >/dev/null; fi
sudo install -m 0755 "$lab/undo-access.sh" /usr/local/sbin/zentrust-lab-undo-access
rm -f "$lab/ssh-confirmed"
# Armed for the whole install (package downloads can be slow), then re-armed
# for 10 minutes once it is done.
arm() {
  sudo systemctl stop zentrust-lab-undo-access.timer 2>/dev/null || true
  sudo systemctl reset-failed zentrust-lab-undo-access.service zentrust-lab-undo-access.timer 2>/dev/null || true
  sudo systemd-run --quiet --unit "zentrust-lab-undo-access" --on-active="$1" \
    /usr/local/sbin/zentrust-lab-undo-access "$save" "$lab/ssh-confirmed" "$ts"
}
arm 60min
echo "saved to $save; if this install stops halfway, the access settings go back in 60 minutes"

step "appliance install"
echo "You will be asked for a NEW password for the console owner 'admin' (twice)."
echo "It is typed here only and never written to logs."
# the controller name only goes into its certificate; devices trust it by pin
# (stdin is the terminal, so the owner's password prompt reads from it)
sudo "$inst" --name zentrust.lab --public-ip "$addr" --mgmt-net "$mgmt" --deb "$lab/$ctrl" --owner admin

arm 10min
echo "access settings go back in 10 minutes unless a new SSH connection confirms them"

step "privileged checks"
fail=0
check() { local label=$1; shift; if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; fail=1; fi; }
env_value() { sudo sed -n "s/^$1=//p" /etc/zentrust/controller.env | tail -1; }
tpm=$(env_value ZT_TPM)
for u in zentrust-controller postgresql nftables apparmor auditd zentrust-backup.timer; do
  check "$u active" systemctl is-active --quiet "$u"
done
check "controller answers on the console port (3 times)" \
  bash -c 'for i in 1 2 3; do curl -fsk --max-time 3 https://127.0.0.1:9443/api/oidc/info || exit 1; sleep 1; done'
check "AppArmor enforces zt-controller" bash -c 'sudo aa-status | sed -n "/in enforce mode/,/in complain mode/p" | grep -q zt-controller'
check "firewall default drop" bash -c 'sudo nft list ruleset | grep -q "policy drop"'
check "SSH keys only" bash -c 'sudo sshd -T | grep -qx "passwordauthentication no"'
check "daily backup unit makes a backup" sudo systemctl start zentrust-backup.service
bk=$(sudo find /var/backups/zentrust -maxdepth 1 -name '*.ztbackup' -printf '%T@ %p\n' | sort -rn | head -1 | cut -d' ' -f2-)
pass() { sudo cat /etc/zentrust/backup.passphrase; }
check "backup opens with the passphrase" \
  bash -c "$(declare -f pass); pass | sudo -u zentrust zt-controller inspect-backup --passphrase-file - '$bk'"
# restore into a scratch database and state directory, then remove them
sudo -u postgres dropdb --if-exists zentrust_restore_check
sudo -u postgres createdb -O zentrust zentrust_restore_check
sudo -u zentrust rm -rf /var/lib/zentrust/restore-check
check "backup restores into an empty database (scratch copy)" \
  bash -c "$(declare -f pass); pass | sudo -u zentrust env ZT_DATABASE_URL='postgres:///zentrust_restore_check?host=/var/run/postgresql' ZT_TPM='$tpm' zt-controller restore --state-dir /var/lib/zentrust/restore-check --passphrase-file - --in '$bk'"
owners=$(sudo -u postgres psql -d zentrust_restore_check -qtAc "SELECT count(*) FROM users" 2>/dev/null || echo 0)
check "restored copy holds the owner" test "$owners" -ge 1
sudo -u postgres dropdb --if-exists zentrust_restore_check
sudo -u zentrust rm -rf /var/lib/zentrust/restore-check
check "no ZenTrust AppArmor denials" bash -c '! sudo grep -q "apparmor=\"DENIED\".*profile=\"zt-" /var/log/audit/audit.log'
echo "controller: $(zt-controller --version)"
echo "device pin (give it to clients when they enrol):"
sudo -u zentrust env ZT_TPM="$tpm" zt-controller pin --state-dir /var/lib/zentrust --name zentrust.lab
echo
if [[ $fail -ne 0 ]]; then
  echo "Some checks failed (see above). Access settings still go back in 10 minutes unless confirmed."
  exit 1
fi
echo "Installed. Now confirm SSH from a NEW connection within 10 minutes:"
echo "  ssh <guest> 'bash ~/zentrust-lab/confirm-ssh.sh'"
echo "Results: $results"
