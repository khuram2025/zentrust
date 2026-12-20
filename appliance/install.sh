#!/usr/bin/env bash
# Turns a fresh Ubuntu Server (minimal) into a ZenTrust appliance.
#
#   sudo appliance/install.sh --name vpn.example.com --public-ip 198.51.100.10 \
#        --mgmt-net 10.0.0.0/24 --deb dist/zentrust-controller_*.deb
#
# Safe to run again: every step checks before it changes anything.
# What it does:
#   1. installs PostgreSQL, nftables, AppArmor, auditd, chrony and automatic
#      security updates
#   2. installs the zentrust-controller package
#   3. PostgreSQL: local socket only, a zentrust role with peer login
#   4. kernel hardening (sysctl), SSH keys-only, host firewall (only device
#      ports open to all; SSH and the console only to the management network)
#   5. AppArmor profile in enforce mode, audit rules
#   6. seals the controller's keys to the TPM when there is one
#   7. starts the controller and, with --owner, creates the first owner
#
# Console sign-in requires MFA and 12-character passwords unless you add
# --console-mfa off (users without an authenticator sign in with a password
# alone; turn it on later in Settings) or --min-password-length N (8 to 128).
set -euo pipefail

name="" public_ip="" mgmt_net="" deb="" owner="" ssh_check=1 console_mfa="" min_pw="" overlay=""
usage() { sed -n '2,21p' "$0"; exit 2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --name) name=$2; shift 2 ;;
    --public-ip) public_ip=$2; shift 2 ;;
    --mgmt-net) mgmt_net=$2; shift 2 ;;
    --overlay-net) overlay=$2; shift 2 ;;
    --deb) deb=$2; shift 2 ;;
    --owner) owner=$2; shift 2 ;;
    --skip-ssh-key-check) ssh_check=0; shift ;;
    --console-mfa) console_mfa=$2; shift 2 ;;
    --min-password-length) min_pw=$2; shift 2 ;;
    *) usage ;;
  esac
done
[[ -n $name && -n $public_ip && -n $mgmt_net ]] || usage
[[ -z $console_mfa || $console_mfa == on || $console_mfa == off ]] || { echo "--console-mfa takes on or off" >&2; exit 2; }
[[ -z $min_pw || $min_pw =~ ^[0-9]+$ ]] || { echo "--min-password-length takes a number" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
. /etc/os-release
case "$VERSION_ID" in 24.04|26.04) ;; *) echo "warning: tested on Ubuntu 24.04 and 26.04, this is $VERSION_ID" >&2 ;; esac
valid_cidr() { [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]]; }
valid_cidr "$mgmt_net" || { echo "--mgmt-net must look like 10.0.0.0/24" >&2; exit 1; }
overlay=${overlay:-100.64.0.0/10}
valid_cidr "$overlay" || { echo "invalid overlay network" >&2; exit 1; }
[[ $name =~ ^[A-Za-z0-9.-]+$ ]] || { echo "--name must be a DNS name" >&2; exit 1; }
[[ $public_ip =~ ^[0-9.]+$|^[0-9a-fA-F:]+$ ]] || { echo "--public-ip must be an address" >&2; exit 1; }

step() { echo; echo "== $*"; }

# Refuse to lock ourselves out: SSH becomes keys-only.
if [[ $ssh_check -eq 1 ]] && ! compgen -G "/home/*/.ssh/authorized_keys" >/dev/null && [[ ! -s /root/.ssh/authorized_keys ]]; then
  echo "no SSH authorized_keys found; add your key first (or pass --skip-ssh-key-check)" >&2
  exit 1
fi

step "packages"
export DEBIAN_FRONTEND=noninteractive
if [[ ${ZT_BUNDLED_INSTALL:-0} == 1 ]]; then
  dpkg-query -W postgresql nftables apparmor apparmor-utils auditd chrony unattended-upgrades ca-certificates tpm2-tools curl >/dev/null
else
apt-get update -q
apt-get install -y -q --no-install-recommends \
  postgresql nftables apparmor apparmor-utils auditd chrony unattended-upgrades \
  ca-certificates tpm2-tools curl
fi
if [[ -n $deb ]]; then
  apt-get install -y -q "$(realpath "$deb")"
fi
command -v zt-controller >/dev/null || { echo "zt-controller is not installed; pass --deb" >&2; exit 1; }

step "automatic security updates"
cat >/etc/apt/apt.conf.d/52zentrust-unattended <<'EOF'
Unattended-Upgrade::Allowed-Origins { "${distro_id}:${distro_codename}-security"; "${distro_id}ESMApps:${distro_codename}-apps-security"; "${distro_id}ESM:${distro_codename}-infra-security"; };
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Automatic-Reboot-Time "03:30";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF

step "PostgreSQL"
pg_conf_dir=$(find /etc/postgresql -mindepth 2 -maxdepth 2 -name main -type d | sort -V | tail -1)
install -m 0644 "$here/postgresql/90-zentrust.conf" "$pg_conf_dir/conf.d/90-zentrust.conf"
systemctl restart postgresql
sudo -u postgres psql -qtAc "SELECT 1 FROM pg_roles WHERE rolname='zentrust'" | grep -q 1 \
  || sudo -u postgres psql -qc "CREATE ROLE zentrust LOGIN"
sudo -u postgres psql -qtAc "SELECT 1 FROM pg_database WHERE datname='zentrust'" | grep -q 1 \
  || sudo -u postgres createdb -O zentrust zentrust

step "kernel and SSH hardening"
install -m 0644 "$here/sysctl/90-zentrust.conf" /etc/sysctl.d/90-zentrust.conf
sysctl -q --system
if command -v sshd >/dev/null; then
  # Keep only the key exchanges this OpenSSH has (ML-KEM needs 9.9 or later;
  # Ubuntu 24.04 has 9.6), and never leave a file sshd rejects: a later
  # restart would then lock everyone out.
  supported=$(ssh -Q kex 2>/dev/null || true)
  kex=""
  for k in $(sed -n 's/^KexAlgorithms //p' "$here/ssh/90-zentrust.conf" | tr ',' ' '); do
    if grep -qxF "$k" <<<"$supported"; then kex="$kex,$k"; fi
  done
  [[ -n $kex ]] || { echo "this OpenSSH supports none of the key exchanges in ssh/90-zentrust.conf" >&2; exit 1; }
  sed "s/^KexAlgorithms .*/KexAlgorithms ${kex#,}/" "$here/ssh/90-zentrust.conf" >/etc/ssh/sshd_config.d/90-zentrust.conf
  chmod 0644 /etc/ssh/sshd_config.d/90-zentrust.conf
  # sshd -t needs its privilege separation directory, which only exists
  # once sshd has run (with ssh.socket, after the first connection)
  install -d -m 0755 /run/sshd
  if ! sshd -t; then
    rm -f /etc/ssh/sshd_config.d/90-zentrust.conf
    echo "sshd rejected the hardened settings; they were removed and SSH is unchanged" >&2
    exit 1
  fi
  # Ubuntu starts sshd on demand (ssh.socket): reload only a running one,
  # because reloading a stopped service fails.
  systemctl try-reload-or-restart ssh
fi

step "host firewall"
tmp=$(mktemp)
sed "s#^define MGMT_NET = .*#define MGMT_NET = $mgmt_net#" "$here/nftables/zentrust-appliance.nft" >"$tmp"
nft -c -f "$tmp"
install -m 0755 "$tmp" /etc/nftables.conf
rm -f "$tmp"
systemctl enable --now nftables
nft -f /etc/nftables.conf

step "AppArmor and audit"
install -m 0644 "$here/apparmor/usr.bin.zt-controller" /etc/apparmor.d/usr.bin.zt-controller
apparmor_parser -r /etc/apparmor.d/usr.bin.zt-controller
install -m 0640 "$here/auditd.rules" /etc/audit/rules.d/90-zentrust.rules
augenrules --load >/dev/null || true

step "controller settings"
tpm=""
if [[ -c /dev/tpmrm0 ]]; then
  tpm="device:/dev/tpmrm0"
  echo "TPM found: the controller's keys will be sealed to it"
else
  echo "no TPM: keys are files readable only by the zentrust user"
fi
install -d -m 0750 -o root -g zentrust /etc/zentrust
# Write the settings unless an administrator already configured them (an
# untouched copy of the example still names zentrust.example.internal).
if [[ ! -f /etc/zentrust/controller.env ]] || grep -q 'zentrust\.example\.internal' /etc/zentrust/controller.env; then
  sed -e "s#^ZT_TPM=.*#ZT_TPM=$tpm#" \
      -e "s#--name [^ ]*#--name $name#" \
      -e "s#--device-listen #--overlay-net $overlay --device-listen #" \
      -e "s#--edge-public [^ ]*#--edge-public $public_ip:3478#" \
      "$here/controller.env" >/etc/zentrust/controller.env
  chown root:zentrust /etc/zentrust/controller.env
  chmod 0640 /etc/zentrust/controller.env
fi

step "daily encrypted backups"
install -d -m 0700 -o zentrust -g zentrust /var/backups/zentrust
if [[ ! -f /etc/zentrust/backup.passphrase ]]; then
  umask 077
  head -c 24 /dev/urandom | base64 | tr -d '/+=' >/etc/zentrust/backup.passphrase
  chmod 0600 /etc/zentrust/backup.passphrase
  # Not printed, so it never lands in terminal logs or transcripts.
  echo "A backup passphrase was created in /etc/zentrust/backup.passphrase (root only)."
  echo "Copy it somewhere safe offline: backups cannot be opened without it."
fi
systemctl enable --now zentrust-backup.timer

step "start"
systemctl daemon-reload
systemctl enable zentrust-controller
systemctl restart zentrust-controller
# Healthy means the controller answers, and keeps answering: a service that
# crashes and restarts looks "active" for a moment. (The console port is
# used because the device port accepts post-quantum TLS only, which older
# curl builds cannot speak.)
healthy=0
for _ in $(seq 60); do
  if curl -fsk --max-time 2 https://127.0.0.1:9443/api/oidc/info >/dev/null 2>&1; then
    healthy=$((healthy + 1))
    [[ $healthy -ge 3 ]] && break
  else
    healthy=0
  fi
  sleep 1
done
if [[ $healthy -lt 3 ]]; then
  echo "the controller did not come up healthy:" >&2
  journalctl -u zentrust-controller -n 30 --no-pager >&2
  exit 1
fi

# Settings the command line tools need, read without running the file as a
# script (systemd's EnvironmentFile syntax is not shell syntax).
env_value() { sed -n "s/^$1=//p" /etc/zentrust/controller.env | tail -1; }
db_url=$(env_value ZT_DATABASE_URL)
tpm_dev=$(env_value ZT_TPM)

ztc() { sudo -u zentrust env ZT_DATABASE_URL="$db_url" zt-controller "$@"; }
if [[ -n $min_pw ]]; then
  ztc set-min-password-length "$min_pw"
fi
if [[ -n $console_mfa ]]; then
  ztc set-console-mfa "$console_mfa"
fi
if [[ -n $owner ]]; then
  ztc create-user --username "$owner" --role owner
fi

pin=$(sudo -u zentrust env ZT_TPM="$tpm_dev" zt-controller pin --state-dir /var/lib/zentrust --name "$name")
cat <<EOF

ZenTrust is running.
  Console:  https://$name:9443  (from $mgmt_net only)
  Devices:  https://$name:8443  with pin $pin  (also on 443, for networks that allow only HTTPS)
  Relay:    $public_ip:3478/udp
Check the hardening with: systemd-analyze security zentrust-controller
EOF
