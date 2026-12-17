#!/usr/bin/env bash
# shellcheck disable=SC2024 # runs as root: root opening the passphrase for sudo -u is intended
# Runs the real appliance installer on a disposable Ubuntu machine (a CI
# runner), then checks what only an installed appliance can show: the
# controller answers, AppArmor enforces with no denials, and the daily backup
# unit makes a backup that restores into an empty database and state
# directory with the same identity.
#
#   sudo lab/ci/appliance-install.sh dist/
#
# Destructive for the machine it runs on (firewall, SSH settings,
# PostgreSQL): never run it on a machine you want to keep.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
dist=$(realpath "${1:?directory with the .deb files}")
root=$(cd "$(dirname "$0")/../.." && pwd)
debs=("$dist"/zentrust-controller_*_amd64.deb)
deb=${debs[0]}
[[ -f $deb ]] || { echo "no controller package in $dist" >&2; exit 1; }
fail() { echo "FAIL: $*" >&2; journalctl -u zentrust-controller -n 40 --no-pager >&2 || true; exit 1; }
step() { echo; echo "== $*"; }
denials() { { grep -h 'apparmor="DENIED"' /var/log/audit/audit.log 2>/dev/null; journalctl -k --no-pager 2>/dev/null | grep 'apparmor="DENIED"'; } | grep -c 'profile="zt-' || true; }

step "install"
# the owner's password comes from standard input, as an operator would pipe it
pw=$(head -c 18 /dev/urandom | base64)
printf '%s\n' "$pw" | "$root/appliance/install.sh" --name ci.zentrust.test --public-ip 192.0.2.10 \
  --mgmt-net 10.0.0.0/8 --deb "$deb" --owner ciadmin --skip-ssh-key-check

step "services and confinement"
for u in zentrust-controller postgresql nftables zentrust-backup.timer; do
  systemctl is-active --quiet "$u" || fail "$u is not active"
done
aa-status 2>/dev/null | grep -A50 'in enforce mode' | grep -q zt-controller || fail "zt-controller is not confined in enforce mode"
nft list ruleset | grep -q 'policy drop' || fail "the firewall has no default drop"
nft list table inet zentrust_devices_443 | grep -q "redirect to :8443" || fail "devices on 443 are not redirected to the device listener"

env_value() { sed -n "s/^$1=//p" /etc/zentrust/controller.env | tail -1; }
db_url=$(env_value ZT_DATABASE_URL)
tpm=$(env_value ZT_TPM)
pin_before=$(sudo -u zentrust env ZT_TPM="$tpm" zt-controller pin --state-dir /var/lib/zentrust --name ci.zentrust.test)
users() { sudo -u postgres psql -d zentrust -qtAc "SELECT count(*) FROM users"; }
[[ $(users) == 1 ]] || fail "the owner was not created"

step "backup by the daily unit, under AppArmor"
systemctl start zentrust-backup.service || fail "zentrust-backup.service failed"
file=$(find /var/backups/zentrust -maxdepth 1 -name '*.ztbackup' -printf '%T@ %p\n' | sort -rn | head -1 | cut -d" " -f2-)
sudo -u zentrust zt-controller inspect-backup --passphrase-file - "$file" </etc/zentrust/backup.passphrase \
  || fail "inspect-backup could not open the backup"

step "disaster: database and keys gone; restore"
systemctl stop zentrust-controller
sudo -u postgres dropdb zentrust
sudo -u postgres createdb -O zentrust zentrust
mv /var/lib/zentrust /var/lib/zentrust.lost
install -d -m 0700 -o zentrust -g zentrust /var/lib/zentrust
sudo -u zentrust env ZT_DATABASE_URL="$db_url" ZT_TPM="$tpm" \
  zt-controller restore --state-dir /var/lib/zentrust --passphrase-file - --in "$file" \
  </etc/zentrust/backup.passphrase || fail "restore failed"
systemctl start zentrust-controller
for _ in $(seq 30); do curl -fsk --max-time 2 https://127.0.0.1:9443/api/oidc/info >/dev/null 2>&1 && break; sleep 1; done
curl -fsk --max-time 2 https://127.0.0.1:9443/api/oidc/info >/dev/null || fail "the controller did not come back"
pin_after=$(sudo -u zentrust env ZT_TPM="$tpm" zt-controller pin --state-dir /var/lib/zentrust --name ci.zentrust.test)
[[ $pin_after == "$pin_before" ]] || fail "the restored controller has a different identity"
[[ $(users) == 1 ]] || fail "the owner was not restored"
rm -rf /var/lib/zentrust.lost

step "rollback across a database migration (the package's dump, appliance/rollback.sh)"
# an upgrade (here: the same package again) keeps a dump of the database
apt-get install -y -q --reinstall "$deb" >/dev/null
dumps=(/var/backups/zentrust-pre-upgrade/zentrust-db_*.pgdump)
[[ -f ${dumps[0]} ]] || fail "the upgrade kept no database dump"
[[ $(stat -c %a:%U "${dumps[0]}") == 600:root ]] || fail "the dump is not root-only: $(stat -c %a:%U "${dumps[0]}")"
# a newer controller's migration, which this controller does not know
sudo -u postgres psql -q -d zentrust -v ON_ERROR_STOP=1 \
  -c "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (99999999, 'ci newer controller', true, '\\x00', 0)" \
  -c "CREATE TABLE ci_newer (x int)"
systemctl restart zentrust-controller || true
for _ in $(seq 20); do journalctl -u zentrust-controller --no-pager | grep -q "migration 99999999 from a newer controller" && break; sleep 1; done
journalctl -u zentrust-controller --no-pager | grep -q "migration 99999999 from a newer controller" \
  || fail "the controller did not explain the newer database"
"$root/appliance/rollback.sh" --yes "$deb" || fail "rollback.sh failed"
/usr/share/zentrust/appliance/rollback.sh --help | grep -q "older zentrust-controller" || fail "rollback.sh is not in the package"
for _ in $(seq 30); do curl -fsk --max-time 2 https://127.0.0.1:9443/api/oidc/info >/dev/null 2>&1 && break; sleep 1; done
curl -fsk --max-time 2 https://127.0.0.1:9443/api/oidc/info >/dev/null || fail "the controller did not come back after the rollback"
[[ $(sudo -u postgres psql -d zentrust -qtAc "SELECT to_regclass('ci_newer') IS NULL") == t ]] || fail "the newer database is still in use"
[[ $(sudo -u zentrust env ZT_TPM="$tpm" zt-controller pin --state-dir /var/lib/zentrust --name ci.zentrust.test) == "$pin_before" ]] \
  || fail "the controller has a different identity after the rollback"
[[ $(users) == 1 ]] || fail "the owner is gone after the rollback"
kept=$(sudo -u postgres psql -qtAc "SELECT datname FROM pg_database WHERE datname LIKE 'zentrust_before_rollback_%'")
[[ -n $kept ]] || fail "the newer database was not kept"
sudo -u postgres dropdb "$kept"
systemctl is-active --quiet zentrust-backup.timer || fail "the backup timer stopped"

step "console MFA off and a recovered password, set by root's commands under AppArmor"
ztc() { sudo -u zentrust env ZT_DATABASE_URL="$db_url" zt-controller "$@"; }
api() { curl -sk --max-time 5 -o /dev/null -w '%{http_code}' -b /tmp/ci.cookies -c /tmp/ci.cookies -H 'X-ZenTrust: 1' -H 'content-type: application/json' "$@"; }
ztc set-min-password-length 8 || fail "set-min-password-length"
ztc set-console-mfa off || fail "set-console-mfa off"
short="Ci@$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 5)"
printf '%s\n' "$short" | ztc set-password --username ciadmin --remove-mfa || fail "set-password"
rm -f /tmp/ci.cookies
[[ $(api -X POST https://127.0.0.1:9443/api/login --data "{\"username\":\"ciadmin\",\"password\":\"$short\"}") == 200 ]] \
  || fail "password-only sign-in was refused with console MFA off"
[[ $(api https://127.0.0.1:9443/api/devices) == 200 ]] || fail "a password-only session could not use the console with MFA off"
ztc set-console-mfa on || fail "set-console-mfa on"
[[ $(api https://127.0.0.1:9443/api/devices) == 403 ]] || fail "turning console MFA on did not stop the password-only session"
n_audit=$(sudo -u postgres psql -d zentrust -qtAc "SELECT count(*) FROM audit_log WHERE action IN ('settings.console_mfa','settings.min_password_length','user.password_set')")
[[ $n_audit -ge 4 ]] || fail "the console access commands were not all audited ($n_audit)"
ztc verify-audit >/dev/null || fail "the audit chain is broken"
rm -f /tmp/ci.cookies

step "no AppArmor denials for ZenTrust"
n=$(denials)
[[ $n == 0 ]] || { grep -h 'apparmor="DENIED"' /var/log/audit/audit.log | grep 'profile="zt-' | tail -20; fail "$n AppArmor denials"; }
echo
echo "appliance install, backup and restore: OK"
