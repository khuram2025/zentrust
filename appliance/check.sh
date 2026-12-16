#!/usr/bin/env bash
# Static checks for the appliance files: firewall syntax, AppArmor profiles,
# systemd sandboxing scores, shell scripts and the autoinstall schema.
# Needs: nftables, apparmor, systemd, shellcheck, python3-yaml, python3-jsonschema.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
fail=0

echo "== nftables"
nft -c -f "$here/nftables/zentrust-appliance.nft"

echo "== AppArmor"
for p in "$here"/apparmor/*; do
  apparmor_parser -Q -K -T "$p" 2>&1 | grep -v "Cache read/write disabled" || true
  apparmor_parser -Q -K -T "$p" >/dev/null 2>&1 || { echo "bad profile $p"; fail=1; }
done

echo "== systemd sandboxing (lower is better)"
check_unit() {
  local unit=$1 max=$2 score
  systemd-analyze verify --man=no "$unit" 2>&1 | grep -v "Command .* is not executable\|not found\|Failed to resolve" || true
  score=$(systemd-analyze security --offline=true --no-pager "$unit" | awk '/Overall exposure level/ {print $(NF-2)}')
  echo "$(basename "$unit"): $score (at most $max)"
  awk -v s="$score" -v m="$max" 'BEGIN { exit !(s <= m) }' || { echo "  exposure above $max"; fail=1; }
}
check_unit "$here/systemd/zentrust-controller.service" 2.0
check_unit "$here/systemd/zentrust-node.service" 3.0
check_unit "$here/systemd/zentrust-backup.service" 2.5
check_unit "$here/systemd/zentrust-killswitch.service" 2.5

echo "== shell scripts"
shellcheck -x "$here/install.sh" "$here/check.sh" "$here/backup.sh" "$here/rollback.sh" "$here"/standby/*.sh "$root/packaging/deb/build.sh" "$root/packaging/deb/controller.preinst" "$root"/packaging/rpm/*.sh "$root/console/e2e/run.sh" "$root/lab/ci/appliance-install.sh" "$root/lab/ldap/test-server.sh"

echo "== autoinstall"
python3 - "$here/autoinstall/user-data" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))["autoinstall"]
assert d["version"] == 1 and d["source"]["id"] == "ubuntu-server-minimal"
assert d["ssh"]["allow-pw"] is False and d["storage"]["layout"]["password"]
print("autoinstall: minimal server, keys-only SSH, encrypted disk")
PY
exit $fail
