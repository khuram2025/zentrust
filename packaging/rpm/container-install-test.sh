#!/usr/bin/env bash
# Runs inside a fresh container started by ci.sh: installs the package from
# /out, checks it, and removes it again.
set -euo pipefail
rpm=$(echo /out/zentrust-node-*.rpm)
[[ -f $rpm ]] || { echo "no package in /out" >&2; exit 1; }
. /etc/os-release
echo "on $PRETTY_NAME"
dnf install -y -q "$rpm"
rpm -V zentrust-node
zt-node version | grep -q -- '-rpm$' || { echo "not an RPM build: $(zt-node version)" >&2; exit 1; }
if ldd /usr/bin/zt-node | grep 'not found'; then exit 1; fi
getent group zentrust-users
for u in zentrust-node.service zentrust-update.path zentrust-update.service zentrust-killswitch.service; do
  test -f "/usr/lib/systemd/system/$u"
done
test -f /etc/zentrust/node.env
zt-node --state-dir /tmp/zt lockdown status
dnf remove -y -q zentrust-node
test ! -e /usr/bin/zt-node
echo "install, check and removal passed on $PRETTY_NAME"
