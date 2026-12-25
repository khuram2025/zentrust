#!/usr/bin/env bash
# Dedicated read-only SSH login. Accept a single Ed25519 public key on stdin.
set -euo pipefail
[[ $EUID == 0 && -x /usr/bin/zt ]]
read -r kind data _
[[ $kind == ssh-ed25519 && $data =~ ^[A-Za-z0-9+/=]+$ ]]
printf '%s %s\n' "$kind" "$data" | ssh-keygen -lf - >/dev/null
if ! id ztoperator >/dev/null 2>&1; then
  useradd --system --create-home --home-dir /var/lib/ztoperator --shell /usr/bin/zt ztoperator
fi
[[ $(getent passwd ztoperator | cut -d: -f6-7) == /var/lib/ztoperator:/usr/bin/zt ]]
install -d -m 0755 -o root -g root /var/lib/ztoperator /var/lib/ztoperator/.ssh
printf 'restrict %s %s\n' "$kind" "$data" >/var/lib/ztoperator/.ssh/authorized_keys
chmod 0644 /var/lib/ztoperator/.ssh/authorized_keys
