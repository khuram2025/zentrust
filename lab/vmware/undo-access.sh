#!/usr/bin/env bash
# Started by a transient timer 10 minutes after install-lab.sh. Unless a new
# SSH connection confirmed access since then, puts the firewall and SSH
# settings saved before the install back, so a mistake cannot lock out
# management. ZenTrust itself stays installed.
#
#   zentrust-lab-undo-access <saved-dir> <confirm-file> <install-timestamp>
set -euo pipefail
save=$1 confirm=$2 ts=$3
if [[ -f $confirm ]]; then
  echo "access was confirmed at $(cat "$confirm"); nothing to undo"
  exit 0
fi
echo "access not confirmed since install $ts: restoring firewall and SSH settings"
if [[ -f $save/nftables.conf ]]; then cp -a "$save/nftables.conf" /etc/nftables.conf; else rm -f /etc/nftables.conf; fi
nft flush ruleset
nft -f "$save/nft-ruleset.nft"
[[ -f $save/nftables.enabled ]] || systemctl disable nftables || true
rm -rf /etc/ssh/sshd_config.d
cp -a "$save/sshd_config.d" /etc/ssh/sshd_config.d
sshd -t && systemctl try-reload-or-restart ssh
logger -t zentrust-lab "restored pre-install firewall and SSH settings from $save"
