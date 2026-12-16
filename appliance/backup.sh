#!/usr/bin/env bash
# Daily encrypted backup of the ZenTrust controller, run by
# zentrust-backup.service as the zentrust user. Keeps the newest $KEEP files.
set -euo pipefail
dir=${ZT_BACKUP_DIR:-/var/backups/zentrust}
keep=${ZT_BACKUP_KEEP:-14}
out="$dir/zentrust-$(date -u +%Y%m%dT%H%M%SZ).ztbackup"
export ZT_BACKUP_PASSPHRASE_FILE="$CREDENTIALS_DIRECTORY/passphrase"
zt-controller backup --state-dir /var/lib/zentrust --out "$out"
# newest first; delete the rest
mapfile -t old < <(find "$dir" -maxdepth 1 -name 'zentrust-*.ztbackup' -printf '%T@ %p\n' | sort -rn | tail -n +"$((keep + 1))" | cut -d' ' -f2-)
for f in "${old[@]}"; do rm -f -- "$f"; done
